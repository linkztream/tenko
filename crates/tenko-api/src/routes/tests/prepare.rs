//! A takeover run's prepare over the served router (ADR 0038, plan section 2.5): its delegated
//! session prepares a scope of its plan from its run's mirror as Tenko's own copy, switched
//! off, rebuilds it while nobody else touched it, and removes it within five minutes of an
//! approval; everything a push names is checked as a stranger's input, and a sitting never
//! removes or rebuilds what it prepared itself. Its reservations touch only the run's own
//! objects: new reserved hosts, the run's hosts following the mirror, and their deletion
//! without cascade; an attach to a person's host stays a row.

use std::{fmt::Debug, net::IpAddr, sync::Arc};

use serde::{Serialize, de::DeserializeOwned};
use tenko_core::{
    AddressId, Credentials, DelegationId, HostId, InterfaceId, PrefixId, Principal, RequestCtx,
    Revision, SystemComponent,
    codec::key::KeyCodec,
    dhcp::{
        Condition, ExclusionId, ExclusionRange, Join, LeaseTimes, Match, OptionData, OptionOwner,
        OptionSpace, PolicyAction, Term,
        tables::{EXCLUSIONS, FILTERS, LEASES, OPTION_SETS, SCOPES, SETTINGS},
    },
    ipam::{Address, Host, Interface, PrefixRole, RangeRole, Stamp},
    migrate::tables::SNAPSHOTS,
    net::HostName,
    table::TableDef,
};
use tenko_dhcp::config::{
    ConfigService,
    classes::NewPolicy,
    load,
    options::OptionInput,
    pools::PoolChange,
    scopes::{NewScope, ScopeChange},
};
use tenko_ipam::{
    IpamCommand, PlanOptions,
    reserve::WINDOWS_KEY_FORMAT,
    tables::{
        ADDRESSES, HOST_INTERFACES, HOST_NAMES, HOSTS, INTERFACE_ADDRESSES, INTERFACES, PREFIXES,
        RANGES, TENANT_NAMES,
    },
};
use tenko_store::{
    KeyRange, ReadConsistency, ReadView, ReadViewExt as _, WriteBatch,
    format::{self, StoredFormat},
};

use super::*;

/// The plan's scope in a path.
const CIDR: &str = "192.0.2.0%2F24";

/// The mirror host of the test plan, the one address its mirror tokens are bound to.
const MIRROR_HOST: &str = "192.0.2.30";

/// The snapshot's scope: one pool, an exclusion pushed twice, eight days, DDNS with a forward
/// zone and a TTL of its own, a router option.
fn scope() -> Value {
    let origin = json!({ "sheet": "Get-DhcpServerv4Scope", "column": "ScopeId=192.0.2.0" });
    json!({
        "cidr": "192.0.2.0/24", "name": "Office", "description": "pushed text", "active": true,
        "lease_secs": 691_200,
        "ranges": [{ "first": "192.0.2.100", "last": "192.0.2.199" }],
        "exclusions": [
            { "first": "192.0.2.100", "last": "192.0.2.109" },
            { "first": "192.0.2.100", "last": "192.0.2.109" }
        ],
        "reservations": [],
        "options": [{ "code": 3, "values": ["192.0.2.1"], "origin": origin }],
        "ddns": {
            "enabled": true, "forward_zone": "0190d1c2-0000-7000-8000-0000000000aa",
            "reverse": true, "ttl": 300, "conflict": "protect", "client_may_update_a": false,
            "legacy_clients": true, "refuse_foreign": false
        },
        "restricted": false, "delay_ms": 0, "origin": origin
    })
}

/// A snapshot at `sequence` of [`scope`] after `edit`.
fn envelope(sequence: u64, edit: impl FnOnce(&mut Value)) -> Value {
    let mut envelope = json!({
        "format": 1, "sequence": sequence, "taken_at": "2026-11-01T08:00:00Z",
        "source": {
            "kind": "windows-dhcp", "server": "dhcp1.corp.example.test",
            "adapter": "Tenko-DhcpMirror.ps1", "adapter_version": "0.1.0"
        },
        "dhcp": {
            "server_options": [], "option_defs": [], "classes": [], "scopes": [scope()],
            "superscopes": [], "policies": [], "filters": [], "failover": [], "leases": []
        },
        "losses": { "entries": [] }
    });
    edit(&mut envelope);
    envelope
}

/// Sets the one pool of a snapshot's scope.
fn pool(envelope: &mut Value, first: &str, last: &str) {
    envelope["dhcp"]["scopes"][0]["ranges"] = json!([{ "first": first, "last": last }]);
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// A run with its mirror of the plan's first server, which pushed [`scope`] once.
struct Run {
    env: TestEnv,
    admin: String,
    app: axum::Router,
    secret: String,
    id: DelegationId,
    mirror: String,
}

async fn run() -> Run {
    run_for(&tenko_auth::testing::approval::plan()).await
}

/// Stores the data format record at `version`, as an installation holds it.
async fn set_format(env: &TestEnv, version: u32) {
    let view = env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    let expected = format::read_stored(view.as_ref()).expect("read");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    let record = StoredFormat {
        version,
        written_by: String::new(),
    };
    format::stage_stored(&mut batch, expected.map(|(_, at)| at), &record).expect("stage");
    env.store.propose(batch).await.expect("the format record");
}

/// As [`run`], for `plan`.
async fn run_for(plan: &Value) -> Run {
    let (env, admin, app) = served().await;
    set_format(&env, WINDOWS_KEY_FORMAT).await;
    let admin_cx = env
        .ctx_for(&Credentials::Session(admin.clone()))
        .await
        .expect("the administrator");
    let script = tenko_auth::testing::approval::Script::default();
    let source = SCRIPT.parse().expect("an address");
    let session = env.delegate_for(&admin_cx, &script, source, plan).await;
    let session = session.expect("a delegated session");
    let secret = session.secret.expose().to_owned();
    let create = from(
        SCRIPT,
        "POST",
        "/migrate/mirrors",
        Bearer(&secret),
        Some(DHCP1),
    );
    let created = send(&app, create).await;
    created.assert_status(201);
    let text = |field: &Value| field.as_str().expect("a string").to_owned();
    let mirror = text(&created.body["mirror"]["id"]);
    let token = text(&created.body["token"]);
    let body = envelope(1, |_| {}).to_string();
    let path = format!("/migrate/mirrors/{mirror}/snapshot");
    let push = from(MIRROR_HOST, "PUT", &path, Bearer(&token), Some(&body));
    send(&app, push).await.assert_status(200);
    Run {
        id: session.delegation,
        env,
        admin,
        app,
        secret,
        mirror,
    }
}

impl Run {
    async fn prepare(&self) -> Reply {
        self.prepare_at(CIDR).await
    }

    /// The prepare of the plan's scope `cidr`, as a path segment.
    async fn prepare_at(&self, cidr: &str) -> Reply {
        let path = format!("/migrate/mirrors/{}/scopes/{cidr}/prepare", self.mirror);
        let bearer = Bearer(&self.secret);
        send(&self.app, from(SCRIPT, "POST", &path, bearer, None)).await
    }

    async fn remove(&self, credential: Credential<'_>) -> Reply {
        let path = format!("/migrate/runs/{}/scopes/{CIDR}", self.id);
        send(&self.app, from(SCRIPT, "DELETE", &path, credential, None)).await
    }

    /// Stores `envelope` as the mirror's newer snapshot, as an accepted push leaves it.
    async fn store(&self, envelope: Value) {
        let id = self.mirror.parse().expect("an id");
        let view = self.view().await;
        let (mut stored, _) = (view.get_typed(&SNAPSHOTS, &id).expect("read")).expect("stored");
        stored.envelope = serde_json::from_value(envelope).expect("an envelope");
        stored.sequence = stored.envelope.sequence;
        stored.received = Timestamp::now();
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        batch.put_typed(&SNAPSHOTS, &id, &stored).expect("encode");
        self.env.store.propose(batch).await.expect("commit");
    }

    /// A later sitting of the run: its session's approval is now, and what the run wrote (its
    /// prefixes, hosts, interfaces and addresses) names another session of the run, the
    /// earlier sitting's.
    async fn sit_again(&self) {
        approve_at(&self.env, &self.secret, Timestamp::now()).await;
        let view = self.view().await;
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        // The run records the sitting, as a joining approval does.
        let runs = &tenko_core::migrate::tables::RUNS;
        let (mut record, _) = view
            .get_typed(runs, &self.id)
            .expect("read")
            .expect("the run");
        let mut sitting = record.sittings.last().expect("a sitting").clone();
        sitting.session = tenko_core::SessionId::generate();
        sitting.approved_at = Timestamp::now();
        record.add_sitting(sitting);
        batch.put_typed(runs, &self.id, &record).expect("encode");
        // What the earlier sitting wrote names its own session.
        let earlier = tenko_core::SessionId::generate();
        let run = self.id;
        let renamed = |meta: &mut tenko_core::ipam::Meta| {
            let mut changed = false;
            for stamp in [&mut meta.created, &mut meta.updated] {
                if let Principal::User {
                    session,
                    delegation: Some(by),
                    ..
                } = &mut stamp.by
                    && *by == run
                {
                    *session = earlier;
                    changed = true;
                }
            }
            changed
        };
        let all = || KeyRange::all();
        for (id, mut row, _) in view
            .scan_typed(&PREFIXES, all(), usize::MAX, false)
            .expect("read")
        {
            if renamed(&mut row.meta) {
                batch.put_typed(&PREFIXES, &id, &row).expect("encode");
            }
        }
        for (id, mut row, _) in view
            .scan_typed(&HOSTS, all(), usize::MAX, false)
            .expect("read")
        {
            if renamed(&mut row.meta) {
                batch.put_typed(&HOSTS, &id, &row).expect("encode");
            }
        }
        for (id, mut row, _) in view
            .scan_typed(&INTERFACES, all(), usize::MAX, false)
            .expect("read")
        {
            if renamed(&mut row.meta) {
                batch.put_typed(&INTERFACES, &id, &row).expect("encode");
            }
        }
        for (id, mut row, _) in view
            .scan_typed(&ADDRESSES, all(), usize::MAX, false)
            .expect("read")
        {
            if renamed(&mut row.meta) {
                batch.put_typed(&ADDRESSES, &id, &row).expect("encode");
            }
        }
        self.env.store.propose(batch).await.expect("commit");
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        let read = self.env.store.read(ReadConsistency::Local);
        read.await.expect("a view")
    }

    fn revision(&self) -> Revision {
        self.env.store.status().revision
    }

    async fn person(&self) -> RequestCtx {
        let session = Credentials::Session(self.admin.clone());
        self.env.ctx_for(&session).await.expect("the administrator")
    }

    /// The run's own principal, as its session's requests carry it.
    async fn own(&self) -> RequestCtx {
        let bearer = Credentials::Bearer(self.secret.clone());
        let source = SCRIPT.parse().expect("an address");
        let session = self
            .env
            .service
            .authenticate_from(&bearer, Some(source), Timestamp::now());
        RequestCtx::new(session.await.expect("the session").principal)
    }

    fn config(&self) -> Arc<ConfigService> {
        ConfigService::with_direct_jobs(self.env.store.clone())
    }

    /// `commands` through IPAM as `cx`.
    async fn ipam(&self, cx: &RequestCtx, commands: &[IpamCommand]) {
        let ipam = IpamService::with_direct_jobs(self.env.store.clone()).expect("IPAM");
        let applied = ipam.execute(commands, cx, &PlanOptions::default()).await;
        applied.expect("written");
    }

    /// `commands`, in their JSON form, through IPAM as the person.
    async fn person_ipam(&self, commands: Value) {
        let commands: Vec<IpamCommand> = serde_json::from_value(commands).expect("commands");
        self.ipam(&self.person().await, &commands).await;
    }

    /// A person's prefix `cidr` of `role` in the default VRF.
    async fn person_prefix(&self, cidr: &str, role: PrefixRole) -> PrefixId {
        let id = PrefixId::generate();
        let args = json!({ "id": id, "cidr": cidr, "role": role });
        self.person_ipam(json!([{ "op": "create_prefix", "args": args }]))
            .await;
        id
    }

    /// A person's change of the scope of `prefix`.
    async fn person_changes(&self, prefix: PrefixId, change: ScopeChange) {
        let person = self.person().await;
        let config = self.config();
        let changed = config.update_scope(&person, prefix, change, None);
        changed.await.expect("a person's change");
    }

    /// The rows of the five kinds the prepare writes that the mirror's diff still shows.
    async fn written_rows(&self) -> Vec<String> {
        let path = format!("/migrate/mirrors/{}/scopes/{CIDR}/diff", self.mirror);
        let diff = send(
            &self.app,
            from(SCRIPT, "GET", &path, Cookie(&self.admin), None),
        )
        .await;
        diff.assert_status(200);
        let kinds = ["prefix", "pool", "exclusion", "lease_time", "ddns"];
        (diff.body["rows"].as_array().expect("rows").iter())
            .filter(|row| kinds.contains(&row["kind"].as_str().unwrap_or_default()))
            .map(ToString::to_string)
            .collect()
    }

    /// The lease time, the pools and the exclusions of the scope of `prefix`, as text.
    async fn scope_of(&self, prefix: PrefixId) -> String {
        let view = self.view().await;
        let (scope, _) = view
            .get_typed(&SCOPES, &prefix)
            .expect("read")
            .expect("a scope");
        let pools = load::ranges_of(view.as_ref(), prefix).expect("ranges");
        let pools: Vec<_> = pools
            .iter()
            .map(|(r, _)| format!("{}-{}", r.first, r.last))
            .collect();
        let exclusions = ConfigService::exclusions(view.as_ref(), prefix).expect("exclusions");
        let exclusions: Vec<_> = (exclusions.iter())
            .map(|row| format!("{}-{}", row.exclusion.first, row.exclusion.last))
            .collect();
        let lease = scope.lease.map(|lease| lease.default_secs);
        format!("{lease:?} {pools:?} {exclusions:?}")
    }
}

fn new_scope(prefix: PrefixId) -> NewScope {
    NewScope {
        prefix,
        enabled: None,
        lease: None,
        authoritative: None,
        server_id: None,
        ddns: None,
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
    }
}

/// A DNS server option.
fn dns_option() -> OptionInput {
    OptionInput {
        space: OptionSpace::dhcp4(),
        code: 6,
        data: None,
        typed: Some(OptionData::Ipv4 {
            values: vec!["192.0.2.53".parse().expect("an address")],
        }),
    }
}

fn prefix_of(reply: &Reply) -> PrefixId {
    reply.assert_status(200);
    let prefix = reply.body["prefix"].as_str().expect("a prefix");
    prefix.parse().expect("an id")
}

/// The rows of `table` that the run did not create (`by` names the creator).
fn not_ours<K: KeyCodec, V: Serialize + DeserializeOwned + Debug>(
    view: &dyn ReadView,
    table: &TableDef<K, V>,
    by: fn(&V) -> &Principal,
    run: DelegationId,
) -> Vec<String> {
    let rows = view.scan_typed(table, KeyRange::all(), usize::MAX, false);
    (rows.expect("read").into_iter())
        .filter(|(_, row, _)| by(row).delegation() != Some(run))
        .map(|(_, row, at)| format!("{row:?}@{at:?}"))
        .collect()
}

/// Every row of `view` that is not the run's: what a prepare leaves as it was.
fn others(view: &dyn ReadView, run: DelegationId) -> Vec<String> {
    let mut rows = not_ours(view, &PREFIXES, |row| &row.meta.created.by, run);
    rows.extend(not_ours(view, &RANGES, |row| &row.meta.created.by, run));
    rows.extend(not_ours(view, &SCOPES, |row| &row.created.by, run));
    let all = KeyRange::all;
    let sets = view.scan_typed(&OPTION_SETS, all(), usize::MAX, false);
    let filters = view.scan_typed(&FILTERS, all(), usize::MAX, false);
    rows.push(format!(
        "{sets:?} {filters:?} {:?}",
        view.get_typed(&SETTINGS, &())
    ));
    rows
}

/// The run's prefix, pool and disabled, non-authoritative scope with
/// the snapshot's lease time, DDNS flags and distinct exclusions, all stamped by the run, no
/// pushed forward zone, TTL or text; the five kinds of row are gone from the diff, the scope
/// is in no serving image, and every row a person made is as it was.
#[tokio::test]
async fn a_run_prepares_its_plan_scope_switched_off() {
    let run = run().await;
    let person = run.person().await;
    let config = run.config();
    let theirs = run
        .person_prefix("198.51.100.0/24", PrefixRole::Network)
        .await;
    let made = config.create_scope(&person, new_scope(theirs));
    made.await.expect("a person's scope");
    let server = config.set_option_set(&person, OptionOwner::Server, vec![dns_option()], None);
    server.await.expect("a person's server options");
    let before = others(run.view().await.as_ref(), run.id);

    let prefix = prefix_of(&run.prepare().await);
    let view = run.view().await;
    let own = |by: &Principal| assert_eq!(by.delegation(), Some(run.id));
    let (row, _) = view
        .get_typed(&PREFIXES, &prefix)
        .expect("read")
        .expect("a prefix");
    own(&row.meta.created.by);
    assert_eq!(row.cidr.to_string(), "192.0.2.0/24");
    assert_eq!(
        (row.role, row.meta.description),
        (PrefixRole::Network, None)
    );
    for (range, _) in load::ranges_of(view.as_ref(), prefix).expect("ranges") {
        own(&range.meta.created.by);
        assert_eq!(range.role, RangeRole::DhcpPool);
    }
    let (scope, _) = view
        .get_typed(&SCOPES, &prefix)
        .expect("read")
        .expect("a scope");
    own(&scope.created.by);
    assert!(!scope.enabled);
    assert_eq!(scope.authoritative, Some(false));
    assert_eq!((scope.ddns.forward_zone, scope.ddns.ttl), (None, None));
    assert!(scope.ddns.enabled && scope.ddns.legacy_clients);
    assert_eq!(scope.description, None);
    for row in ConfigService::exclusions(view.as_ref(), prefix).expect("exclusions") {
        own(&row.exclusion.created.by);
    }
    let expected = r#"Some(691200) ["192.0.2.100-192.0.2.199"] ["192.0.2.100-192.0.2.109"]"#;
    assert_eq!(run.scope_of(prefix).await, expected);
    let data = load::data(view.as_ref(), false).expect("rows");
    let built = tenko_dhcp::config::image::build(&data);
    assert!(
        built.image.scope(prefix).is_none(),
        "a prepared scope serves nothing"
    );
    assert!(built.image.scope(theirs).is_some());
    assert_eq!(run.written_rows().await, Vec::<String>::new());
    assert_eq!(others(view.as_ref(), run.id), before);
}

/// A scope outside the plan, or a plan without the prepare, answers 403 `plan`
/// before the snapshot is read; a person's mirror and a missing one answer the same 404 (and so
/// does another run's, by the allow-list's one check). A person's request answers 501.
#[tokio::test]
async fn a_prepare_outside_the_plan_or_the_run_is_refused() {
    let run = run().await;
    let before = run.revision();
    let prepare = |mirror: &str, cidr: &str, credential| {
        let path = format!("/migrate/mirrors/{mirror}/scopes/{cidr}/prepare");
        from(SCRIPT, "POST", &path, credential, None)
    };
    let bearer = Bearer(&run.secret);
    let outside = send(&run.app, prepare(&run.mirror, "198.51.100.0%2F24", bearer)).await;
    assert_refused(&outside, "plan");
    let lab = r#"{"name":"lab","kind":"windows-dhcp"}"#;
    let made = from(
        SCRIPT,
        "POST",
        "/migrate/mirrors",
        Cookie(&run.admin),
        Some(lab),
    );
    let created = send(&run.app, made).await;
    let operators = created.body["mirror"]["id"]
        .as_str()
        .expect("an id")
        .to_owned();
    let mut answers = Vec::new();
    for mirror in [
        operators.clone(),
        tenko_core::MirrorId::generate().to_string(),
    ] {
        let reply = send(&run.app, prepare(&mirror, CIDR, bearer)).await;
        reply.assert_problem(404, "migrate.mirror.not_found");
        answers.push(reply.text);
    }
    assert_eq!(answers[0], answers[1]);
    let person = send(&run.app, prepare(&operators, CIDR, Cookie(&run.admin))).await;
    person.assert_problem(501, "sys.not_implemented");
    // Without its snapshot the plan refuses first.
    let id = run.mirror.parse().expect("an id");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&SNAPSHOTS, &id);
    let plans = &tenko_core::migrate::tables::RUN_PLANS;
    let (mut plan, _) = (run.view().await.get_typed(plans, &run.id).expect("read")).expect("plan");
    plan.operations
        .retain(|operation| *operation != tenko_core::migrate::plan::PlanOperation::Prepare);
    batch.put_typed(plans, &run.id, &plan).expect("encode");
    run.env.store.propose(batch).await.expect("commit");
    assert!(run.revision() > before);
    let before = run.revision();
    assert_refused(&run.prepare().await, "plan");
    assert_eq!(run.revision(), before);
}

/// An edit of a snapshot.
type Edit = fn(&mut Value);

/// The checks before any write: an open loss, a row to decide, two ranges and a lease
/// time Tenko refuses each answer 409 with what to do and its parameters, and the store is
/// as it was.
#[tokio::test]
async fn an_open_loss_a_decision_or_a_value_tenko_refuses_writes_nothing() {
    let run = run().await;
    let cases: [(Edit, &str, Value); 4] = [
        (
            |envelope| {
                let location =
                    json!({ "sheet": "Get-DhcpServerv4Policy", "column": "192.0.2.0:Printers" });
                let loss = json!({ "location": location, "code": "migrate.loss.policy", "detail": "not carried" });
                envelope["losses"]["entries"] = json!([loss]);
            },
            "migrate.takeover.losses",
            json!({ "scope": "192.0.2.0/24", "count": "1" }),
        ),
        (
            |envelope| {
                let option = &mut envelope["dhcp"]["scopes"][0]["options"][0];
                option["vendor_class"] = json!("Microsoft Windows 2000 Options");
            },
            "migrate.takeover.diff",
            json!({ "item": "scope:3@Microsoft Windows 2000 Options" }),
        ),
        (
            |envelope| {
                envelope["dhcp"]["scopes"][0]["ranges"] = json!([
                    { "first": "192.0.2.100", "last": "192.0.2.149" },
                    { "first": "192.0.2.150", "last": "192.0.2.199" }
                ]);
            },
            "migrate.takeover.diff",
            json!({ "item": "ranges" }),
        ),
        (
            |envelope| envelope["dhcp"]["scopes"][0]["lease_secs"] = json!(400 * 86_400),
            "migrate.takeover.diff",
            json!({ "item": "lease_secs" }),
        ),
    ];
    for (sequence, (edit, code, params)) in (2..).zip(cases) {
        run.store(envelope(sequence, edit)).await;
        let before = run.revision();
        let reply = run.prepare().await;
        reply.assert_problem(409, code);
        assert_eq!(reply.body["params"], params, "{}", reply.text);
        let detail = reply.body["detail"].as_str().expect("a detail");
        assert!(
            detail.contains("run the script again") && !detail.contains(code),
            "{detail}"
        );
        assert_eq!(run.revision(), before, "{code} {params}");
    }
    // Under Hardened, DDNS settings of `replace`, Windows' default without name protection.
    let replace = |envelope: &mut Value| {
        envelope["dhcp"]["scopes"][0]["ddns"]["conflict"] = json!("replace");
    };
    run.store(envelope(6, replace)).await;
    prefix_of(&run.prepare().await);
    let settings = &tenko_auth::model::SETTINGS;
    let (mut stored, _) =
        (run.view().await.get_typed(settings, &()).expect("read")).expect("settings");
    stored.profile = tenko_auth::settings::Profile::Hardened;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), Timestamp::now());
    batch.put_typed(settings, &(), &stored).expect("encode");
    run.env.store.propose(batch).await.expect("commit");
    run.store(envelope(7, |envelope| {
        replace(envelope);
        pool(envelope, "192.0.2.100", "192.0.2.149");
    }))
    .await;
    let before = run.revision();
    let reply = run.prepare().await;
    reply.assert_problem(409, "migrate.takeover.diff");
    assert_eq!(reply.body["params"]["item"], "ddns", "{}", reply.text);
    assert_eq!(run.revision(), before);
}

/// A second prepare of the same snapshot writes nothing and names the same prefix.
#[tokio::test]
async fn a_second_prepare_of_the_same_snapshot_writes_nothing() {
    let run = run().await;
    let first = prefix_of(&run.prepare().await);
    let before = run.revision();
    let again = prefix_of(&run.prepare().await);
    assert_eq!((again, run.revision()), (first, before));
}

/// A reservation of the snapshot's scope by MAC address.
fn reservation(ip: &str, last: u8, name: Option<&str>) -> Value {
    let mac = format!("00:00:5e:00:53:{last:02x}");
    json!({ "ip": ip, "client": { "mac": mac }, "name": name })
}

/// A host of the default tenant, live, with its live interfaces and their live addresses.
type Held = (Host, Vec<(Interface, Vec<Address>)>);

impl Run {
    /// Stores the scope with `reservations` as the mirror's snapshot at `sequence`.
    async fn reserve(&self, sequence: u64, reservations: Value) {
        self.store(envelope(sequence, |envelope| {
            envelope["dhcp"]["scopes"][0]["reservations"] = reservations;
        }))
        .await;
    }

    /// The live host `name` of the default tenant.
    async fn host(&self, name: &str) -> Option<Held> {
        let view = self.view().await;
        let (tenant, _) = view
            .get_typed(&TENANT_NAMES, &"default".to_owned())
            .expect("read")?;
        let name = HostName::new(name).expect("a name");
        let (id, _) = view
            .get_typed(&HOST_NAMES, &(tenant, name))
            .expect("read")?;
        let (host, _) = view.get_typed(&HOSTS, &id).expect("read")?;
        let mut interfaces = Vec::new();
        let range = KeyRange::prefix(tenko_core::codec::encode_key(&id));
        for ((_, id), (), _) in view
            .scan_typed(&HOST_INTERFACES, range, usize::MAX, false)
            .expect("read")
        {
            let (interface, _): (Interface, _) = view.get_typed(&INTERFACES, &id).expect("read")?;
            if interface.meta.is_deleted() {
                continue;
            }
            let range = KeyRange::prefix(tenko_core::codec::encode_key(&interface.id));
            let mut addresses = Vec::new();
            for ((_, id), (), _) in view
                .scan_typed(&INTERFACE_ADDRESSES, range, usize::MAX, false)
                .expect("read")
            {
                let (address, _): (Address, _) = view.get_typed(&ADDRESSES, &id).expect("read")?;
                if !address.meta.is_deleted() {
                    addresses.push(address);
                }
            }
            interfaces.push((interface, addresses));
        }
        Some((host, interfaces))
    }

    /// The reservation rows of the mirror's diff, as (item, action).
    async fn reservation_rows(&self) -> Vec<(String, String)> {
        let rows = self.rows_at(CIDR).await.into_iter();
        rows.map(|(item, action, _)| (item, action)).collect()
    }

    /// The reservation rows of the mirror's diff of the scope `cidr` (a path segment), as
    /// (item, action, reason).
    async fn rows_at(&self, cidr: &str) -> Vec<(String, String, String)> {
        let path = format!("/migrate/mirrors/{}/scopes/{cidr}/diff", self.mirror);
        let diff = send(
            &self.app,
            from(SCRIPT, "GET", &path, Cookie(&self.admin), None),
        )
        .await;
        diff.assert_status(200);
        (diff.body["rows"].as_array().expect("rows").iter())
            .filter(|row| row["kind"] == "reservation")
            .map(|row| {
                let text = |field: &str| row[field].as_str().unwrap_or_default().to_owned();
                (text("item"), text("action"), text("reason"))
            })
            .collect()
    }

    /// A person's host `name` with `eth0` of `mac` (none: no identity) and, when given, its
    /// address `ip`; the host's and the interface's ids.
    async fn person_host(
        &self,
        name: &str,
        mac: Option<&str>,
        ip: Option<&str>,
    ) -> (HostId, InterfaceId) {
        let (host, interface) = (HostId::generate(), InterfaceId::generate());
        let eth0 = json!({ "id": interface, "name": "eth0", "mac": mac });
        let args = json!({ "id": host, "name": name, "mode": "static", "interfaces": [eth0] });
        let mut commands = vec![json!({ "op": "create_host", "args": args })];
        if let Some(ip) = ip {
            let args = json!({ "ip": ip, "interface": interface });
            commands.push(json!({ "op": "create_address", "args": args }));
        }
        self.person_ipam(Value::Array(commands)).await;
        (host, interface)
    }
}

/// An interface as a test compares it: its name, its identifier (its MAC address, else its
/// client identifier, else Windows' key), its addresses with status.
type Shaped = (String, Option<String>, Vec<String>);

/// Windows' key `00:00:5e:00:53:<last>` as [`shape`] shows it.
fn marked(last: u8) -> String {
    format!("windows-key 00005e0053{last:02x}")
}

/// The host, its one interface's identifier and its addresses with their status.
fn shape((host, interfaces): &Held) -> (String, Vec<Shaped>) {
    let interfaces = (interfaces.iter())
        .map(|(interface, addresses)| {
            let addresses = addresses
                .iter()
                .map(|a| format!("{} {:?}", a.ip, a.status))
                .collect();
            let hex = tenko_core::serde_util::to_hex;
            let id = (interface.mac.map(|mac| mac.to_string()))
                .or_else(|| {
                    (interface.client_id.as_ref()).map(|id| format!("client-id {}", hex(&id.0)))
                })
                .or_else(|| {
                    (interface.windows_key.as_ref())
                        .map(|key| format!("windows-key {}", hex(&key.0)))
                });
            (interface.name.clone(), id, addresses)
        })
        .collect();
    (format!("{} {:?}", host.name, host.mode), interfaces)
}

/// C1: before the run's prefix exists, a person's address at a reservation's IP is seen: a
/// person's address on an interface with another MAC address is the operator's decision,
/// and a person's address on no interface is an attach, which this preparation never
/// writes; neither is rebound.
#[tokio::test]
async fn a_first_prepare_never_rebinds_a_persons_address() {
    let run = run().await;
    run.person_prefix("192.0.2.0/23", PrefixRole::Supernet)
        .await;
    run.person_host("nas01", Some("00:00:5e:00:53:02"), Some("192.0.2.10"))
        .await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, None)]))
        .await;
    let before = run.revision();
    run.prepare()
        .await
        .assert_problem(409, "migrate.takeover.diff");
    assert_eq!(run.revision(), before, "nothing is written");

    let run = self::run().await;
    run.person_prefix("192.0.2.0/23", PrefixRole::Supernet)
        .await;
    let loose = json!({ "op": "create_address", "args": { "ip": "192.0.2.10" } });
    run.person_ipam(json!([loose])).await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("printer01"))]))
        .await;
    prefix_of(&run.prepare().await);
    assert!(
        run.host("printer01").await.is_none(),
        "an attach is not written"
    );
    assert_eq!(
        run.reservation_rows().await,
        [("192.0.2.10".to_owned(), "attach".to_owned())]
    );
    let view = run.view().await;
    let addresses = view
        .scan_typed(&ADDRESSES, KeyRange::all(), usize::MAX, false)
        .expect("read");
    assert!(
        addresses
            .iter()
            .all(|(_, address, _)| address.interface.is_none())
    );
}

/// A new reservation becomes a host of mode `reserved` with `eth0` of the MAC address and
/// the address active, the run's own; switched on, the scope's image serves it.
#[tokio::test]
async fn the_prepare_creates_a_reserved_host_per_new_reservation_and_the_image_serves_it() {
    let run = run().await;
    let reservations = json!([
        reservation("192.0.2.10", 1, Some("printer01")),
        reservation("192.0.2.11", 2, None)
    ]);
    run.reserve(2, reservations).await;
    let prefix = prefix_of(&run.prepare().await);
    let printer = run.host("printer01").await.expect("a host");
    let expected = (
        "printer01 Reserved".to_owned(),
        vec![(
            "eth0".to_owned(),
            Some(marked(1)),
            vec!["192.0.2.10 Active".to_owned()],
        )],
    );
    assert_eq!(shape(&printer), expected);
    assert_eq!(
        printer.0.meta.created.by.delegation(),
        Some(run.id),
        "the run's own"
    );
    assert!(run.host("dhcp-192-0-2-11").await.is_some());
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
    run.person_changes(prefix, switched(true)).await;
    let view = run.view().await;
    let data = load::data(view.as_ref(), false).expect("rows");
    let image = tenko_dhcp::config::image::build(&data).image;
    let served = image.reserved_at(prefix, "192.0.2.10".parse().expect("an address"));
    assert_eq!(served.map(|r| r.host), Some(printer.0.id));
}

/// A reservation inside the pool is the reserved client's: the allocator never gives its
/// address to another client.
#[tokio::test]
async fn a_reservation_inside_the_pool_is_never_offered_to_another_client() {
    use tenko_dhcp::{
        allocator::{AdmitAll, NoOffers, Request, SingleNode},
        lease::MemLeaseTable,
    };
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.150", 3, Some("tv"))]))
        .await;
    let prefix = prefix_of(&run.prepare().await);
    run.person_changes(prefix, switched(true)).await;
    let view = run.view().await;
    let image =
        tenko_dhcp::config::image::build(&load::data(view.as_ref(), false).expect("rows")).image;
    let scope = image.scope(prefix).expect("served");
    let (leases, other) = (MemLeaseTable::default(), [1, 0, 0, 0x5e, 0, 0x53, 0x77]);
    let request = Request {
        image: &image,
        scope,
        identity: &other,
        hardware: &other,
        admission: &AdmitAll,
        requested: Some("192.0.2.150".parse().expect("an address")),
        leases: &leases,
        offers: &NoOffers,
        ownership: &SingleNode,
        now: Timestamp::now(),
    };
    assert!(!request.is_free(scope, "192.0.2.150".parse().expect("an address")));
    assert!(
        request.is_free(scope, "192.0.2.151".parse().expect("an address")),
        "the pool serves"
    );
}

/// A second prepare of an unchanged snapshot writes nothing.
#[tokio::test]
async fn a_second_prepare_of_an_unchanged_snapshot_writes_nothing() {
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("printer01"))]))
        .await;
    let first = prefix_of(&run.prepare().await);
    let before = run.revision();
    let again = prefix_of(&run.prepare().await);
    assert_eq!((again, run.revision()), (first, before));
}

/// Names arrive lowercased from the exporter; an underscore survives and a fully qualified
/// name stays whole, no zone added.
#[tokio::test]
async fn an_underscore_name_survives_lowercased_and_an_fqdn_stays_whole() {
    let run = run().await;
    let reservations = json!([
        reservation("192.0.2.10", 1, Some("esp_3a1f2b")),
        reservation("192.0.2.11", 2, Some("nas01.corp.example.test"))
    ]);
    run.reserve(2, reservations).await;
    prefix_of(&run.prepare().await);
    assert!(run.host("esp_3a1f2b").await.is_some());
    assert!(run.host("nas01.corp.example.test").await.is_some());
    assert!(run.host("nas01").await.is_none(), "the name is not cut");
}

/// M4: two reservations with one name: the lower address takes it, the other the fallback.
#[tokio::test]
async fn two_reservations_with_one_name_get_the_fallback_in_address_order() {
    let run = run().await;
    run.reserve(
        2,
        json!([
            reservation("192.0.2.11", 2, Some("printer01")),
            reservation("192.0.2.10", 1, Some("printer01"))
        ]),
    )
    .await;
    prefix_of(&run.prepare().await);
    let addresses = |held: Held| shape(&held).1[0].2.clone();
    assert_eq!(
        addresses(run.host("printer01").await.expect("a host")),
        ["192.0.2.10 Active"]
    );
    assert_eq!(
        addresses(run.host("dhcp-192-0-2-11").await.expect("a host")),
        ["192.0.2.11 Active"]
    );
}

/// A name never moves: a lower address that Windows adds later with a run host's name gets
/// the fallback, and the run host keeps its name.
#[tokio::test]
async fn a_lower_address_with_a_run_hosts_name_gets_the_fallback_and_no_name_moves() {
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.20", 2, Some("nas01"))]))
        .await;
    prefix_of(&run.prepare().await);
    run.reserve(
        3,
        json!([
            reservation("192.0.2.10", 1, Some("nas01")),
            reservation("192.0.2.20", 2, Some("nas01"))
        ]),
    )
    .await;
    prefix_of(&run.prepare().await);
    let addresses = |held: Held| shape(&held).1[0].2.clone();
    assert_eq!(
        addresses(run.host("nas01").await.expect("a host")),
        ["192.0.2.20 Active"]
    );
    assert_eq!(
        addresses(run.host("dhcp-192-0-2-10").await.expect("a host")),
        ["192.0.2.10 Active"]
    );
}

/// H2: the reservation the mirror dropped is deleted without cascade. Its address goes; the
/// run's interface stays while it holds another address (a person's, in another network, as
/// another scope's would), and the run's host stays while it holds a person's interface,
/// which a person may add without changing the host.
#[tokio::test]
async fn an_own_deletion_keeps_the_other_scopes_address_and_a_persons_interface() {
    let run = run().await;
    run.reserve(
        2,
        json!([
            reservation("192.0.2.10", 1, Some("nas01")),
            reservation("192.0.2.11", 2, Some("nas02"))
        ]),
    )
    .await;
    prefix_of(&run.prepare().await);
    run.person_prefix("198.51.100.0/24", PrefixRole::Network)
        .await;
    let (nas01, _) = run.host("nas01").await.expect("a host");
    let eth0 = run.host("nas01").await.expect("a host").1[0].0.id;
    let elsewhere =
        json!({ "op": "create_address", "args": { "ip": "198.51.100.10", "interface": eth0 } });
    run.person_ipam(json!([elsewhere])).await;
    let (nas02, _) = run.host("nas02").await.expect("a host");
    let eth1 = json!({ "op": "create_interface", "args": { "host": nas02.id, "name": "eth1" } });
    run.person_ipam(json!([eth1])).await;
    run.sit_again().await;
    run.reserve(3, json!([])).await;
    prefix_of(&run.prepare().await);
    let kept = run.host("nas01").await.expect("the run's host stays");
    assert_eq!(kept.0.id, nas01.id);
    assert_eq!(
        shape(&kept).1,
        [(
            "eth0".to_owned(),
            Some(marked(1)),
            vec!["198.51.100.10 Active".to_owned()]
        )]
    );
    let kept = run.host("nas02").await.expect("the run's host stays");
    assert_eq!(
        shape(&kept).1,
        [("eth1".to_owned(), None, Vec::new())],
        "eth0 goes with its last address, eth1 stays"
    );
}

/// A reservation the mirror dropped whose interface and host the run made and nobody else
/// changed goes whole: the address, the interface and the host.
#[tokio::test]
async fn an_own_deletion_removes_the_runs_empty_interface_and_host() {
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("nas01"))]))
        .await;
    prefix_of(&run.prepare().await);
    run.sit_again().await;
    run.reserve(3, json!([])).await;
    prefix_of(&run.prepare().await);
    assert!(run.host("nas01").await.is_none());
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// A missing name, an invalid one (the exporter sends none) and one another host holds fall
/// back to the address.
#[tokio::test]
async fn a_missing_invalid_or_taken_name_falls_back_to_the_address() {
    let run = run().await;
    run.person_host("nas01", None, None).await;
    run.reserve(
        2,
        json!([
            reservation("192.0.2.10", 1, None),
            reservation("192.0.2.11", 2, Some("nas01"))
        ]),
    )
    .await;
    prefix_of(&run.prepare().await);
    assert!(run.host("dhcp-192-0-2-10").await.is_some());
    assert!(run.host("dhcp-192-0-2-11").await.is_some());
    let (person, interfaces) = run.host("nas01").await.expect("the person's host");
    assert_eq!(
        (person.mode, interfaces[0].1.len()),
        (tenko_core::ipam::AssignmentMode::Static, 0)
    );
}

/// The Windows description goes to a host the run creates.
#[tokio::test]
async fn the_description_goes_to_a_new_host() {
    let run = run().await;
    let mut printer = reservation("192.0.2.10", 1, Some("printer01"));
    printer["description"] = json!("rack 2, second floor");
    run.reserve(2, json!([printer])).await;
    prefix_of(&run.prepare().await);
    let (host, _) = run.host("printer01").await.expect("a host");
    assert_eq!(
        host.meta.description.as_deref(),
        Some("rack 2, second floor")
    );
}

/// The run's own host follows Windows in a later sitting: a changed name (free), description
/// and MAC address.
#[tokio::test]
async fn own_rows_follow_a_changed_name_description_and_mac() {
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("printer01"))]))
        .await;
    prefix_of(&run.prepare().await);
    let (before, _) = run.host("printer01").await.expect("a host");
    let mut changed = reservation("192.0.2.10", 9, Some("printer02"));
    changed["description"] = json!("moved to rack 3");
    run.reserve(3, json!([changed])).await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    assert!(run.host("printer01").await.is_none());
    let after = run.host("printer02").await.expect("renamed");
    assert_eq!(after.0.id, before.id, "the same host");
    assert_eq!(after.0.meta.description.as_deref(), Some("moved to rack 3"));
    assert_eq!(
        shape(&after).1,
        [(
            "eth0".to_owned(),
            Some(marked(9)),
            vec!["192.0.2.10 Active".to_owned()]
        )]
    );
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// An attach to a person's host is a row only: the prepare changes nothing of the person's
/// host, interface or address.
#[tokio::test]
async fn a_link_row_is_never_written_by_2a() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    run.person_host("nas01", None, Some("192.0.2.10")).await;
    let before = run.host("nas01").await.expect("a host");
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("nas01"))]))
        .await;
    prefix_of(&run.prepare().await);
    let after = run.host("nas01").await.expect("a host");
    assert_eq!(shape(&after), shape(&before));
    assert_eq!(after.0.meta.revision, before.0.meta.revision);
    assert_eq!(
        run.reservation_rows().await,
        [("192.0.2.10".to_owned(), "attach".to_owned())]
    );
}

/// A person's network at, around or inside the plan's network, the run's scope a person
/// switched on and a person's scope on the run's prefix are refused, and nothing is written;
/// IPAM's refusal names no object of the person to the run's session, while a person's own
/// IPAM refusal keeps its parameters.
#[tokio::test]
async fn a_prepare_never_takes_or_overlaps_what_a_person_made() {
    for cidr in ["192.0.2.0/24", "192.0.0.0/16", "192.0.2.128/25"] {
        let run = run().await;
        run.person_prefix(cidr, PrefixRole::Network).await;
        let before = run.revision();
        let reply = run.prepare().await;
        reply.assert_problem(409, "ipam.prefix.overlap");
        let named = (&reply.body["params"], &reply.body["errors"]);
        assert_eq!(named, (&Value::Null, &Value::Null), "{}", reply.text);
        assert!(!reply.text.contains(cidr), "{}", reply.text);
        assert_eq!(run.revision(), before, "{cidr}");
    }
    let run = run().await;
    let prefix = prefix_of(&run.prepare().await);
    run.person_changes(prefix, switched(true)).await;
    run.store(envelope(2, |envelope| {
        pool(envelope, "192.0.2.100", "192.0.2.149");
    }))
    .await;
    let before = run.revision();
    let reply = run.prepare().await;
    reply.assert_problem(409, "migrate.takeover.scope_enabled");
    assert_eq!(run.revision(), before);
    let person = run.person().await;
    let config = run.config();
    config
        .delete_scope(&person, prefix, None)
        .await
        .expect("deleted");
    config
        .create_scope(&person, new_scope(prefix))
        .await
        .expect("theirs");
    let before = run.revision();
    run.prepare().await.assert_problem(409, "dhcp.scope.exists");
    assert_eq!(run.revision(), before);

    let run = self::run().await;
    prefix_of(&run.prepare().await);
    let address = json!({ "op": "create_address", "args": { "ip": "192.0.2.70" } });
    run.person_ipam(json!([address])).await;
    let reply = run.remove(Cookie(&run.admin)).await;
    reply.assert_problem(409, "ipam.in_use");
    assert_eq!(reply.body["params"]["count"], "1", "{}", reply.text);
}

fn switched(enabled: bool) -> ScopeChange {
    ScopeChange {
        enabled: Some(enabled),
        ..ScopeChange::default()
    }
}

fn described() -> ScopeChange {
    ScopeChange {
        description: Some("a person's".to_owned()),
        ..ScopeChange::default()
    }
}

/// A newer snapshot with an added exclusion, a changed range and another lease time
/// rebuilds the run's untouched scope in a later sitting, and the diff holds none of the five
/// kinds after it; the sitting that prepared it is refused the rebuild, and nothing is written.
#[tokio::test]
async fn a_newer_snapshot_rebuilds_the_runs_untouched_scope_in_a_later_sitting() {
    let run = run().await;
    let first = prefix_of(&run.prepare().await);
    run.store(envelope(2, |envelope| {
        pool(envelope, "192.0.2.100", "192.0.2.189");
        let scope = &mut envelope["dhcp"]["scopes"][0];
        scope["lease_secs"] = json!(86_400);
        let added = json!({ "first": "192.0.2.150", "last": "192.0.2.159" });
        scope["exclusions"]
            .as_array_mut()
            .expect("exclusions")
            .push(added);
    }))
    .await;
    let before = run.revision();
    assert_refused(&run.prepare().await, "condition");
    assert_eq!(run.revision(), before);
    run.sit_again().await;
    let second = prefix_of(&run.prepare().await);
    assert_ne!(second, first);
    let expected = r#"Some(86400) ["192.0.2.100-192.0.2.189"] ["192.0.2.100-192.0.2.109", "192.0.2.150-192.0.2.159"]"#;
    assert_eq!(run.scope_of(second).await, expected);
    assert_eq!(run.written_rows().await, Vec::<String>::new());
}

/// After a failure between the IPAM batch and the scope's batch, the prepare of a later
/// sitting (the operator's rerun) rebuilds the prefix from the newest snapshot and creates the
/// scope; the scope's batch of the first prepare, when it comes after that, answers 404
/// `ipam.not_found` and writes nothing, so one scope holds each exclusion once.
#[tokio::test]
async fn a_rerun_after_a_failure_between_the_batches_completes_the_scope() {
    let run = run().await;
    let own = run.own().await;
    let config = run.config();
    let crashed = prefix_of(&run.prepare().await);
    let failed = config.delete_scope(&own, crashed, None);
    failed.await.expect("the prefix without its scope");
    run.store(envelope(2, |envelope| {
        pool(envelope, "192.0.2.100", "192.0.2.149");
    }))
    .await;
    run.sit_again().await;
    let prefix = prefix_of(&run.prepare().await);
    assert_ne!(prefix, crashed);
    let exclusions = [(ip("192.0.2.100"), ip("192.0.2.109"))];
    let late = config.create_scope_with(&own, new_scope(crashed), &exclusions);
    let late = late.await.expect_err("the first prepare's second batch");
    assert!(late.is("ipam.not_found"), "{late:?}");
    let expected = r#"Some(691200) ["192.0.2.100-192.0.2.149"] ["192.0.2.100-192.0.2.109"]"#;
    assert_eq!(run.scope_of(prefix).await, expected);
    let view = run.view().await;
    assert!(view.get_typed(&SCOPES, &crashed).expect("read").is_none());
    assert_eq!(run.written_rows().await, Vec::<String>::new());
}

/// A change of the run's scope of `prefix` by someone else, by `how`.
#[allow(
    clippy::too_many_lines,
    reason = "one arm per kind of change, read top to bottom"
)]
async fn touch(run: &Run, prefix: PrefixId, how: &str) {
    let person = run.person().await;
    let config = run.config();
    let view = run.view().await;
    let range = load::ranges_of(view.as_ref(), prefix).expect("ranges")[0]
        .0
        .id;
    let system = |batch: WriteBatch| run.env.store.propose(batch);
    let patch = |op: &str, id: Value| json!([{ "op": op, "args": { "id": id, "patch": { "description": "a person's" } } }]);
    match how {
        "option set" => {
            let set = config.set_option_set(
                &person,
                OptionOwner::Scope(prefix),
                vec![dns_option()],
                None,
            );
            set.await.expect("a person's options");
        }
        "exclusion" => {
            let made = config.create_exclusion(
                &person,
                prefix,
                ip("192.0.2.190"),
                ip("192.0.2.199"),
                None,
            );
            made.await.expect("a person's exclusion");
        }
        "exclusion deleted" => {
            let rows = ConfigService::exclusions(view.as_ref(), prefix).expect("exclusions");
            let deleted = config.delete_exclusion(&person, prefix, rows[0].exclusion.id, None);
            deleted.await.expect("the run's exclusion deleted");
        }
        "exclusion row" => {
            // Written outside the configuration service, which records it on the scope.
            let by = Principal::system(SystemComponent::Api);
            let exclusion = ExclusionRange {
                id: ExclusionId::generate(),
                scope: prefix,
                first: ip("192.0.2.190"),
                last: ip("192.0.2.199"),
                description: None,
                created: Stamp::new(Timestamp::now(), by.clone()),
            };
            let mut batch = WriteBatch::new(by, Timestamp::now());
            let key = (prefix, exclusion.id);
            batch
                .put_typed(&EXCLUSIONS, &key, &exclusion)
                .expect("encode");
            system(batch).await.expect("commit");
        }
        "described" => run.person_changes(prefix, described()).await,
        "switched" => {
            run.person_changes(prefix, switched(true)).await;
            run.person_changes(prefix, switched(false)).await;
        }
        "prefix described" => run.person_ipam(patch("update_prefix", json!(prefix))).await,
        "range described" => run.person_ipam(patch("update_range", json!(range))).await,
        "range deleted" => {
            let delete = IpamCommand::Delete {
                object: range.into(),
                expected: None,
                cascade: false,
            };
            run.ipam(&person, &[delete]).await;
        }
        "address" => {
            let args = json!({ "ip": "192.0.2.70" });
            run.person_ipam(json!([{ "op": "create_address", "args": args }]))
                .await;
        }
        "reserved host" => {
            let interface = InterfaceId::generate();
            let card = json!({ "id": interface, "name": "eth0", "mac": "00:00:5e:00:53:02" });
            let host = json!({ "name": "printer", "mode": "reserved", "interfaces": [card] });
            let address = json!({ "ip": "192.0.2.60", "interface": interface });
            run.person_ipam(json!([
                { "op": "create_host", "args": host },
                { "op": "create_address", "args": address }
            ]))
            .await;
        }
        "pool settings" => {
            let change = PoolChange {
                lease: Some(LeaseTimes::fixed(600)),
                ..PoolChange::default()
            };
            let set = config.set_pool(&person, range, change, None);
            set.await.expect("a person's pool settings");
        }
        "policy" => {
            let policy = NewPolicy {
                name: "uefi".to_owned(),
                scope: Some(prefix),
                order: None,
                enabled: None,
                condition: Condition {
                    join: Join::And,
                    terms: vec![Term::Match(Match::Architecture { code: 7 })],
                },
                action: PolicyAction::default(),
                description: None,
            };
            config
                .create_policy(&person, policy)
                .await
                .expect("a person's policy");
        }
        _ => {
            let (row, _) = view
                .get_typed(&PREFIXES, &prefix)
                .expect("read")
                .expect("a row");
            let now = Timestamp::now();
            let ends = now.checked_add(Duration::from_secs(86_400));
            let lease: tenko_core::dhcp::Lease = serde_json::from_value(json!({
                "addr": "192.0.2.120", "vrf": row.vrf, "scope": prefix,
                "client": { "htype": 1, "chaddr": "00005e005301" }, "state": "active",
                "cltt": now, "ends": ends.expect("a time"), "node": 1
            }))
            .expect("a lease");
            let key = (row.vrf, "192.0.2.120".parse().expect("an address"));
            let mut batch =
                WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
            batch.put_typed(&LEASES, &key, &lease).expect("encode");
            system(batch).await.expect("commit");
        }
    }
}

/// A scope someone else touched in any way the run did not write, the deletion of what the
/// run wrote included, is neither rebuilt nor removed by a later sitting of the run: each
/// answers 409 naming the kind of object, and nothing is written; a person removes it. A
/// person's addresses under a supernet move into the run's prefix and back.
#[tokio::test]
async fn a_scope_someone_else_touched_is_neither_rebuilt_nor_removed_by_the_run() {
    let run = run().await;
    run.person_prefix("192.0.0.0/16", PrefixRole::Supernet)
        .await;
    let cases = [
        ("option set", "option set"),
        ("exclusion", "scope"),
        ("exclusion deleted", "scope"),
        ("exclusion row", "exclusion"),
        ("described", "scope"),
        ("switched", "scope"),
        ("prefix described", "prefix"),
        ("range described", "range"),
        ("range deleted", "range"),
        ("address", "address"),
        ("reserved host", "address"),
        ("pool settings", "pool settings"),
        ("policy", "policy"),
        // Last: the lease stays when the scope goes.
        ("leased", "leases"),
    ];
    for (sequence, (how, item)) in (2_u64..).zip(cases) {
        let prefix = prefix_of(&run.prepare().await);
        run.sit_again().await;
        touch(&run, prefix, how).await;
        run.store(envelope(sequence, |envelope| {
            envelope["dhcp"]["scopes"][0]["lease_secs"] = json!(3_600 * sequence);
        }))
        .await;
        let before = run.revision();
        let rebuild = run.prepare().await;
        rebuild.assert_problem(409, "migrate.takeover.diff");
        assert_eq!(
            rebuild.body["params"]["item"], item,
            "{how}: {}",
            rebuild.text
        );
        let removal = run.remove(Bearer(&run.secret)).await;
        removal.assert_problem(409, "migrate.takeover.scope_enabled");
        assert_eq!(
            removal.body["params"]["item"], item,
            "{how}: {}",
            removal.text
        );
        assert_eq!(run.revision(), before, "{how}");
        run.remove(Cookie(&run.admin)).await.assert_status(204);
    }
}

/// The run removes its disabled, untouched scope with its prefix in a later sitting, not in
/// the one that prepared it, and a new prepare passes; a person's address under a supernet
/// moves into the run's prefix and back. Its session is refused an enabled scope, a person's
/// prefix (the 404 of a missing one) and past five minutes.
#[tokio::test]
async fn a_run_removes_its_switched_off_scope_only() {
    let run = run().await;
    let supernet = run
        .person_prefix("192.0.0.0/16", PrefixRole::Supernet)
        .await;
    let address = AddressId::generate();
    let input = json!({ "id": address, "ip": "192.0.2.50" });
    run.person_ipam(json!([{ "op": "create_address", "args": input }]))
        .await;
    let held_by = async || {
        let view = run.view().await;
        let (row, _) = view
            .get_typed(&ADDRESSES, &address)
            .expect("read")
            .expect("a row");
        (row.prefix, row.ip)
    };
    let prefix = prefix_of(&run.prepare().await);
    assert_eq!(held_by().await.0, prefix);
    let before = run.revision();
    assert_refused(&run.remove(Bearer(&run.secret)).await, "condition");
    assert_eq!(run.revision(), before);
    run.sit_again().await;
    run.remove(Bearer(&run.secret)).await.assert_status(204);
    assert_eq!(held_by().await, (supernet, ip("192.0.2.50")));
    let view = run.view().await;
    assert!(view.get_typed(&SCOPES, &prefix).expect("read").is_none());
    let (row, _) = view
        .get_typed(&PREFIXES, &prefix)
        .expect("read")
        .expect("a row");
    assert!(row.meta.is_deleted());

    let prefix = prefix_of(&run.prepare().await);
    run.sit_again().await;
    run.person_changes(prefix, switched(true)).await;
    for credential in [Bearer(&run.secret), Cookie(&run.admin)] {
        let reply = run.remove(credential).await;
        reply.assert_problem(409, "migrate.takeover.scope_enabled");
        let detail = reply.body["detail"].as_str().expect("a detail");
        assert!(detail.contains("switched on"), "{detail}");
    }
    let person = run.person().await;
    let config = run.config();
    config
        .delete_scope(&person, prefix, None)
        .await
        .expect("deleted");
    run.remove(Cookie(&run.admin)).await.assert_status(204);
    let missing = run.remove(Bearer(&run.secret)).await;
    missing.assert_problem(404, "dhcp.scope.not_found");
    run.person_prefix("192.0.2.0/24", PrefixRole::Network).await;
    let theirs = run.remove(Bearer(&run.secret)).await;
    assert_eq!(theirs.text, missing.text);
    approve_at(&run.env, &run.secret, six_minutes_ago()).await;
    assert_refused(&run.remove(Bearer(&run.secret)).await, "condition");
}

/// A sitting never rebuilds or removes the scope its own session prepared, also when the
/// prefix's stamp lies up to the clock tolerance before the approval (a clock set back); a
/// later sitting rebuilds it.
#[tokio::test]
async fn a_sitting_never_rebuilds_or_removes_the_scope_its_session_prepared() {
    let run = run().await;
    let prefix = prefix_of(&run.prepare().await);
    run.store(envelope(2, |envelope| {
        pool(envelope, "192.0.2.100", "192.0.2.149");
    }))
    .await;
    let approved = Timestamp::now();
    approve_at(&run.env, &run.secret, approved).await;
    let view = run.view().await;
    let (mut row, _) = (view.get_typed(&PREFIXES, &prefix).expect("read")).expect("a row");
    row.meta.created.at = approved
        .checked_sub(Duration::from_secs(3))
        .expect("a time");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(&PREFIXES, &prefix, &row).expect("encode");
    run.env.store.propose(batch).await.expect("commit");
    let before = run.revision();
    assert_refused(&run.prepare().await, "condition");
    assert_refused(&run.remove(Bearer(&run.secret)).await, "condition");
    assert_eq!(run.revision(), before);
    run.sit_again().await;
    assert_ne!(prefix_of(&run.prepare().await), prefix);
}

impl Run {
    /// The run's own host `name`, reserved, with one interface per `(name, mac, addresses)`,
    /// written as the run's session writes.
    async fn run_host(&self, name: &str, interfaces: &[(&str, &str, &[&str])]) {
        let host = HostId::generate();
        let mut commands = vec![
            json!({ "op": "create_host", "args": { "id": host, "name": name, "mode": "reserved" } }),
        ];
        for (interface_name, mac, addresses) in interfaces {
            let interface = InterfaceId::generate();
            let args = json!({ "id": interface, "host": host, "name": interface_name, "mac": mac });
            commands.push(json!({ "op": "create_interface", "args": args }));
            for ip in *addresses {
                let args = json!({ "ip": ip, "interface": interface, "status": "active" });
                commands.push(json!({ "op": "create_address", "args": args }));
            }
        }
        let commands: Vec<IpamCommand> =
            serde_json::from_value(Value::Array(commands)).expect("commands");
        self.ipam(&self.own().await, &commands).await;
    }
}

/// H2 over the whole plan: the run's interface whose every address Windows dropped goes, and
/// so does its host, though no single dropped reservation was the interface's last.
#[tokio::test]
async fn two_dropped_reservations_on_one_run_interface_take_the_interface_and_the_host() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    run.run_host(
        "nas01",
        &[("eth0", "00:00:5e:00:53:01", &["192.0.2.10", "192.0.2.11"])],
    )
    .await;
    assert_eq!(run.reservation_rows().await.len(), 2, "two removals");
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    assert!(
        run.host("nas01").await.is_none(),
        "no host, interface or address is left"
    );
    let view = run.view().await;
    let addresses = view
        .scan_typed(&ADDRESSES, KeyRange::all(), usize::MAX, false)
        .expect("read");
    assert!(
        addresses
            .iter()
            .all(|(_, address, _)| address.meta.is_deleted())
    );
}

/// The sibling: two interfaces of one run host, each losing its reservation in one diff.
#[tokio::test]
async fn dropped_reservations_on_two_run_interfaces_take_the_host() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let interfaces: [(&str, &str, &[&str]); 2] = [
        ("eth0", "00:00:5e:00:53:01", &["192.0.2.10"]),
        ("eth1", "00:00:5e:00:53:02", &["192.0.2.11"]),
    ];
    run.run_host("nas01", &interfaces).await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    assert!(
        run.host("nas01").await.is_none(),
        "no host, interface or address is left"
    );
}

impl Run {
    /// The run's scope with the reservations a (192.0.2.10) and b (192.0.2.150) prepared, in a
    /// later sitting; the prefix.
    async fn reserved_scope(&self) -> PrefixId {
        self.reserve(
            2,
            json!([
                reservation("192.0.2.10", 1, Some("a")),
                reservation("192.0.2.150", 2, Some("b"))
            ]),
        )
        .await;
        let prefix = prefix_of(&self.prepare().await);
        self.sit_again().await;
        prefix
    }

    /// A newer snapshot with another pool and the same reservations, which rebuilds the scope.
    async fn new_pool(&self, sequence: u64) {
        self.store(envelope(sequence, |envelope| {
            pool(envelope, "192.0.2.100", "192.0.2.189");
            envelope["dhcp"]["scopes"][0]["reservations"] = json!([
                reservation("192.0.2.10", 1, Some("a")),
                reservation("192.0.2.150", 2, Some("b"))
            ]);
        }))
        .await;
    }

    /// The reservations the image of the scope serves, switched on, as (address, host name).
    async fn served(&self, prefix: PrefixId) -> Vec<(String, String)> {
        self.person_changes(prefix, switched(true)).await;
        let view = self.view().await;
        let data = load::data(view.as_ref(), false).expect("rows");
        let image = tenko_dhcp::config::image::build(&data).image;
        let mut served: Vec<_> = (image.reservations().iter())
            .filter(|r| r.scope == prefix)
            .map(|r| (r.addr.to_string(), data.hosts[&r.host].name.to_string()))
            .collect();
        served.sort();
        served
    }
}

/// The rebuild of a run scope that holds the run's reservations, with no prefix around it:
/// the run's reservations are deleted before the prefix and created again from the
/// snapshot, as new hosts, and the rebuilt scope serves the same reservations once each.
/// Before, the prefix's deletion refused (`ipam.in_use`) after the scope was gone, and every
/// rerun failed the same way.
#[tokio::test]
async fn a_rebuild_without_a_parent_prefix_recreates_the_runs_reservations() {
    let run = run().await;
    let first = run.reserved_scope().await;
    let (old, _) = run.host("a").await.expect("a host");
    run.new_pool(3).await;
    let rebuilt = prefix_of(&run.prepare().await);
    assert_ne!(rebuilt, first);
    let (new, _) = run.host("a").await.expect("a host");
    assert_ne!(new.id, old.id, "a new host, its history starting again");
    let hosts = run
        .view()
        .await
        .scan_typed(&HOSTS, KeyRange::all(), usize::MAX, false)
        .expect("read");
    assert_eq!(
        hosts
            .iter()
            .filter(|(_, host, _)| !host.meta.is_deleted())
            .count(),
        2,
        "nothing duplicated"
    );
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
    let before = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), before, "a second prepare writes nothing");
    let expected = [
        ("192.0.2.10".to_owned(), "a".to_owned()),
        ("192.0.2.150".to_owned(), "b".to_owned()),
    ];
    assert_eq!(run.served(rebuilt).await, expected);
}

/// With a person's prefix around the scope the rebuild ends the same: the run's reservations
/// created again, not moved, while a person's address of the scope moves to the parent and
/// back into the rebuilt prefix as before.
#[tokio::test]
async fn a_rebuild_with_a_parent_prefix_recreates_the_runs_reservations_and_keeps_a_persons_address()
 {
    let run = run().await;
    run.person_prefix("192.0.0.0/16", PrefixRole::Supernet)
        .await;
    let address = AddressId::generate();
    run.person_ipam(
        json!([{ "op": "create_address", "args": { "id": address, "ip": "192.0.2.70" } }]),
    )
    .await;
    run.reserved_scope().await;
    run.new_pool(3).await;
    let rebuilt = prefix_of(&run.prepare().await);
    let view = run.view().await;
    let (theirs, _) = view
        .get_typed(&ADDRESSES, &address)
        .expect("read")
        .expect("a row");
    assert_eq!((theirs.prefix, theirs.meta.is_deleted()), (rebuilt, false));
    let expected = [
        ("192.0.2.10".to_owned(), "a".to_owned()),
        ("192.0.2.150".to_owned(), "b".to_owned()),
    ];
    assert_eq!(run.served(rebuilt).await, expected);
}

/// The removal of a run scope deletes the run's reservations first: no run host or address
/// is left in the parent prefix; a person's address still moves to the parent.
#[tokio::test]
async fn a_removal_deletes_the_runs_reservations_and_moves_a_persons_address() {
    let run = run().await;
    let supernet = run
        .person_prefix("192.0.0.0/16", PrefixRole::Supernet)
        .await;
    let address = AddressId::generate();
    run.person_ipam(
        json!([{ "op": "create_address", "args": { "id": address, "ip": "192.0.2.70" } }]),
    )
    .await;
    run.reserved_scope().await;
    run.remove(Cookie(&run.admin)).await.assert_status(204);
    assert!(run.host("a").await.is_none() && run.host("b").await.is_none());
    let view = run.view().await;
    let (theirs, _) = view
        .get_typed(&ADDRESSES, &address)
        .expect("read")
        .expect("a row");
    assert_eq!(theirs.prefix, supernet);
    let live = view
        .scan_typed(&ADDRESSES, KeyRange::all(), usize::MAX, false)
        .expect("read");
    assert_eq!(
        live.iter().filter(|(_, a, _)| !a.meta.is_deleted()).count(),
        1,
        "only the person's"
    );

    let run = self::run().await;
    run.reserved_scope().await;
    run.remove(Cookie(&run.admin)).await.assert_status(204);
    assert!(run.host("a").await.is_none(), "without a parent prefix too");
}

/// The deletions go in chunks before the scope: a failure after some of them leaves fewer
/// reservations and the scope, and one after all of them leaves the scope alone; from each
/// state the rerun completes (here the run's session deletes what a chunk would have).
#[tokio::test]
async fn a_rebuild_completes_after_a_failure_between_the_deletions_and_the_scope() {
    for gone in [&["b"][..], &["a", "b"][..]] {
        let run = run().await;
        run.reserved_scope().await;
        let mut commands = Vec::new();
        for name in gone {
            let (host, interfaces) = run.host(name).await.expect("a host");
            for (interface, addresses) in &interfaces {
                commands.extend(addresses.iter().map(|a| json!({ "op": "delete", "args": { "object": { "kind": "address", "id": a.id } } })));
                commands.push(json!({ "op": "delete", "args": { "object": { "kind": "interface", "id": interface.id } } }));
            }
            commands.push(
                json!({ "op": "delete", "args": { "object": { "kind": "host", "id": host.id } } }),
            );
        }
        let commands: Vec<IpamCommand> =
            serde_json::from_value(Value::Array(commands)).expect("commands");
        run.ipam(&run.own().await, &commands).await;
        run.new_pool(3).await;
        let rebuilt = prefix_of(&run.prepare().await);
        let expected = [
            ("192.0.2.10".to_owned(), "a".to_owned()),
            ("192.0.2.150".to_owned(), "b".to_owned()),
        ];
        assert_eq!(run.served(rebuilt).await, expected, "{gone:?}");
    }
}

/// A run host that keeps a person's interface survives the rebuild's deletion (H2), with the
/// person's interface untouched. The recreated reservation then finds its Windows name held
/// by that host and takes the fallback: a second host beside the run's surviving one.
#[tokio::test]
async fn a_run_host_kept_by_a_persons_interface_survives_and_the_recreated_reservation_falls_back()
{
    let run = run().await;
    run.reserved_scope().await;
    let (kept, _) = run.host("a").await.expect("a host");
    let eth1 = json!({ "op": "create_interface", "args": { "host": kept.id, "name": "eth1" } });
    run.person_ipam(json!([eth1])).await;
    run.new_pool(3).await;
    prefix_of(&run.prepare().await);
    let survivor = run.host("a").await.expect("the run's host stays");
    assert_eq!(survivor.0.id, kept.id);
    assert_eq!(shape(&survivor).1, [("eth1".to_owned(), None, Vec::new())]);
    let fallback = run
        .host("dhcp-192-0-2-10")
        .await
        .expect("the recreated reservation");
    assert_eq!(
        shape(&fallback).1,
        [(
            "eth0".to_owned(),
            Some(marked(1)),
            vec!["192.0.2.10 Active".to_owned()]
        )]
    );
}

/// `touched` still refuses a rebuild over a run host someone else changed, before anything
/// is deleted.
#[tokio::test]
async fn a_rebuild_over_a_run_host_a_person_changed_is_refused_before_any_deletion() {
    let run = run().await;
    run.reserved_scope().await;
    let (host, _) = run.host("a").await.expect("a host");
    let rename =
        json!({ "op": "update_host", "args": { "id": host.id, "patch": { "name": "a2" } } });
    run.person_ipam(json!([rename])).await;
    run.new_pool(3).await;
    let before = run.revision();
    let reply = run.prepare().await;
    reply.assert_problem(409, "migrate.takeover.diff");
    assert_eq!(reply.body["params"]["item"], "host", "{}", reply.text);
    assert_eq!(run.revision(), before, "nothing is deleted");
}

// Fix round 1 of the reservations' writes.

/// H1: Windows moves the reservation of a run host to another address: in a later sitting
/// the run's interface and host follow it, and are not deleted with the old address; the
/// scope's other new reservation is written with it.
#[tokio::test]
async fn a_reservation_windows_moves_follows_on_the_run_host() {
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.20", 1, Some("a"))]))
        .await;
    prefix_of(&run.prepare().await);
    let (before, _) = run.host("a").await.expect("a host");
    run.reserve(
        3,
        json!([
            reservation("192.0.2.10", 1, Some("a")),
            reservation("192.0.2.30", 2, Some("c"))
        ]),
    )
    .await;
    // Within the sitting that made it, the old address is the sitting's (F163): the scope's
    // reservations wait, the new host's too, and two reservations of one client are never
    // written.
    let before_move = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), before_move, "nothing is written");
    let held = run.host("a").await.expect("a host");
    assert_eq!(shape(&held).1[0].2, ["192.0.2.20 Active"]);
    assert!(
        run.host("c").await.is_none(),
        "the scope's other rows wait too"
    );
    let rows = [
        ("192.0.2.10", "update"),
        ("192.0.2.20", "remove"),
        ("192.0.2.30", "create"),
    ];
    assert_waits(&run, CIDR, &rows).await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    assert!(run.host("c").await.is_some());
    let after = run.host("a").await.expect("the run's host stays");
    assert_eq!(after.0.id, before.id);
    assert_eq!(
        shape(&after).1,
        [(
            "eth0".to_owned(),
            Some(marked(1)),
            vec!["192.0.2.10 Active".to_owned()]
        )]
    );
    let revision = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), revision, "a second prepare writes nothing");
}

/// H2: a description with spaces at its ends is stored as IPAM stores it, and a second
/// prepare finds nothing to change.
#[tokio::test]
async fn a_description_with_spaces_at_its_ends_is_written_once() {
    let run = run().await;
    let mut printer = reservation("192.0.2.10", 1, Some("printer01"));
    printer["description"] = json!(" rack 2 ");
    run.reserve(2, json!([printer])).await;
    prefix_of(&run.prepare().await);
    let (host, _) = run.host("printer01").await.expect("a host");
    assert_eq!(host.meta.description.as_deref(), Some("rack 2"));
    let revision = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), revision, "nothing written");
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// M1: a rebuild over a run interface a person changed is refused before any deletion.
#[tokio::test]
async fn a_rebuild_over_a_run_interface_a_person_changed_is_refused_before_any_deletion() {
    let run = run().await;
    run.reserved_scope().await;
    let eth0 = run.host("a").await.expect("a host").1[0].0.id;
    let rename =
        json!({ "op": "update_interface", "args": { "id": eth0, "patch": { "name": "lan" } } });
    run.person_ipam(json!([rename])).await;
    run.new_pool(3).await;
    let before = run.revision();
    let reply = run.prepare().await;
    reply.assert_problem(409, "migrate.takeover.diff");
    assert_eq!(reply.body["params"]["item"], "interface", "{}", reply.text);
    assert_eq!(run.revision(), before, "nothing is deleted");
}

/// M2: a person's DHCP option set on a run interface keeps the interface and its host from a
/// drop, the row staying a person's `remove`, and refuses a rebuild before any deletion.
#[tokio::test]
async fn a_persons_option_set_on_a_run_interface_keeps_the_reservation() {
    let run = run().await;
    run.reserved_scope().await;
    let eth0 = run.host("a").await.expect("a host").1[0].0.id;
    let (config, person) = (run.config(), run.person().await);
    let set = config.set_option_set(&person, OptionOwner::Host(eth0), vec![dns_option()], None);
    set.await.expect("a person's options");
    run.new_pool(3).await;
    let before = run.revision();
    let reply = run.prepare().await;
    reply.assert_problem(409, "migrate.takeover.diff");
    assert_eq!(reply.body["params"]["item"], "option set", "{}", reply.text);
    assert_eq!(run.revision(), before, "nothing is deleted");

    let run = self::run().await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    prefix_of(&run.prepare().await);
    let eth0 = run.host("a").await.expect("a host").1[0].0.id;
    let (config, person) = (run.config(), run.person().await);
    let set = config.set_option_set(&person, OptionOwner::Host(eth0), vec![dns_option()], None);
    set.await.expect("a person's options");
    run.sit_again().await;
    run.reserve(3, json!([])).await;
    prefix_of(&run.prepare().await);
    assert!(
        run.host("a").await.is_some(),
        "the host with the person's options stays"
    );
    assert_eq!(
        run.reservation_rows().await,
        [("192.0.2.10".to_owned(), "remove".to_owned())]
    );
}

/// A person's edit of a run host (its name, its lock), of its interface (the name) or of its
/// address (a DNS name) makes the reservation theirs: a snapshot that drops it deletes
/// nothing, and the row stays a `remove` row.
#[tokio::test]
async fn a_persons_edit_of_a_run_object_keeps_it_from_a_drop() {
    for edit in [
        "host name",
        "host lock",
        "interface name",
        "address dns name",
    ] {
        let run = run().await;
        run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
            .await;
        prefix_of(&run.prepare().await);
        let (host, interfaces) = run.host("a").await.expect("a host");
        let (interface, addresses) = &interfaces[0];
        let (op, id, patch) = match edit {
            "host name" => ("update_host", json!(host.id), json!({ "name": "theirs" })),
            "host lock" => ("update_host", json!(host.id), json!({ "lock": true })),
            "interface name" => (
                "update_interface",
                json!(interface.id),
                json!({ "name": "lan" }),
            ),
            _ => (
                "update_address",
                json!(addresses[0].id),
                json!({ "dns_name": "a.example.test" }),
            ),
        };
        run.person_ipam(json!([{ "op": op, "args": { "id": id, "patch": patch } }]))
            .await;
        run.sit_again().await;
        run.reserve(3, json!([])).await;
        prefix_of(&run.prepare().await);
        let view = run.view().await;
        let (kept, _) = view
            .get_typed(&HOSTS, &host.id)
            .expect("read")
            .expect("a row");
        assert!(!kept.meta.is_deleted(), "{edit}: the host stays");
        let (kept, _) = view
            .get_typed(&ADDRESSES, &addresses[0].id)
            .expect("read")
            .expect("a row");
        assert!(!kept.meta.is_deleted(), "{edit}: the address stays");
        assert_eq!(
            run.reservation_rows().await,
            [("192.0.2.10".to_owned(), "remove".to_owned())],
            "{edit}"
        );
    }
}

/// A person's reserved address that the run's prefix adopted carries the run's stamp of the
/// move, and is still never deleted by a drop or a rebuild.
#[tokio::test]
async fn a_persons_address_the_runs_prefix_adopted_is_never_deleted() {
    let run = run().await;
    run.person_prefix("192.0.0.0/16", PrefixRole::Supernet)
        .await;
    let (host, interface) = run
        .person_host("printer01", Some("00:00:5e:00:53:07"), Some("192.0.2.70"))
        .await;
    let reserved = json!({ "op": "set_mode", "args": { "host": host, "mode": "reserved" } });
    run.person_ipam(json!([reserved])).await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    prefix_of(&run.prepare().await);
    run.sit_again().await;
    run.new_pool(3).await;
    prefix_of(&run.prepare().await);
    let addresses = run.host("printer01").await.expect("the person's host").1;
    assert_eq!(addresses[0].0.id, interface);
    assert_eq!(
        addresses[0]
            .1
            .iter()
            .map(|a| a.ip.to_string())
            .collect::<Vec<_>>(),
        ["192.0.2.70"]
    );
}

// F163: a reservation the run created goes only in a later sitting; a person's attachment
// keeps it.

/// A drop in the sitting that created the reservation writes nothing: the remove row stands
/// (and the takeover waits) until a person approves a later sitting, which deletes it.
#[tokio::test]
async fn a_drop_within_the_creating_sitting_leaves_the_remove_row_until_a_later_sitting() {
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    prefix_of(&run.prepare().await);
    run.reserve(3, json!([])).await;
    let before = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), before, "nothing is written");
    assert!(run.host("a").await.is_some());
    assert_eq!(
        run.reservation_rows().await,
        [("192.0.2.10".to_owned(), "remove".to_owned())]
    );
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    assert!(run.host("a").await.is_none(), "a later sitting deletes it");
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// The churn of one sitting: full and empty snapshots in turn create the reservations once
/// and never delete them, so the store does not grow with each push.
#[tokio::test]
async fn full_and_empty_snapshots_in_one_sitting_create_once_and_never_delete() {
    let run = run().await;
    let full = json!([
        reservation("192.0.2.10", 1, Some("a")),
        reservation("192.0.2.11", 2, Some("b"))
    ]);
    run.reserve(2, full.clone()).await;
    prefix_of(&run.prepare().await);
    let (first, _) = run.host("a").await.expect("a host");
    let before = run.revision();
    for sequence in 3..9 {
        let reservations = if sequence % 2 == 1 {
            json!([])
        } else {
            full.clone()
        };
        run.reserve(sequence, reservations).await;
        prefix_of(&run.prepare().await);
    }
    assert_eq!(run.host("a").await.expect("the same host").0.id, first.id);
    let view = run.view().await;
    let hosts = view
        .scan_typed(&HOSTS, KeyRange::all(), usize::MAX, false)
        .expect("read");
    assert_eq!(hosts.len(), 2, "no host deleted, none created again");
    assert!(
        hosts.iter().all(|(_, _, revision)| *revision <= before),
        "no host changed after the first prepare"
    );
}

/// What a person attaches to a run host without changing its stamps makes it theirs: a
/// rebuild stops before any deletion and names it, and a drop in a later sitting leaves the
/// host and its row. One case per table (the option set has its own test, since the DHCP
/// image reads it).
#[tokio::test]
async fn a_persons_attachment_to_a_run_host_keeps_it() {
    use tenko_ipam::{
        import::reconcile::HOST_CREDENTIALS, reconcile::names::NAME_CHOICES,
        topology::stored::WLAN_EXCEPTIONS,
    };
    let bindings = tenko_vault::operator::tables::HOST_BINDINGS;
    for what in [
        "secret binding",
        "credentials",
        "name choice",
        "wlan exception",
    ] {
        let run = run().await;
        run.reserved_scope().await;
        let (host, _) = run.host("a").await.expect("a host");
        let (table, key) = match what {
            "secret binding" => (
                bindings.name().clone(),
                bindings.key(&(host.id, tenko_core::SecretId::generate())),
            ),
            "credentials" => (
                HOST_CREDENTIALS.name().clone(),
                HOST_CREDENTIALS.key(&host.id),
            ),
            "name choice" => (NAME_CHOICES.name().clone(), NAME_CHOICES.key(&host.id)),
            _ => (
                WLAN_EXCEPTIONS.name().clone(),
                WLAN_EXCEPTIONS.key(&(host.id, "lab".to_owned())),
            ),
        };
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        // The row's value is never read here: its presence is the attachment.
        batch.put(table, key, b"a person's".to_vec());
        run.env.store.propose(batch).await.expect("commit");
        run.new_pool(3).await;
        let before = run.revision();
        let reply = run.prepare().await;
        reply.assert_problem(409, "migrate.takeover.diff");
        assert_eq!(reply.body["params"]["item"], what, "{}", reply.text);
        assert_eq!(run.revision(), before, "{what}: nothing is deleted");
        run.reserve(4, json!([reservation("192.0.2.150", 2, Some("b"))]))
            .await;
        prefix_of(&run.prepare().await);
        assert!(run.host("a").await.is_some(), "{what}: the host stays");
        assert_eq!(
            run.reservation_rows().await,
            [("192.0.2.10".to_owned(), "remove".to_owned())],
            "{what}"
        );
    }
}

/// An update of the run's own host is written at most once per sitting: a description that
/// changes back and forth within one sitting writes nothing (the row stands), and a later
/// sitting writes the newest once.
#[tokio::test]
async fn an_own_update_is_written_at_most_once_per_sitting() {
    let run = run().await;
    let described = |sequence: u64, text: &str| {
        let mut printer = reservation("192.0.2.10", 1, Some("printer01"));
        printer["description"] = json!(text);
        (sequence, json!([printer]))
    };
    let (sequence, reservations) = described(2, "rack 1");
    run.reserve(sequence, reservations).await;
    prefix_of(&run.prepare().await);
    let before = run.revision();
    for (sequence, text) in [(3, "rack 2"), (4, "rack 1"), (5, "rack 2")] {
        let (sequence, reservations) = described(sequence, text);
        run.reserve(sequence, reservations).await;
        prefix_of(&run.prepare().await);
    }
    let (host, _) = run.host("printer01").await.expect("a host");
    assert_eq!(
        host.meta.description.as_deref(),
        Some("rack 1"),
        "nothing written"
    );
    let view = run.view().await;
    let (_, revision) = view
        .get_typed(&HOSTS, &host.id)
        .expect("read")
        .expect("a row");
    assert!(
        revision <= before,
        "the host was not written in its creating sitting"
    );
    assert_eq!(
        run.reservation_rows().await,
        [("192.0.2.10".to_owned(), "update".to_owned())]
    );
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    let (host, _) = run.host("printer01").await.expect("a host");
    assert_eq!(
        host.meta.description.as_deref(),
        Some("rack 2"),
        "a later sitting writes it"
    );
    let (sequence, reservations) = described(6, "rack 1");
    run.reserve(sequence, reservations).await;
    let written = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), written, "and only once in that sitting");
}

/// The sitting's own session: a reservation that session made waits for a later sitting even
/// when the clock does not tell (the sitting recorded as approved after the creation).
#[tokio::test]
async fn a_reservation_of_the_sittings_own_session_waits_for_a_later_sitting() {
    let run = run().await;
    let Principal::User { session, .. } = run.own().await.principal else {
        panic!("a delegated session")
    };
    let view = run.view().await;
    let runs = &tenko_core::migrate::tables::RUNS;
    let (mut record, _) = view
        .get_typed(runs, &run.id)
        .expect("read")
        .expect("the run");
    let mut sitting = record.sittings.last().expect("a sitting").clone();
    sitting.session = session;
    sitting.approved_at = Timestamp::now()
        .checked_add(Duration::from_secs(3_600))
        .expect("a time");
    record.add_sitting(sitting);
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(runs, &run.id, &record).expect("encode");
    run.env.store.propose(batch).await.expect("commit");
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    prefix_of(&run.prepare().await);
    run.reserve(3, json!([])).await;
    prefix_of(&run.prepare().await);
    assert!(
        run.host("a").await.is_some(),
        "made in this sitting's session: it waits"
    );
    assert_eq!(
        run.reservation_rows().await,
        [("192.0.2.10".to_owned(), "remove".to_owned())]
    );
}

// The sitting gate: a scope whose plan would change or delete what the current sitting wrote
// writes no reservation, and every reservation row says why (F163).

/// The reason on every reservation row of a scope that waits.
const WAITS: &str = "waits for a later sitting: approve a new sitting";

/// A reservation row as (item, action).
type Row = (&'static str, &'static str);

/// The second scope of a two-scope plan, in a path.
const SECOND: &str = "198.51.100.0%2F24";

/// A reservation with a description.
fn with_text(ip: &str, last: u8, name: &str, description: &str) -> Value {
    let mut reservation = reservation(ip, last, Some(name));
    reservation["description"] = json!(description);
    reservation
}

/// Asserts that the scope's diff has `rows` as (item, action), each with the waiting reason.
async fn assert_waits(run: &Run, cidr: &str, rows: &[(&str, &str)]) {
    let found = run.rows_at(cidr).await;
    let wanted: Vec<_> = (rows.iter())
        .map(|(item, action)| ((*item).to_owned(), (*action).to_owned(), WAITS.to_owned()))
        .collect();
    assert_eq!(found, wanted);
}

impl Run {
    /// A run whose plan holds the scope and 198.51.100.0/24.
    async fn two_scopes() -> Self {
        let mut plan = tenko_auth::testing::approval::plan();
        plan["scopes"] = json!(["192.0.2.0/24", "198.51.100.0/24"]);
        run_for(&plan).await
    }

    /// Stores both scopes with their reservations as the mirror's snapshot at `sequence`.
    async fn reserve_both(&self, sequence: u64, first: Value, second: Value) {
        self.both(sequence, first, second, None).await;
    }

    /// As [`Run::reserve_both`], the first scope's pool `first..last` when given.
    async fn both(&self, sequence: u64, first: Value, second: Value, pooled: Option<(&str, &str)>) {
        self.store(envelope(sequence, |envelope| {
            if let Some((low, high)) = pooled {
                pool(envelope, low, high);
            }
            envelope["dhcp"]["scopes"][0]["reservations"] = first;
            let mut other = scope();
            let origin =
                json!({ "sheet": "Get-DhcpServerv4Scope", "column": "ScopeId=198.51.100.0" });
            other["cidr"] = json!("198.51.100.0/24");
            other["ranges"] = json!([{ "first": "198.51.100.100", "last": "198.51.100.199" }]);
            other["exclusions"] = json!([]);
            other["options"] = json!([{ "code": 3, "values": ["198.51.100.1"], "origin": origin }]);
            other["origin"] = origin;
            other["reservations"] = second;
            let scopes = envelope["dhcp"]["scopes"].as_array_mut().expect("scopes");
            scopes.push(other);
        }))
        .await;
    }
}

/// The first review finding: a second snapshot of one sitting that drops what the sitting
/// created and brings reservations at new addresses writes none of them; the old ones stay
/// and every row waits.
#[tokio::test]
async fn creates_at_new_addresses_in_a_second_snapshot_of_one_sitting_are_not_written() {
    let run = run().await;
    let first = json!([
        reservation("192.0.2.10", 1, Some("a")),
        reservation("192.0.2.11", 2, Some("b"))
    ]);
    run.reserve(2, first).await;
    prefix_of(&run.prepare().await);
    let next = json!([
        reservation("192.0.2.20", 3, Some("c")),
        reservation("192.0.2.21", 4, Some("d"))
    ]);
    run.reserve(3, next).await;
    let before = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), before, "nothing is written");
    for (name, present) in [("a", true), ("b", true), ("c", false), ("d", false)] {
        assert_eq!(run.host(name).await.is_some(), present, "{name}");
    }
    let rows = [
        ("192.0.2.10", "remove"),
        ("192.0.2.11", "remove"),
        ("192.0.2.20", "create"),
        ("192.0.2.21", "create"),
    ];
    assert_waits(&run, CIDR, &rows).await;
}

/// Case A of the second review (R1): a person's option set on the run's interface, and
/// Windows moves the reservation to another address. The old address does not go, so the
/// new one would be a second reservation of the client: a `decide` row, nothing written,
/// never two addresses.
#[tokio::test]
async fn a_move_with_a_persons_attachment_on_the_run_interface_is_a_decide_row_and_writes_nothing()
{
    let run = run().await;
    run.reserved_scope().await;
    let eth0 = run.host("a").await.expect("a host").1[0].0.id;
    let (config, person) = (run.config(), run.person().await);
    let set = config.set_option_set(&person, OptionOwner::Host(eth0), vec![dns_option()], None);
    set.await.expect("a person's options");
    let moved = json!([
        reservation("192.0.2.20", 1, Some("a")),
        reservation("192.0.2.150", 2, Some("b"))
    ]);
    run.reserve(3, moved).await;
    let before = run.revision();
    let refused = run.prepare().await;
    refused.assert_problem(409, "migrate.takeover.diff");
    assert_eq!(
        refused.body["params"]["item"], "192.0.2.20",
        "{}",
        refused.text
    );
    assert_eq!(run.revision(), before, "nothing is written");
    let held = run.host("a").await.expect("the host stays");
    assert_eq!(
        shape(&held).1[0].2,
        ["192.0.2.10 Active"],
        "never two addresses"
    );
}

/// Case B of the second review: a host the sitting updated, then moved and described anew in
/// a later snapshot of the same sitting: nothing is written, and the host stays whole at its
/// address with the description the sitting wrote.
#[tokio::test]
async fn a_host_updated_in_this_sitting_then_moved_and_redescribed_is_not_written_and_stays() {
    let run = run().await;
    run.reserved_scope().await;
    let b = reservation("192.0.2.150", 2, Some("b"));
    let first = json!([with_text("192.0.2.10", 1, "a", "rack 1"), b.clone()]);
    run.reserve(3, first).await;
    prefix_of(&run.prepare().await);
    let (host, _) = run.host("a").await.expect("a host");
    assert_eq!(
        host.meta.description.as_deref(),
        Some("rack 1"),
        "written once"
    );
    run.reserve(4, json!([with_text("192.0.2.20", 1, "a", "rack 2"), b]))
        .await;
    let before = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), before, "nothing is written");
    let held = run.host("a").await.expect("the host stays");
    assert_eq!(held.0.meta.description.as_deref(), Some("rack 1"));
    assert_eq!(shape(&held).1[0].2, ["192.0.2.10 Active"]);
    let rows = [("192.0.2.10", "remove"), ("192.0.2.20", "update")];
    assert_waits(&run, CIDR, &rows).await;
}

/// A rerun of the same snapshot completes in the sitting: the older reservation's deletion
/// was written (as the run writes it), the create was not, and nothing the sitting wrote
/// changes, so the create follows in the same sitting.
#[tokio::test]
async fn a_rerun_of_the_same_snapshot_completes_in_one_sitting() {
    let run = run().await;
    run.reserved_scope().await;
    let (a, interfaces) = run.host("a").await.expect("a host");
    let (eth0, addresses) = &interfaces[0];
    let delete = |kind: &str, id: String| json!({ "op": "delete", "args": { "object": { "kind": kind, "id": id } } });
    let deletions: Vec<IpamCommand> = serde_json::from_value(json!([
        delete("address", addresses[0].id.to_string()),
        delete("interface", eth0.id.to_string()),
        delete("host", a.id.to_string()),
    ]))
    .expect("commands");
    run.ipam(&run.own().await, &deletions).await;
    let next = json!([
        reservation("192.0.2.150", 2, Some("b")),
        reservation("192.0.2.20", 3, Some("c"))
    ]);
    run.reserve(3, next).await;
    prefix_of(&run.prepare().await);
    assert!(run.host("a").await.is_none());
    assert!(
        run.host("c").await.is_some(),
        "the create is written in the same sitting"
    );
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// Every kind of change to what the sitting wrote freezes the scope's reservations: a new
/// reservation in the same snapshot is not written either, every row carries the reason,
/// and a later sitting writes the whole scope (the contract
/// `a_later_sitting_writes_the_whole_scope` of design note 10.1, one case per row here).
#[tokio::test]
async fn a_second_snapshot_that_changes_what_the_sitting_wrote_freezes_the_scopes_reservations() {
    let c = || reservation("192.0.2.30", 3, Some("c"));
    let a = |ip: &str, last: u8, name: &str| reservation(ip, last, Some(name));
    let cases: [(&str, Value, &[Row]); 5] = [
        ("drop", json!([c()]), &[("192.0.2.10", "remove")]),
        (
            "rename",
            json!([a("192.0.2.10", 1, "a2"), c()]),
            &[("192.0.2.10", "update")],
        ),
        (
            "description",
            json!([with_text("192.0.2.10", 1, "a", "rack 9"), c()]),
            &[("192.0.2.10", "update")],
        ),
        (
            "identity",
            json!([a("192.0.2.10", 9, "a"), c()]),
            &[("192.0.2.10", "update")],
        ),
        (
            "move",
            json!([a("192.0.2.20", 1, "a"), c()]),
            &[("192.0.2.10", "remove"), ("192.0.2.20", "update")],
        ),
    ];
    for (case, snapshot, rows) in cases {
        let run = run().await;
        run.reserve(2, json!([a("192.0.2.10", 1, "a")])).await;
        prefix_of(&run.prepare().await);
        let (host, _) = run.host("a").await.expect("a host");
        run.reserve(3, snapshot).await;
        let before = run.revision();
        prefix_of(&run.prepare().await);
        assert_eq!(run.revision(), before, "{case}: nothing is written");
        assert!(run.host("c").await.is_none(), "{case}: no create either");
        let mut rows = rows.to_vec();
        rows.push(("192.0.2.30", "create"));
        rows.sort_unstable();
        assert_waits(&run, CIDR, &rows).await;
        run.sit_again().await;
        prefix_of(&run.prepare().await);
        assert!(
            run.host("c").await.is_some(),
            "{case}: a later sitting writes it"
        );
        let left = run.reservation_rows().await;
        assert_eq!(left, Vec::<(String, String)>::new(), "{case}");
        if case != "drop" {
            let name = if case == "rename" { "a2" } else { "a" };
            let found = run.host(name).await.expect("the run's host");
            assert_eq!(found.0.id, host.id, "{case}: the same host");
        }
    }
}

/// A snapshot that only adds reservations changes nothing the sitting wrote: it is written in
/// the same sitting, bounded by the snapshot.
#[tokio::test]
async fn a_snapshot_that_only_adds_reservations_is_written_in_the_same_sitting() {
    let run = run().await;
    let a = || reservation("192.0.2.10", 1, Some("a"));
    run.reserve(2, json!([a()])).await;
    prefix_of(&run.prepare().await);
    run.reserve(3, json!([a(), reservation("192.0.2.11", 2, Some("b"))]))
        .await;
    prefix_of(&run.prepare().await);
    assert!(run.host("b").await.is_some());
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// A person's edit after the approval is not the sitting's: it never freezes the scope (the
/// reservation becomes the person's and keeps its row), and the scope's new rows are written.
#[tokio::test]
async fn a_persons_edit_after_the_approval_does_not_freeze_the_scope() {
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    prefix_of(&run.prepare().await);
    let (host, _) = run.host("a").await.expect("a host");
    let patch = json!({ "description": "theirs" });
    let edit = json!({ "op": "update_host", "args": { "id": host.id, "patch": patch } });
    run.person_ipam(json!([edit])).await;
    run.reserve(3, json!([reservation("192.0.2.11", 2, Some("b"))]))
        .await;
    prefix_of(&run.prepare().await);
    assert!(run.host("a").await.is_some(), "the person's now");
    assert!(run.host("b").await.is_some(), "not frozen");
    let rows = run.rows_at(CIDR).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (item, action, reason) = &rows[0];
    assert_eq!((item.as_str(), action.as_str()), ("192.0.2.10", "remove"));
    assert_ne!(reason, WAITS);
}

/// A run without a recorded sitting writes no reservation (fail closed); its rows wait.
#[tokio::test]
async fn a_run_without_a_recorded_sitting_writes_no_reservation() {
    let run = run().await;
    let view = run.view().await;
    let runs = &tenko_core::migrate::tables::RUNS;
    let (mut record, _) = view
        .get_typed(runs, &run.id)
        .expect("read")
        .expect("the run");
    record.sittings.clear();
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.put_typed(runs, &run.id, &record).expect("encode");
    run.env.store.propose(batch).await.expect("commit");
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    prefix_of(&run.prepare().await);
    assert!(run.host("a").await.is_none());
    assert_waits(&run, CIDR, &[("192.0.2.10", "create")]).await;
}

/// A rebuild or a removal by the sitting over reservations it wrote is refused (403
/// `condition`) before any write, though an earlier sitting prepared the scope.
#[tokio::test]
async fn a_rebuild_or_removal_over_what_this_sitting_wrote_is_refused() {
    let run = run().await;
    run.reserved_scope().await;
    let three = json!([
        reservation("192.0.2.10", 1, Some("a")),
        reservation("192.0.2.150", 2, Some("b")),
        reservation("192.0.2.20", 3, Some("c"))
    ]);
    run.reserve(3, three.clone()).await;
    prefix_of(&run.prepare().await);
    assert!(run.host("c").await.is_some(), "written in this sitting");
    run.store(envelope(4, |envelope| {
        pool(envelope, "192.0.2.100", "192.0.2.189");
        envelope["dhcp"]["scopes"][0]["reservations"] = three;
    }))
    .await;
    let before = run.revision();
    assert_refused(&run.prepare().await, "condition");
    assert_refused(&run.remove(Bearer(&run.secret)).await, "condition");
    assert_eq!(run.revision(), before, "nothing is written");
    assert!(run.host("c").await.is_some());
}

/// A rebuild in a later sitting over a person's reserved address that the run's prefix
/// adopted: the adoption's stamp is not the sitting's reservation, so the rebuild runs and
/// recreates the run's reservations in that sitting.
#[tokio::test]
async fn a_rebuild_over_a_persons_reserved_address_recreates_the_reservations_in_the_same_sitting()
{
    let run = run().await;
    run.person_prefix("192.0.0.0/16", PrefixRole::Supernet)
        .await;
    let (host, _) = run
        .person_host("printer01", Some("00:00:5e:00:53:07"), Some("192.0.2.70"))
        .await;
    let reserved = json!({ "op": "set_mode", "args": { "host": host, "mode": "reserved" } });
    run.person_ipam(json!([reserved])).await;
    let first = run.reserved_scope().await;
    let (old, _) = run.host("a").await.expect("a host");
    run.new_pool(3).await;
    let rebuilt = prefix_of(&run.prepare().await);
    assert_ne!(rebuilt, first, "rebuilt");
    let (new, _) = run.host("a").await.expect("recreated");
    assert_ne!(new.id, old.id, "recreated in this sitting");
    for name in ["b", "printer01"] {
        assert!(run.host(name).await.is_some(), "{name}");
    }
}

/// A run host shared by two scopes (one MAC address reserved in both): both are written in
/// one sitting, the name and description follow the reservation of the host's oldest
/// address, and the other scope's Windows text is not written and gives no row.
#[tokio::test]
async fn a_mac_in_two_scopes_is_written_in_both_and_the_text_follows_the_oldest_address() {
    let run = Run::two_scopes().await;
    let first = json!([with_text("192.0.2.10", 1, "a", "one")]);
    let second = json!([with_text("198.51.100.10", 1, "a2", "two")]);
    run.reserve_both(2, first, second).await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    assert!(run.host("a2").await.is_none(), "no second host, no rename");
    let held = run.host("a").await.expect("the run's host");
    assert_eq!(held.0.meta.description.as_deref(), Some("one"));
    assert_eq!(
        shape(&held).1[0].2,
        ["192.0.2.10 Active", "198.51.100.10 Active"]
    );
    let revision = run.revision();
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    assert_eq!(run.revision(), revision, "both clean, nothing rewritten");
    assert_eq!(run.rows_at(SECOND).await, Vec::new());
}

impl Run {
    /// A person's address 203.0.113.50 on no interface, in a network with no scope.
    async fn person_address(&self) -> AddressId {
        self.person_prefix("203.0.113.0/24", PrefixRole::Network)
            .await;
        let id = AddressId::generate();
        let args = json!({ "id": id, "ip": "203.0.113.50" });
        self.person_ipam(json!([{ "op": "create_address", "args": args }]))
            .await;
        id
    }

    /// The person binds `address` to the first interface of the run's host `name`; the
    /// address as bound.
    async fn person_binds(&self, address: AddressId, name: &str) -> Address {
        let (_, interfaces) = self.host(name).await.expect("the run's host");
        let args = json!({ "id": address, "patch": { "interface": interfaces[0].0.id } });
        self.person_ipam(json!([{ "op": "update_address", "args": args }]))
            .await;
        self.address(address).await
    }

    /// The stored address `id`.
    async fn address(&self, id: AddressId) -> Address {
        let view = self.view().await;
        let (address, _) = (view.get_typed(&ADDRESSES, &id).expect("read")).expect("a row");
        address
    }
}

/// A person's address older than the run's, which no reservation names, bound to the run
/// host's interface does not own the host's text: a Windows rename is still written, once.
#[tokio::test]
async fn a_persons_older_address_on_the_run_interface_does_not_drop_the_rename() {
    let run = run().await;
    let older = run.person_address().await;
    run.reserve(2, json!([with_text("192.0.2.10", 1, "a", "one")]))
        .await;
    prefix_of(&run.prepare().await);
    let bound = run.person_binds(older, "a").await;
    run.sit_again().await;
    run.reserve(3, json!([with_text("192.0.2.10", 1, "b", "two")]))
        .await;
    assert_eq!(
        run.reservation_rows().await,
        [("192.0.2.10".to_owned(), "update".to_owned())]
    );
    prefix_of(&run.prepare().await);
    let (host, _) = run.host("b").await.expect("renamed");
    assert_eq!(host.meta.description.as_deref(), Some("two"));
    let revision = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), revision, "nothing more is written");
    // Whole: its interface and its last change stay the person's.
    assert_eq!(run.address(older).await, bound, "the person's address");
}

/// A run host shared by two scopes, with a person's older address on its interface: exactly
/// one reservation, the one on the oldest address the run reserves, renames the host, and
/// further prepares of both scopes write nothing (no back and forth).
#[tokio::test]
async fn two_scopes_sharing_a_run_host_with_an_older_persons_address_keep_one_owner() {
    let run = Run::two_scopes().await;
    let older = run.person_address().await;
    let both = |first: &str, second: &str, text: &str| {
        (
            json!([with_text("192.0.2.10", 1, first, text)]),
            json!([with_text("198.51.100.10", 1, second, text)]),
        )
    };
    let (first, second) = both("a", "a2", "one");
    run.reserve_both(2, first, second).await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    let bound = run.person_binds(older, "a").await;
    run.sit_again().await;
    let (first, second) = both("b", "b2", "two");
    run.reserve_both(3, first, second).await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    assert!(run.host("b").await.is_some(), "the oldest renames");
    assert!(run.host("a").await.is_none() && run.host("b2").await.is_none());
    let revision = run.revision();
    for _ in 0..2 {
        prefix_of(&run.prepare().await);
        prefix_of(&run.prepare_at(SECOND).await);
    }
    assert_eq!(run.revision(), revision, "both clean, nothing rewritten");
    // Whole: its interface and its last change stay the person's.
    assert_eq!(run.address(older).await, bound, "the person's address");
}

/// A run host shared by two scopes whose older address a person edited: that address's row
/// is kept and carries no text, so the other scope's reservation owns the host's text, and a
/// Windows rename is written from there once, with no back and forth.
#[tokio::test]
async fn a_persons_edit_of_the_older_shared_address_hands_the_text_to_the_other_scope() {
    let run = Run::two_scopes().await;
    let both = |first: &str, second: &str| {
        (
            json!([with_text("192.0.2.10", 1, first, "one")]),
            json!([with_text("198.51.100.10", 1, second, "one")]),
        )
    };
    let (first, second) = both("a", "a2");
    run.reserve_both(2, first, second).await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    let (_, interfaces) = run.host("a").await.expect("the run's host");
    let older = (interfaces[0].1.iter())
        .find(|a| a.ip == ip("192.0.2.10"))
        .expect("the first scope's address");
    let args = json!({ "id": older.id, "patch": { "dns_name": "a.corp.example.test" } });
    run.person_ipam(json!([{ "op": "update_address", "args": args }]))
        .await;
    run.sit_again().await;
    let (first, second) = both("b", "b2");
    run.reserve_both(3, first, second).await;
    let rows = run.rows_at(SECOND).await.into_iter();
    let rows: Vec<_> = rows.map(|(item, action, _)| (item, action)).collect();
    assert_eq!(rows, [("198.51.100.10".to_owned(), "update".to_owned())]);
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    assert!(run.host("b2").await.is_some(), "the other scope renames");
    assert!(run.host("a").await.is_none() && run.host("b").await.is_none());
    let revision = run.revision();
    for _ in 0..2 {
        prefix_of(&run.prepare().await);
        prefix_of(&run.prepare_at(SECOND).await);
    }
    assert_eq!(run.revision(), revision, "both clean, nothing rewritten");
}

/// The owner of a shared run host's text stays defined after a rebuild: the rebuild of the
/// first scope recreates its address, so the second scope's address is now the host's
/// oldest; a later change of the second scope's Windows description is written, and a
/// change of the first scope's is not (and gives no row).
#[tokio::test]
async fn after_a_rebuild_the_shared_hosts_text_follows_the_oldest_address() {
    let run = Run::two_scopes().await;
    let a = |text: &str| json!([with_text("192.0.2.10", 1, "a", text)]);
    let b = |text: &str| json!([with_text("198.51.100.10", 1, "a", text)]);
    run.reserve_both(2, a("one"), b("two")).await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    run.sit_again().await;
    run.both(3, a("one"), b("two"), Some(("192.0.2.100", "192.0.2.189")))
        .await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    let held = run.host("a").await.expect("the run's host stays");
    let mut addresses = shape(&held).1[0].2.clone();
    addresses.sort();
    assert_eq!(addresses, ["192.0.2.10 Active", "198.51.100.10 Active"]);
    assert_eq!(
        held.0.meta.description.as_deref(),
        Some("two"),
        "B owns it now"
    );
    run.sit_again().await;
    run.both(
        4,
        a("first again"),
        b("three"),
        Some(("192.0.2.100", "192.0.2.189")),
    )
    .await;
    prefix_of(&run.prepare().await);
    assert_eq!(run.rows_at(CIDR).await, Vec::new(), "A's text gives no row");
    prefix_of(&run.prepare_at(SECOND).await);
    let (host, _) = run.host("a").await.expect("the run's host");
    assert_eq!(
        host.meta.description.as_deref(),
        Some("three"),
        "B's text is written"
    );
    let revision = run.revision();
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    assert_eq!(run.revision(), revision, "both clean");
}

/// The bound is per scope: a frozen scope does not stop another scope from being filled in
/// the same sitting, and that scope freezes in turn on its own second change.
#[tokio::test]
async fn a_frozen_scope_and_a_filled_scope_are_bounded_each_on_its_own() {
    let run = Run::two_scopes().await;
    run.reserve_both(
        2,
        json!([reservation("192.0.2.10", 1, Some("a"))]),
        json!([]),
    )
    .await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    let filled = |text: &str| {
        let rows: Vec<_> = (10..20u8)
            .map(|n| with_text(&format!("198.51.100.{n}"), n, &format!("y{n}"), text))
            .collect();
        json!(rows)
    };
    run.reserve_both(3, json!([]), filled("one")).await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    assert!(run.host("a").await.is_some(), "the first scope is frozen");
    assert!(
        run.host("y19").await.is_some(),
        "the second scope is filled"
    );
    run.reserve_both(4, json!([]), filled("two")).await;
    let before = run.revision();
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    assert_eq!(
        run.revision(),
        before,
        "the second scope's rewrite waits too"
    );
    let (host, _) = run.host("y10").await.expect("a host");
    assert_eq!(host.meta.description.as_deref(), Some("one"));
    assert_eq!(run.rows_at(SECOND).await.len(), 10);
}

/// One scope frozen does not freeze another: the second scope's new reservation is written.
#[tokio::test]
async fn one_scope_frozen_does_not_freeze_another() {
    let run = Run::two_scopes().await;
    let a = json!([reservation("192.0.2.10", 1, Some("a"))]);
    let b = || reservation("198.51.100.10", 2, Some("b"));
    run.reserve_both(2, a, json!([b()])).await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    let second = json!([b(), reservation("198.51.100.11", 3, Some("c"))]);
    run.reserve_both(3, json!([]), second).await;
    prefix_of(&run.prepare().await);
    prefix_of(&run.prepare_at(SECOND).await);
    assert!(run.host("a").await.is_some(), "the first scope waits");
    assert_waits(&run, CIDR, &[("192.0.2.10", "remove")]).await;
    assert!(run.host("c").await.is_some(), "the second scope is written");
}

// WP14.2: every imported reservation keeps Windows' key S on a row of its own.

/// A reservation of the snapshot's scope by Windows' key `key` of other than six octets.
fn keyed(ip: &str, key: &str, name: Option<&str>) -> Value {
    json!({ "ip": ip, "client": { "client_id": key }, "name": name })
}

/// Windows' key of nine octets.
const NINE: &str = "00005e005301020304";

impl Run {
    /// A reserved host `name` whose `eth0` carries `eth0`'s identifier, at `ip`, written as
    /// `cx`; the host's and the interface's ids.
    async fn reserved_host(
        &self,
        cx: &RequestCtx,
        name: &str,
        mut eth0: Value,
        ip: &str,
    ) -> (HostId, InterfaceId) {
        let (host, interface) = (HostId::generate(), InterfaceId::generate());
        (eth0["id"], eth0["name"]) = (json!(interface), json!("eth0"));
        let args = json!({ "id": host, "name": name, "mode": "reserved", "interfaces": [eth0] });
        let address = json!({ "ip": ip, "interface": interface });
        let commands = json!([
            { "op": "create_host", "args": args },
            { "op": "create_address", "args": address }
        ]);
        let commands: Vec<IpamCommand> = serde_json::from_value(commands).expect("commands");
        self.ipam(cx, &commands).await;
        (host, interface)
    }

    /// The one interface of the host `name`, with its id.
    async fn eth0(&self, name: &str) -> Interface {
        let (_, mut interfaces) = self.host(name).await.expect("a host");
        assert_eq!(interfaces.len(), 1, "{name}");
        interfaces.remove(0).0
    }
}

/// D1, M1, M2: a reservation of six octets and one of nine each become a reserved host whose
/// one interface holds Windows' key alone, the run's own, and the diff keeps them.
#[tokio::test]
async fn every_imported_reservation_is_marked() {
    let run = run().await;
    let both = json!([
        reservation("192.0.2.10", 1, Some("a")),
        keyed("192.0.2.11", NINE, Some("b"))
    ]);
    run.reserve(2, both).await;
    prefix_of(&run.prepare().await);
    for (name, key) in [("a", "00005e005301"), ("b", NINE)] {
        let eth0 = run.eth0(name).await;
        assert_eq!((eth0.mac, &eth0.client_id), (None, &None), "{name}");
        let held = eth0
            .windows_key
            .map(|key| tenko_core::serde_util::to_hex(&key.0));
        assert_eq!(held.as_deref(), Some(key), "{name}");
        assert_eq!(eth0.meta.created.by.delegation(), Some(run.id));
    }
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// D1: the prepared rows serve their client in every form Windows did: option 61 of type
/// 00, 01 or ff and S, whatever the `chaddr`, and no option 61 with `chaddr` S.
#[tokio::test]
async fn a_prepared_windows_reservation_is_served_in_every_form() {
    let run = run().await;
    let both = json!([
        reservation("192.0.2.10", 1, Some("a")),
        keyed("192.0.2.11", NINE, Some("b"))
    ]);
    run.reserve(2, both).await;
    let prefix = prefix_of(&run.prepare().await);
    run.person_changes(prefix, switched(true)).await;
    let view = run.view().await;
    let image =
        tenko_dhcp::config::image::build(&load::data(view.as_ref(), false).expect("rows")).image;
    let scope = image.scope(prefix).expect("served");
    let other = [0, 1, 0, 0, 0x5e, 0, 0x53, 0x77];
    let nine = tenko_core::serde_util::from_hex(NINE).expect("hex");
    for (at, key) in [("192.0.2.10", &nine[..6]), ("192.0.2.11", &nine[..])] {
        let reserved = image.reserved_at(prefix, at.parse().expect("an address"));
        let host = reserved.expect("reserved").host;
        for kind in [0x00, 0x01, 0xff] {
            let identity = [&[1, kind][..], key].concat();
            let found = image.client_reservation(scope, &identity, &other);
            assert_eq!(found.map(|r| r.host), Some(host), "{at} type {kind:02x}");
        }
        let bare = [&[0, 1][..], key].concat();
        let found = image.client_reservation(scope, &bare, &bare);
        assert_eq!(found.map(|r| r.host), Some(host), "{at} without option 61");
    }
}

/// M1: a person's reserved row whose client identifier is a type octet and S is that
/// client's reservation: kept as it is, and no second host.
#[tokio::test]
async fn a_persons_t_plus_s_row_is_kept_not_duplicated() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let person = run.person().await;
    let theirs = json!({ "client_id": format!("ff{NINE}") });
    run.reserved_host(&person, "tv", theirs, "192.0.2.11").await;
    let before = run.host("tv").await.expect("a host");
    run.reserve(2, json!([keyed("192.0.2.11", NINE, Some("tv2"))]))
        .await;
    prefix_of(&run.prepare().await);
    let after = run.host("tv").await.expect("a host");
    assert_eq!(
        (shape(&after), after.1[0].0.meta.revision),
        (shape(&before), before.1[0].0.meta.revision)
    );
    assert!(run.host("tv2").await.is_none() && run.host("dhcp-192-0-2-11").await.is_none());
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// M1: a person's reserved row of the MAC address S is kept as it is, and no second host.
#[tokio::test]
async fn a_persons_mac_row_of_s_is_kept_not_duplicated() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let person = run.person().await;
    let theirs = json!({ "mac": "00:00:5e:00:53:01" });
    run.reserved_host(&person, "nas01", theirs, "192.0.2.10")
        .await;
    let before = run.host("nas01").await.expect("a host");
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("nas02"))]))
        .await;
    prefix_of(&run.prepare().await);
    let after = run.host("nas01").await.expect("a host");
    assert_eq!(
        (shape(&after), after.1[0].0.meta.revision),
        (shape(&before), before.1[0].0.meta.revision)
    );
    assert!(run.host("nas02").await.is_none() && run.host("dhcp-192-0-2-10").await.is_none());
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// M5, M6: the rows of the two earlier pre-releases (the run's own: `mac` S, and `client_id` S
/// without a type octet) are converted in place at the next prepare, same host and same
/// interface, and the prepare after that writes nothing.
#[tokio::test]
async fn an_older_mirrors_row_is_converted_in_place() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let own = run.own().await;
    let old = json!({ "mac": "00:00:5e:00:53:01" });
    let a = run.reserved_host(&own, "a", old, "192.0.2.10").await;
    let old = json!({ "client_id": NINE });
    let b = run.reserved_host(&own, "b", old, "192.0.2.11").await;
    let both = json!([
        reservation("192.0.2.10", 1, Some("a")),
        keyed("192.0.2.11", NINE, Some("b"))
    ]);
    run.reserve(2, both).await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    for (name, (host, interface), key, ip) in [
        ("a", a, "00005e005301", "192.0.2.10"),
        ("b", b, NINE, "192.0.2.11"),
    ] {
        let held = run.host(name).await.expect("a host");
        assert_eq!((held.0.id, held.1[0].0.id), (host, interface), "{name}");
        let expected = vec![(
            "eth0".to_owned(),
            Some(format!("windows-key {key}")),
            vec![format!("{ip} Active")],
        )];
        assert_eq!(shape(&held).1, expected, "{name}");
    }
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
    let before = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), before, "the converted rows are kept");
}

/// M5: an older row a person changed is never converted: `mac` S stays as the person left it,
/// and `client_id` S, which no client presents, is the operator's decision.
#[tokio::test]
async fn a_persons_edit_of_an_older_row_is_never_converted() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let own = run.own().await;
    let old = json!({ "mac": "00:00:5e:00:53:01" });
    let (_, mac_row) = run.reserved_host(&own, "a", old, "192.0.2.10").await;
    let old = json!({ "client_id": NINE });
    let (_, id_row) = run.reserved_host(&own, "b", old, "192.0.2.11").await;
    for id in [mac_row, id_row] {
        let patch = json!({ "id": id, "patch": { "description": "checked" } });
        run.person_ipam(json!([{ "op": "update_interface", "args": patch }]))
            .await;
    }
    let before = run.host("a").await.expect("a host");
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    let after = run.host("a").await.expect("a host");
    assert_eq!(shape(&after), shape(&before));
    assert_eq!(after.1[0].0.meta.revision, before.1[0].0.meta.revision);

    run.reserve(3, json!([keyed("192.0.2.11", NINE, Some("b"))]))
        .await;
    let revision = run.revision();
    let reply = run.prepare().await;
    reply.assert_problem(409, "migrate.takeover.diff");
    assert_eq!(reply.body["params"]["item"], "192.0.2.11", "{}", reply.text);
    assert_eq!(run.revision(), revision, "nothing is written");
}

/// M6: Windows' new key S at the same address updates the run's own row in place.
#[tokio::test]
async fn a_windows_change_of_s_updates_the_runs_row() {
    let run = run().await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    prefix_of(&run.prepare().await);
    let before = run.eth0("a").await;
    run.reserve(3, json!([reservation("192.0.2.10", 2, Some("a"))]))
        .await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    let held = run.host("a").await.expect("a host");
    assert_eq!(held.1[0].0.id, before.id, "the same interface");
    assert_eq!(shape(&held).1[0].1, Some(marked(2)));
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// M6: a second prepare of an unchanged snapshot writes nothing: the marked rows of six and
/// of nine octets are kept, never shown as rows again.
#[tokio::test]
async fn a_rerun_writes_nothing() {
    let run = run().await;
    let both = json!([
        reservation("192.0.2.10", 1, Some("a")),
        keyed("192.0.2.11", NINE, Some("b"))
    ]);
    run.reserve(2, both).await;
    prefix_of(&run.prepare().await);
    assert_eq!(
        shape(&run.host("b").await.expect("a host")).1[0].1,
        Some(format!("windows-key {NINE}"))
    );
    let before = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.revision(), before);
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
}

/// M6: a reservation removed in Windows deletes the run's own untouched row only: a run row a
/// person changed and a person's own row stay, as rows to remove.
#[tokio::test]
async fn a_removed_reservation_deletes_only_the_runs_row() {
    let run = run().await;
    let both = json!([
        reservation("192.0.2.10", 1, Some("a")),
        reservation("192.0.2.11", 2, Some("b"))
    ]);
    run.reserve(2, both).await;
    prefix_of(&run.prepare().await);
    let changed = run.eth0("b").await.id;
    let patch = json!({ "id": changed, "patch": { "description": "checked" } });
    run.person_ipam(json!([{ "op": "update_interface", "args": patch }]))
        .await;
    let person = run.person().await;
    let theirs = json!({ "mac": "00:00:5e:00:53:03" });
    run.reserved_host(&person, "c", theirs, "192.0.2.12").await;
    run.reserve(3, json!([])).await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    assert!(run.host("a").await.is_none(), "the run's own row goes");
    assert!(run.host("b").await.is_some() && run.host("c").await.is_some());
    let rows = [("192.0.2.11", "remove"), ("192.0.2.12", "remove")];
    let rows: Vec<_> = (rows.iter())
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect();
    assert_eq!(run.reservation_rows().await, rows);
}

/// M8: below data format 11 IPAM refuses Windows' key, so the prepare of a scope with
/// reservations is refused before it writes anything.
#[tokio::test]
async fn a_prepare_below_format_11_writes_nothing() {
    let run = run().await;
    set_format(&run.env, WINDOWS_KEY_FORMAT - 1).await;
    run.reserve(2, json!([reservation("192.0.2.10", 1, Some("a"))]))
        .await;
    let before = run.revision();
    let reply = run.prepare().await;
    reply.assert_problem(400, "ipam.validation");
    assert_eq!(run.revision(), before, "nothing is written");
}

/// The reserved host the DHCP image gives a request with `identity` and the hardware
/// identity `hardware` in the scope `prefix` (switched on).
async fn served_to(
    run: &Run,
    prefix: PrefixId,
    identity: &[u8],
    hardware: &[u8],
) -> Option<HostId> {
    let view = run.view().await;
    let data = load::data(view.as_ref(), false).expect("rows");
    let image = tenko_dhcp::config::image::build(&data).image;
    let scope = image.scope(prefix).expect("served");
    image
        .client_reservation(scope, identity, hardware)
        .map(|r| r.host)
}

/// Windows' key of six octets, `00:00:5e:00:53:01`.
const SIX: [u8; 6] = [0, 0, 0x5e, 0, 0x53, 1];

/// Why the next test exists: a person's reserved row keyed by a client identifier is served
/// only to requests that carry it, never to a request without option 61 whose `chaddr` is
/// Windows' key, which Windows served.
#[tokio::test]
async fn a_persons_client_id_row_misses_a_request_without_option_61() {
    let run = run().await;
    let prefix = prefix_of(&run.prepare().await);
    let person = run.person().await;
    let theirs = json!({ "client_id": "0100005e005301" });
    let (host, _) = run
        .reserved_host(&person, "nas01", theirs, "192.0.2.10")
        .await;
    run.person_changes(prefix, switched(true)).await;
    let bare = [&[0, 1][..], &SIX].concat();
    let typed = [&[1, 1][..], &SIX].concat();
    assert_eq!(served_to(&run, prefix, &typed, &bare).await, Some(host));
    assert_eq!(served_to(&run, prefix, &bare, &bare).await, None);
}

/// A person's reserved row whose client identifier is a type octet and a key of six octets
/// gives a row that waits for the person: the prepare writes nothing for it, and once the
/// person keys the interface by that MAC address the row is kept, and the DHCP image serves
/// it to a request without option 61 and to one of type 01 or 00 with that `chaddr`.
#[tokio::test]
async fn a_persons_client_id_row_of_a_six_octet_key_waits_for_the_person() {
    let why = "Windows also serves this client without a client identifier; replace the client identifier of the interface with MAC address 00:00:5e:00:53:01";
    for kind in ["00", "01", "ff"] {
        let run = run().await;
        let prefix = prefix_of(&run.prepare().await);
        let person = run.person().await;
        let theirs = json!({ "client_id": format!("{kind}00005e005301") });
        let (host, eth0) = run
            .reserved_host(&person, "nas01", theirs, "192.0.2.10")
            .await;
        run.reserve(2, json!([reservation("192.0.2.10", 1, Some("nas02"))]))
            .await;
        let (before, revision) = (run.host("nas01").await.expect("a host"), run.revision());
        prefix_of(&run.prepare().await);
        let rows = vec![("192.0.2.10".to_owned(), "attach".to_owned(), why.to_owned())];
        assert_eq!(run.rows_at(CIDR).await, rows, "{kind}");
        assert_eq!(run.revision(), revision, "{kind}: nothing is written");
        assert_eq!(
            shape(&run.host("nas01").await.expect("a host")),
            shape(&before)
        );

        let patch = json!({ "client_id": null, "mac": "00:00:5e:00:53:01" });
        let edit = json!({ "op": "update_interface", "args": { "id": eth0, "patch": patch } });
        run.person_ipam(json!([edit])).await;
        prefix_of(&run.prepare().await);
        assert_eq!(
            run.reservation_rows().await,
            Vec::<(String, String)>::new(),
            "{kind}"
        );
        assert!(run.host("nas02").await.is_none() && run.host("dhcp-192-0-2-10").await.is_none());
        run.person_changes(prefix, switched(true)).await;
        let bare = [&[0, 1][..], &SIX].concat();
        for identity in [
            bare.clone(),
            [&[1, 1][..], &SIX].concat(),
            [&[1, 0][..], &SIX].concat(),
        ] {
            let found = served_to(&run, prefix, &identity, &bare).await;
            assert_eq!(found, Some(host), "{kind}: {identity:02x?}");
        }
    }
}

/// M5: the run's row of an earlier build of `client_id` S whose host a person renamed is a
/// decision: the prepare refuses and writes nothing, as step 1 does, since the row would
/// serve no client after the cut-over.
#[tokio::test]
async fn an_older_raw_row_whose_host_a_person_renamed_is_refused() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let own = run.own().await;
    let old = json!({ "client_id": NINE });
    let (host, _) = run.reserved_host(&own, "b", old, "192.0.2.11").await;
    let rename = json!({ "id": host, "patch": { "name": "b2" } });
    run.person_ipam(json!([{ "op": "update_host", "args": rename }]))
        .await;
    run.reserve(2, json!([keyed("192.0.2.11", NINE, Some("b"))]))
        .await;
    run.sit_again().await;
    let revision = run.revision();
    let reply = run.prepare().await;
    reply.assert_problem(409, "migrate.takeover.diff");
    assert_eq!(reply.body["params"]["item"], "192.0.2.11", "{}", reply.text);
    assert_eq!(run.revision(), revision, "nothing is written");
}

/// (7) followed through: an earlier build's row of the raw `client_id` S whose host a person
/// changed is a decision; once the person deletes its interface with its addresses, the
/// diff shows one create row, the prepare writes the marked row, and the person's host keeps
/// its name and description.
#[tokio::test]
async fn deleting_the_interface_of_a_changed_raw_row_lets_the_prepare_write_it() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let own = run.own().await;
    let old = json!({ "client_id": NINE });
    let (host, eth0) = run.reserved_host(&own, "b", old, "192.0.2.11").await;
    let edit = json!({ "id": host, "patch": { "name": "b2", "description": "kept" } });
    run.person_ipam(json!([{ "op": "update_host", "args": edit }]))
        .await;
    run.reserve(2, json!([keyed("192.0.2.11", NINE, Some("b"))]))
        .await;
    run.sit_again().await;
    let rows = run.rows_at(CIDR).await;
    assert_eq!((rows.len(), rows[0].1.as_str()), (1, "decide"), "{rows:?}");
    assert!(rows[0].2.contains("delete the interface"), "{rows:?}");

    let object = json!({ "kind": "interface", "id": eth0 });
    let delete = json!({ "op": "delete", "args": { "object": object, "cascade": true } });
    run.person_ipam(json!([delete])).await;
    let create = vec![("192.0.2.11".to_owned(), "create".to_owned())];
    assert_eq!(run.reservation_rows().await, create);
    prefix_of(&run.prepare().await);
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
    let kept = run.host("b2").await.expect("the person's host stays");
    assert_eq!(kept.0.meta.description.as_deref(), Some("kept"));
    let marked = run.host("b").await.expect("the marked row");
    assert_eq!(shape(&marked).1[0].1, Some(format!("windows-key {NINE}")));
}

/// A request's identity with option 61 `option`, and its hardware identity of `chaddr`.
fn request(option: Option<&[u8]>, chaddr: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let hardware = [&[0, 1][..], chaddr].concat();
    let identity = option.map_or_else(|| hardware.clone(), |o| [&[1][..], o].concat());
    (identity, hardware)
}

/// The requests a row of key `s` must be served: a marked row's (option 61 of the type octets
/// 00, 01 and ff and S from another hardware address, and with a key of six octets no option
/// 61 and `chaddr` S), a `mac` row's (no option 61, or 01+S or 00+S, with `chaddr` S), or a
/// `client_id` row's of the type octet `kind` (exactly that identifier).
fn promised(kind: &str, s: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let other = [0, 0, 0x5e, 0, 0x53, 0x77];
    let typed = |t: u8| [&[t][..], s].concat();
    match kind {
        "marked" => (([0x00, 0x01, 0xff].into_iter()).map(|t| request(Some(&typed(t)), &other)))
            .chain((s.len() == 6).then(|| request(None, s)))
            .collect(),
        "mac" => vec![
            request(None, s),
            request(Some(&typed(1)), s),
            request(Some(&typed(0)), s),
        ],
        _ => vec![request(Some(&typed(0xff)), &other)],
    }
}

/// The structural check: every arrangement the diff keeps with no row is served by the real
/// DHCP image in each form it promises. Windows' key of six octets `..53:<n>`, of nine
/// `..53:<n>020304`.
#[tokio::test]
async fn every_row_the_diff_keeps_is_served_in_the_forms_it_promises() {
    let six = |n: u8| vec![0, 0, 0x5e, 0, 0x53, n];
    let nine = |n: u8| [six(n), vec![2, 3, 4]].concat();
    let hex = |s: &[u8]| tenko_core::serde_util::to_hex(s);
    let run = run().await;
    // Written by the prepare: marked rows of six and nine octets, and one a person edits.
    let prepared = json!([
        reservation("192.0.2.10", 1, Some("a")),
        keyed("192.0.2.11", &hex(&nine(2)), Some("b")),
        reservation("192.0.2.16", 7, Some("g"))
    ]);
    run.reserve(2, prepared.clone()).await;
    let prefix = prefix_of(&run.prepare().await);
    let g = run.host("g").await.expect("a host").0.id;
    let edit = json!({ "id": g, "patch": { "description": "checked" } });
    run.person_ipam(json!([{ "op": "update_host", "args": edit }]))
        .await;
    // A closed run's rows, and a person's.
    let closed = RequestCtx::new(Principal::User {
        id: tenko_core::UserId::generate(),
        session: tenko_core::SessionId::generate(),
        strength: tenko_core::AuthStrength::Passkey,
        delegation: Some(tenko_core::DelegationId::generate()),
    });
    let person = run.person().await;
    let rows = [
        (
            &closed,
            "c",
            json!({ "mac": "00:00:5e:00:53:03" }),
            "192.0.2.12",
        ),
        (
            &closed,
            "d",
            json!({ "windows_key": hex(&nine(4)) }),
            "192.0.2.13",
        ),
        (
            &person,
            "e",
            json!({ "mac": "00:00:5e:00:53:05" }),
            "192.0.2.14",
        ),
        (
            &person,
            "f",
            json!({ "client_id": format!("ff{}", hex(&nine(6))) }),
            "192.0.2.15",
        ),
    ];
    for (cx, name, eth0, ip) in rows {
        run.reserved_host(cx, name, eth0, ip).await;
    }
    let mut all = prepared.as_array().expect("rows").clone();
    all.extend([
        reservation("192.0.2.12", 3, Some("c")),
        keyed("192.0.2.13", &hex(&nine(4)), Some("d")),
        reservation("192.0.2.14", 5, Some("e")),
        keyed("192.0.2.15", &hex(&nine(6)), Some("f")),
    ]);
    run.reserve(3, json!(all)).await;
    run.sit_again().await;
    let revision = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
    assert_eq!(run.revision(), revision, "every row kept, nothing written");
    run.person_changes(prefix, switched(true)).await;

    let table = [
        ("a", promised("marked", &six(1))),
        ("b", promised("marked", &nine(2))),
        ("g", promised("marked", &six(7))),
        ("c", promised("mac", &six(3))),
        ("d", promised("marked", &nine(4))),
        ("e", promised("mac", &six(5))),
        ("f", promised("ff", &nine(6))),
    ];
    for (name, forms) in table {
        let host = run.host(name).await.expect("a host").0.id;
        for (identity, hardware) in forms {
            let found = served_to(&run, prefix, &identity, &hardware).await;
            assert_eq!(
                found,
                Some(host),
                "{name}: {identity:02x?} / {hardware:02x?}"
            );
        }
    }
}

/// The reverse: every arrangement the image would not serve in the form Windows served gives
/// a row that blocks step 1: a person's `client_id` of a type octet and a six-octet key
/// (attach), and the run's raw `client_id` S row a person changed (decision).
#[tokio::test]
async fn every_row_the_image_would_miss_blocks_step_1() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let person = run.person().await;
    let theirs = json!({ "client_id": "0100005e005301" });
    run.reserved_host(&person, "h", theirs, "192.0.2.10").await;
    let own = run.own().await;
    let old = json!({ "client_id": NINE });
    let (raw, _) = run.reserved_host(&own, "i", old, "192.0.2.11").await;
    let edit = json!({ "id": raw, "patch": { "description": "checked" } });
    run.person_ipam(json!([{ "op": "update_host", "args": edit }]))
        .await;
    let both = json!([
        reservation("192.0.2.10", 1, Some("h")),
        keyed("192.0.2.11", NINE, Some("i"))
    ]);
    run.reserve(2, both).await;
    let rows = [
        ("192.0.2.10".to_owned(), "attach".to_owned()),
        ("192.0.2.11".to_owned(), "decide".to_owned()),
    ];
    assert_eq!(run.reservation_rows().await, rows);
}

/// A reservation is served only by the scope that is its address's prefix, and the diff
/// keeps any address the scope contains: IPAM refuses a prefix inside the scope's network, so
/// every address of the scope stays the scope's and every kept row is served.
#[tokio::test]
async fn no_prefix_nests_inside_a_prepared_scope() {
    let run = run().await;
    let both = json!([
        reservation("192.0.2.130", 5, Some("e")),
        reservation("192.0.2.131", 6, Some("m"))
    ]);
    let person = run.person().await;
    let theirs = json!({ "mac": "00:00:5e:00:53:05" });
    let prefix = prefix_of(&run.prepare().await);
    let (e, _) = run.reserved_host(&person, "e", theirs, "192.0.2.130").await;
    run.reserve(2, both).await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    let ipam = IpamService::with_direct_jobs(run.env.store.clone()).expect("IPAM");
    for role in ["network", "supernet"] {
        let args = json!({ "id": PrefixId::generate(), "cidr": "192.0.2.128/25", "role": role });
        let commands = json!([{ "op": "create_prefix", "args": args }]);
        let commands: Vec<IpamCommand> = serde_json::from_value(commands).expect("commands");
        let refused = ipam
            .execute(&commands, &person, &PlanOptions::default())
            .await;
        let code = format!("{:?}", refused.expect_err("nested"));
        assert!(code.contains("ipam.prefix.overlap"), "{role}: {code}");
    }
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
    run.person_changes(prefix, switched(true)).await;
    let m = run.host("m").await.expect("a host").0.id;
    for (host, last) in [(e, 5), (m, 6)] {
        let (identity, hardware) = request(None, &[0, 0, 0x5e, 0, 0x53, last]);
        assert_eq!(
            served_to(&run, prefix, &identity, &hardware).await,
            Some(host)
        );
    }
}

/// The structural check, continued: an earlier build's row the prepare converted, a person's
/// row at a planned address, and a person's rows of the type octets 00 and 01 and a key of
/// nine octets are kept with no row and served in the forms they promise.
#[tokio::test]
async fn the_other_kept_rows_are_served_in_the_forms_they_promise() {
    let nine = |n: u8| [vec![0, 0, 0x5e, 0, 0x53, n], vec![2, 3, 4]].concat();
    let hex = |s: &[u8]| tenko_core::serde_util::to_hex(s);
    let run = run().await;
    let prefix = prefix_of(&run.prepare().await);
    let own = run.own().await;
    let person = run.person().await;
    let rows = [
        (
            &own,
            "c",
            json!({ "mac": "00:00:5e:00:53:03" }),
            "192.0.2.12",
        ),
        (
            &person,
            "z",
            json!({ "client_id": format!("00{}", hex(&nine(5))) }),
            "192.0.2.14",
        ),
        (
            &person,
            "o",
            json!({ "client_id": format!("01{}", hex(&nine(6))) }),
            "192.0.2.15",
        ),
    ];
    for (cx, name, eth0, ip) in rows {
        run.reserved_host(cx, name, eth0, ip).await;
    }
    // Created planned: IPAM refuses a change from active to planned.
    let eth0 = json!({ "id": InterfaceId::generate(), "name": "eth0", "mac": "00:00:5e:00:53:04" });
    let host =
        json!({ "id": HostId::generate(), "name": "p", "mode": "reserved", "interfaces": [eth0] });
    let address = json!({ "ip": "192.0.2.13", "interface": eth0["id"], "status": "planned" });
    run.person_ipam(json!([
        { "op": "create_host", "args": host },
        { "op": "create_address", "args": address }
    ]))
    .await;
    run.reserve(
        2,
        json!([
            reservation("192.0.2.12", 3, Some("c")),
            reservation("192.0.2.13", 4, Some("p")),
            keyed("192.0.2.14", &hex(&nine(5)), Some("z")),
            keyed("192.0.2.15", &hex(&nine(6)), Some("o"))
        ]),
    )
    .await;
    run.sit_again().await;
    prefix_of(&run.prepare().await);
    let revision = run.revision();
    prefix_of(&run.prepare().await);
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
    assert_eq!(
        run.revision(),
        revision,
        "the converted row kept, nothing written"
    );
    run.person_changes(prefix, switched(true)).await;
    let other = [0, 0, 0x5e, 0, 0x53, 0x77];
    let table = [
        ("c", promised("marked", &[0, 0, 0x5e, 0, 0x53, 3])),
        ("p", promised("mac", &[0, 0, 0x5e, 0, 0x53, 4])),
        (
            "z",
            vec![request(Some(&[&[0][..], &nine(5)].concat()), &other)],
        ),
        (
            "o",
            vec![request(Some(&[&[1][..], &nine(6)].concat()), &other)],
        ),
    ];
    for (name, forms) in table {
        let host = run.host(name).await.expect("a host").0.id;
        for (identity, hardware) in forms {
            let found = served_to(&run, prefix, &identity, &hardware).await;
            assert_eq!(found, Some(host), "{name}: {identity:02x?}");
        }
    }
}

/// (7) followed through when the person kept the host's name: the host stays with its name,
/// so the rewritten row takes the address's name.
#[tokio::test]
async fn the_rewritten_row_of_a_kept_host_name_takes_the_addresss_name() {
    let run = run().await;
    prefix_of(&run.prepare().await);
    let own = run.own().await;
    let old = json!({ "client_id": NINE });
    let (host, eth0) = run.reserved_host(&own, "b", old, "192.0.2.11").await;
    let edit = json!({ "id": host, "patch": { "description": "kept" } });
    run.person_ipam(json!([{ "op": "update_host", "args": edit }]))
        .await;
    run.reserve(2, json!([keyed("192.0.2.11", NINE, Some("b"))]))
        .await;
    run.sit_again().await;
    let rows = run.rows_at(CIDR).await;
    assert!(
        rows[0]
            .2
            .contains("delete the interface with all its addresses"),
        "{rows:?}"
    );
    let object = json!({ "kind": "interface", "id": eth0 });
    let delete = json!({ "op": "delete", "args": { "object": object, "cascade": true } });
    run.person_ipam(json!([delete])).await;
    prefix_of(&run.prepare().await);
    assert_eq!(run.reservation_rows().await, Vec::<(String, String)>::new());
    assert_eq!(run.host("b").await.expect("the person's host").0.id, host);
    let marked = run
        .host("dhcp-192-0-2-11")
        .await
        .expect("the rewritten row");
    assert_eq!(shape(&marked).1[0].1, Some(format!("windows-key {NINE}")));
}

mod cells;
