//! The list that the guided move leaves (`deploy/windows/move/Move-Dhcp.ps1`, `pins.csv`): it
//! goes through the import without a warning, and the same file once more changes nothing.
//! The network stands as the guide asks for it before the move: a DHCP pool, and a scope that
//! serves nobody yet. `Shape.Tests.ps1` beside the script proves that the script still writes
//! this very file.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

use tenko_core::{
    AuthStrength, ImportId, PrefixId, Principal, RequestCtx, SessionId, UserId,
    dhcp::{Scope, tables::SCOPES},
    ipam::{AssignmentMode, DnsReverse, PrefixRole, RangeRole, Stamp},
    testing::wait_until_async,
};
use tenko_ipam::{
    IpamCommand, IpamConfig, IpamService, PlanOptions,
    command::{PrefixInput, RangeInput},
    import::{
        ApplyRequest, CredentialGate, ImportConfig, ImportPreview, ImportService, Upload,
        reconcile::ItemAction,
    },
    jobs::register_steps,
    scope::{ScopeGuard, ScopeIndex},
    tables::{HOSTS, INTERFACES},
};
use tenko_jobs::{EngineConfig, JobEngine, JobState, RunnerHandle};
use tenko_store::{KeyRange, MemStore, ReadConsistency, ReadViewExt, Store, WriteBatch};

/// The devices of the file: three hardware addresses, one DUID, one other identifier.
const DEVICES: usize = 5;

struct Env {
    store: Arc<MemStore>,
    engine: JobEngine,
    imports: Arc<ImportService>,
    _runner: RunnerHandle,
}

fn env() -> Env {
    let store = Arc::new(MemStore::default());
    let dyn_store: Arc<dyn Store> = Arc::clone(&store) as Arc<dyn Store>;
    let mut engine = JobEngine::new(Arc::clone(&dyn_store), EngineConfig::default());
    let guard = || {
        ScopeGuard::new(
            Arc::new(tenko_core::principal::AllowAll),
            Arc::new(ScopeIndex::new()),
        )
    };
    register_steps(&mut engine, &guard());
    let ipam =
        IpamService::new(dyn_store, Arc::new(engine.clone()), IpamConfig::default()).expect("ipam");
    ipam.set_scope_guard(guard());
    let config = ImportConfig {
        staging_dir: std::env::temp_dir()
            .join(format!("tenko-import-test-{}", uuid::Uuid::now_v7())),
        ..ImportConfig::default()
    };
    let imports = ImportService::new(ipam, engine.clone(), None, config).expect("imports");
    let runner = engine.start().expect("runner");
    Env {
        store,
        engine,
        imports,
        _runner: runner,
    }
}

/// The network without a reverse zone, its pool of new addresses, and the scope with "Serve
/// clients" and "Authoritative" off.
async fn network_before_the_move(env: &Env, cx: &RequestCtx) {
    let id = PrefixId::generate();
    let prefix = PrefixInput {
        id: Some(id),
        vrf: None,
        cidr: "192.0.2.0/24".parse().expect("cidr"),
        role: Some(PrefixRole::Network),
        status: None,
        vlan: None,
        site: None,
        alarm: None,
        alloc: None,
        dns_reverse: Some(DnsReverse::Off),
        tags: BTreeSet::default(),
        custom: BTreeMap::default(),
        description: None,
    };
    let pool = RangeInput {
        id: None,
        prefix: id,
        first: "192.0.2.200".parse().expect("ip"),
        last: "192.0.2.219".parse().expect("ip"),
        role: RangeRole::DhcpPool,
        status: None,
        lease_secs: None,
        delegated_len: None,
        tags: BTreeSet::default(),
        custom: BTreeMap::default(),
        description: None,
    };
    env.imports
        .ipam()
        .execute(
            &[
                IpamCommand::CreatePrefix(prefix),
                IpamCommand::CreateRange(pool),
            ],
            cx,
            &PlanOptions::default(),
        )
        .await
        .expect("network and pool");
    let stamp = serde_json::to_value(Stamp::new(cx.now, cx.principal.clone())).expect("stamp");
    let scope: Scope = serde_json::from_value(serde_json::json!({
        "prefix": id,
        "enabled": false,
        "authoritative": false,
        "created": stamp,
        "updated": stamp,
    }))
    .expect("scope");
    let mut batch = WriteBatch::for_request(cx);
    batch.put_typed(&SCOPES, &id, &scope).expect("row");
    env.store.propose(batch).await.expect("scope written");
}

/// Uploads the list and previews it with the mapping that the import suggests by itself.
async fn preview(env: &Env, cx: &RequestCtx) -> (ImportId, ImportPreview) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join("windows-move-pins.csv");
    let upload = Upload {
        name: "pins.csv".to_owned(),
        bytes: std::fs::read(path).expect("fixture"),
    };
    let id = env
        .imports
        .upload(cx, vec![upload])
        .await
        .expect("upload")
        .id;
    let preview = env
        .imports
        .preview(cx, id, None, &CredentialGate::Allowed)
        .await
        .expect("preview");
    (id, preview)
}

/// Nothing is lost, nothing is warned of, and every address, host and interface of the list
/// has the one outcome.
fn assert_clean(preview: &ImportPreview, action: ItemAction) {
    let told: Vec<_> = preview
        .loss
        .iter()
        .flat_map(|sheet| &sheet.entries)
        .collect();
    assert!(told.is_empty(), "{told:?}");
    assert!(preview.warnings.is_empty(), "{:?}", preview.warnings);
    assert!(preview.proposals.is_empty(), "{:?}", preview.proposals);
    assert_eq!(preview.plan_error, None);
    assert!(preview.can_apply, "{:?}", preview.blockers);
    assert_eq!(preview.total_rows, DEVICES);
    for kind in ["address", "host", "interface"] {
        let counts: Vec<_> = preview
            .summary
            .counts
            .iter()
            .filter(|c| c.kind == kind && c.count > 0)
            .map(|c| (c.action, c.count))
            .collect();
        assert_eq!(counts, [(action, DEVICES)], "{kind}");
    }
}

#[tokio::test]
async fn the_list_of_a_windows_evening_is_imported_without_a_warning_and_then_unchanged() {
    let env = env();
    let cx = RequestCtx::new(Principal::User {
        id: UserId::generate(),
        session: SessionId::generate(),
        strength: AuthStrength::Passkey,
        delegation: None,
    });
    network_before_the_move(&env, &cx).await;

    let (id, first) = preview(&env, &cx).await;
    assert_clean(&first, ItemAction::Create);
    let job = env
        .imports
        .apply(&cx, id, &ApplyRequest::default(), &CredentialGate::Allowed)
        .await
        .expect("apply");
    let job = wait_until_async("the import to finish", async || {
        let job = env.engine.job(job).await.expect("job");
        job.state.is_terminal().then_some(job)
    })
    .await;
    assert_eq!(job.state, JobState::Succeeded, "{:?}", job.error);

    // Each device is a reserved host named by its address, and keeps the identity by which
    // Windows knew it: the octets of a hardware address, or a whole client identifier.
    let view = env.store.read(ReadConsistency::Local).await.expect("view");
    let hosts = view
        .scan_typed(&HOSTS, KeyRange::all(), usize::MAX, false)
        .expect("hosts");
    let mut names: Vec<_> = hosts
        .iter()
        .map(|(_, host, _)| host.name.to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "pin-192-0-2-101",
            "pin-192-0-2-102",
            "pin-192-0-2-103",
            "pin-192-0-2-104",
            "pin-192-0-2-120",
        ]
    );
    assert!(
        hosts
            .iter()
            .all(|(_, host, _)| host.mode == AssignmentMode::Reserved)
    );
    let mut keys: Vec<_> = view
        .scan_typed(&INTERFACES, KeyRange::all(), usize::MAX, false)
        .expect("interfaces")
        .into_iter()
        .map(|(_, i, _)| (i.mac.map(|m| m.to_string()), i.client_id.map(|c| c.0)))
        .collect();
    keys.sort();
    let mac = |last: &str| (Some(format!("00:00:5e:00:53:{last}")), None);
    let duid = vec![0xff, 0x11, 0x22, 0x33, 0x44, 0, 2, 0, 0, 0xab, 0x11, 1, 2];
    let other = vec![0, 0, 0, 0x5e, 0, 0x53, 3, 1];
    assert_eq!(
        keys,
        [
            (None, Some(other)),
            (None, Some(duid)),
            mac("01"),
            mac("04"),
            mac("20"),
        ]
    );

    let (_, again) = preview(&env, &cx).await;
    assert_clean(&again, ItemAction::Unchanged);
    assert_eq!(again.summary.lines, ["no changes"]);
}
