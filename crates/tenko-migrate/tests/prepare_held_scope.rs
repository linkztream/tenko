//! The run's own writes of a prepared scope against a takeover window's start: the removal
//! of the scope (and the rebuild, which removes first) deletes the run's reservations in
//! chunks through IPAM, judged free before the first chunk; a re-prepare whose difference
//! is only reservations writes them through IPAM. A chunk that commits after a start must be
//! refused as the scope's own writes are, so no reservation the takeover's check compared
//! is deleted or written behind it; a chunk committed before the start stays, and the scope
//! keeps the rest.
//!
//! The tests drive the real mirror service, IPAM and DHCP configuration services on the
//! store of a test installation, with a run approved for the reference plan; IPAM and the
//! configuration service write through a store that lands the start's batch before a
//! chosen proposal. The start is staged directly ([`Lab::start_batch`]) with a job spec
//! `job::spec` built. Documentation addresses (RFC 5737), MACs (RFC 7042) and names
//! (`example.test`).
//!
//! | Given | Action | Expected |
//! |---|---|---|
//! | the start commits before the removal's first chunk | a person's `remove` | 409 `migrate.takeover.running`, `reason` `job`, `scope`; every reservation and the scope stay; again 409 |
//! | the first chunk commits, the start before the second | the same | 409 as above; the first chunk's reservations gone, the rest and the scope stay |
//! | a held scope, a newer snapshot that adds only a reservation | a later sitting's `prepare` | 409 as above; nothing written |

use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ipnet::IpNet;
use serde_json::{Value, json};
use tenko_auth::{
    clock::Clock,
    settings::Profile,
    testing::{TestEnv, approval},
};
use tenko_core::{
    Coded, DelegationId, JobId, MirrorId, PrefixId, Principal, RequestCtx, Revision, SessionId,
    SystemComponent, Timestamp,
    auth::Delegated,
    dhcp::tables::SCOPES,
    ir::SourceKindLabel,
    migrate::{codes::TAKEOVER_RUNNING, tables::RUNS},
};
use tenko_dhcp::config::{ConfigService, scope_held};
use tenko_ipam::{
    IpamConfig, IpamService, jobs::DirectJobs, reserve::WINDOWS_KEY_FORMAT, tables::HOSTS,
};
use tenko_jobs::{
    Job, JobState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_migrate::{
    mirror::{
        MirrorError, MirrorService, body,
        service::{Decoded, NewMirror},
    },
    takeover::job::{self, Params},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, ReadConsistency,
    ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
    format::{self, StoredFormat},
};

const CIDR: &str = "192.0.2.0/24";
/// The script's address: the only one its delegated session is accepted from.
const SCRIPT: &str = "192.0.2.40";
/// Reservations of the first snapshot: with three commands per IPAM request, more than one
/// chunk.
const RESERVED: usize = 5;

fn cidr() -> IpNet {
    CIDR.parse().expect("cidr")
}

/// A snapshot of the plan's scope at `sequence` with one pool and `reserved` reservations,
/// `printer0` at .150 and on.
fn snapshot(sequence: u64, reserved: usize) -> tenko_core::ir::MirrorSnapshot {
    let origin = json!({ "sheet": "Get-DhcpServerv4Scope", "column": "ScopeId=192.0.2.0" });
    let reservations: Vec<Value> = (0..reserved)
        .map(|k| {
            json!({
                "ip": format!("192.0.2.{}", 150 + k),
                "client": { "mac": format!("00:00:5e:00:53:{:02x}", 2 + k) },
                "name": format!("printer{k}")
            })
        })
        .collect();
    let scope = json!({
        "cidr": CIDR, "name": "Office", "description": "pushed text", "active": true,
        "lease_secs": 691_200,
        "ranges": [{ "first": "192.0.2.100", "last": "192.0.2.199" }],
        "exclusions": [],
        "reservations": reservations,
        "options": [],
        "restricted": false, "delay_ms": 0, "origin": origin
    });
    let envelope: Value = json!({
        "format": 1, "sequence": sequence, "taken_at": "2026-11-01T08:00:00Z",
        "source": {
            "kind": "windows-dhcp", "server": "dhcp1.corp.example.test",
            "adapter": "Tenko-DhcpMirror.ps1", "adapter_version": "0.1.0"
        },
        "dhcp": {
            "server_options": [], "option_defs": [], "classes": [], "scopes": [scope],
            "superscopes": [], "policies": [], "filters": [], "failover": [], "leases": []
        },
        "losses": { "entries": [] }
    });
    body::decode(envelope.to_string().as_bytes(), false).expect("a snapshot")
}

/// A store that lands another batch right before a chosen proposal, counted from when it
/// is armed.
#[derive(Default)]
struct Racing {
    inner: MemStore,
    before: Mutex<Option<(usize, WriteBatch)>>,
    proposals: AtomicUsize,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Racing {
    /// Lands `batch` right before the `nth` proposal from now (1: the next).
    fn before(&self, nth: usize, batch: WriteBatch) {
        let at = self.proposals.load(Ordering::SeqCst) + nth;
        *lock(&self.before) = Some((at, batch));
    }
}

#[async_trait::async_trait]
impl Store for Racing {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let n = self.proposals.fetch_add(1, Ordering::SeqCst) + 1;
        let due = {
            let mut armed = lock(&self.before);
            match armed.as_ref() {
                Some((at, _)) if *at == n => armed.take().map(|(_, other)| other),
                _ => None,
            }
        };
        if let Some(other) = due {
            self.inner.propose(other).await.expect("the batch before");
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

/// A run approved for the reference plan, its mirror with one push, and the run's scope
/// prepared by its first sitting with its reservations.
struct Lab {
    env: TestEnv,
    admin: RequestCtx,
    racing: Arc<Racing>,
    service: Arc<MirrorService>,
    ipam: Arc<IpamService>,
    config: Arc<ConfigService>,
    mirror: MirrorId,
    pusher: RequestCtx,
    run: DelegationId,
    prefix: PrefixId,
}

impl Lab {
    async fn new() -> Self {
        let (env, session) = TestEnv::installed(Profile::Home).await;
        let admin = env.session_ctx(&session).await.expect("a session");
        let store: Arc<dyn Store> = env.store.clone();
        set_format(&store).await;
        let source: IpAddr = SCRIPT.parse().expect("an address");
        let delegated = env
            .delegate_for(
                &admin,
                &approval::Script::default(),
                source,
                &approval::plan(),
            )
            .await
            .expect("a delegated session");
        let bearer = tenko_core::Credentials::Bearer(delegated.secret.expose().to_owned());
        let principal = env
            .service
            .authenticate_from(&bearer, Some(source), env.now())
            .await
            .expect("the session")
            .principal;
        let clock: Arc<dyn Clock> = env.clock.clone();
        let service = Arc::new(
            MirrorService::new(Arc::clone(&store), Arc::clone(&env.service)).with_clock(clock),
        );
        let new = NewMirror {
            name: "dhcp1".to_owned(),
            kind: SourceKindLabel::new("windows-dhcp").expect("label"),
            interval_secs: None,
            token: tenko_auth::service::MirrorTokenTerms {
                expires_in_days: Some(30),
                source_prefixes: Vec::new(),
            },
        };
        let (item, _) = service.create(&admin, new).await.expect("a mirror");
        let pusher = RequestCtx::new(Principal::Token {
            id: item.mirror.token,
            owner: item.mirror.account,
        });
        let racing = Arc::new(Racing {
            inner: (*env.store).clone(),
            ..Racing::default()
        });
        let writes: Arc<dyn Store> = racing.clone();
        let jobs = Arc::new(DirectJobs::new(Arc::clone(&writes)));
        let limits = IpamConfig {
            max_commands: 3,
            ..IpamConfig::default()
        };
        let mut lab = Self {
            ipam: IpamService::new(Arc::clone(&writes), jobs, limits).expect("IPAM"),
            config: ConfigService::with_direct_jobs(writes),
            racing,
            env,
            admin,
            service,
            mirror: item.mirror.id,
            pusher,
            run: delegated.delegation,
            prefix: PrefixId::generate(),
        };
        lab.push(1, RESERVED).await;
        let sitting = lab.first_sitting().await;
        let run_cx = RequestCtx::new(principal).at(lab.env.now());
        let prepared = lab.service.prepare(
            &run_cx,
            (&*lab.ipam, &*lab.config),
            &sitting,
            lab.mirror,
            cidr(),
        );
        lab.prefix = prepared.await.expect("prepared").prefix;
        assert_eq!(lab.reserved().await, RESERVED, "setup: the reservations");
        lab
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        let read = self.env.store.read(ReadConsistency::Local);
        read.await.expect("a view")
    }

    fn revision(&self) -> Revision {
        self.env.store.status().revision
    }

    async fn push(&self, sequence: u64, reserved: usize) {
        // A later push waits out the mirror's push rate.
        if sequence > 1 {
            let later = self.env.now().checked_add(Duration::from_secs(700));
            self.env.clock.set(later.expect("time"));
        }
        self.service.admit(self.mirror).await.expect("admitted");
        let decoded = Decoded::of(snapshot(sequence, reserved)).expect("decoded");
        self.service
            .push(&self.pusher, self.mirror, decoded, ())
            .await
            .expect("pushed");
    }

    /// The run's first sitting, as the run row records it.
    async fn first_sitting(&self) -> Delegated {
        let view = self.view().await;
        let (record, _) = view
            .get_typed(&RUNS, &self.run)
            .expect("read")
            .expect("the run");
        let sitting = record.sittings.first().expect("a sitting");
        Delegated {
            id: self.run,
            approval: sitting.approval,
            approved_at: sitting.approved_at,
        }
    }

    /// A later sitting of the run, approved a day after everything the first one wrote, and
    /// the context of its session.
    async fn later_sitting(&self) -> (Delegated, RequestCtx) {
        let first = self.first_sitting().await;
        let at = Timestamp::now()
            .checked_add(Duration::from_secs(86_400))
            .expect("time");
        let sitting = Delegated {
            approved_at: at,
            ..first
        };
        let view = self.view().await;
        let (prefix, _) = view
            .get_typed(&tenko_ipam::tables::PREFIXES, &self.prefix)
            .expect("read")
            .expect("the prefix");
        let Principal::User { id, strength, .. } = prefix.meta.created.by else {
            panic!("the run acts as a user");
        };
        let cx = RequestCtx::new(Principal::User {
            id,
            session: SessionId::generate(),
            strength,
            delegation: Some(self.run),
        })
        .at(at);
        (sitting, cx)
    }

    /// The live reserved hosts the snapshots name.
    async fn reserved(&self) -> usize {
        let view = self.view().await;
        let hosts = view.scan_typed(&HOSTS, KeyRange::all(), usize::MAX, false);
        (hosts.expect("read").into_iter())
            .filter(|(_, host, _)| host.name.as_str().starts_with("printer"))
            .filter(|(_, host, _)| !host.meta.is_deleted())
            .count()
    }

    async fn scope(&self) -> bool {
        let view = self.view().await;
        (view.get_typed(&SCOPES, &self.prefix))
            .expect("read")
            .is_some()
    }

    async fn held(&self) -> Option<&'static str> {
        let view = self.view().await;
        scope_held(view.as_ref(), self.prefix, cidr()).expect("scope_held")
    }

    /// The batch of a takeover window's start for this scope, staged against the scope
    /// row as it reads now. The single place that knows the start's batch: the job that
    /// `job::spec` builds, open (its record, state row and target rows, as a submission
    /// leaves them), and the scope row written again unchanged, with the revision read as
    /// its precondition. Should the start's batch change, change it here.
    async fn start_batch(&self) -> WriteBatch {
        let view = self.view().await;
        let params = Params {
            run: self.run,
            mirror: self.mirror,
            scope: cidr(),
            starts: BTreeMap::new(),
        };
        let spec = job::spec(
            view.as_ref(),
            &params,
            self.prefix,
            Duration::from_secs(3_600),
        )
        .expect("spec");
        let (scope, revision) = (view.get_typed(&SCOPES, &self.prefix))
            .expect("read")
            .expect("the scope");
        let principal = Principal::system(SystemComponent::Api);
        let job = Job {
            id: JobId::generate(),
            spec,
            state: JobState::Queued,
            steps: Vec::new(),
            created: tenko_core::ipam::Stamp::new(self.env.now(), principal.clone()),
            started: None,
            runner: None,
            revision: Revision::ZERO,
            cancel_requested: None,
            error: None,
            finished: None,
        };
        let mut batch = WriteBatch::new(principal, self.env.now());
        batch.expect_typed(&SCOPES, &self.prefix, Some(revision));
        batch
            .put_typed(&SCOPES, &self.prefix, &scope)
            .expect("scope");
        batch.put_typed(&JOBS, &job.id, &job).expect("job");
        (batch.put_typed(&BY_STATE, &(job.state, job.id), &())).expect("state");
        for target in &job.spec.targets {
            (batch.put_typed(&BY_TARGET, &(*target, job.id), &())).expect("target");
        }
        batch
    }

    async fn remove(&self) -> Result<(), MirrorError> {
        self.service
            .remove(
                &self.admin,
                (&*self.ipam, &*self.config),
                (self.run, None),
                cidr(),
            )
            .await
    }
}

async fn set_format(store: &Arc<dyn Store>) {
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let expected = format::read_stored(view.as_ref()).expect("read");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    let record = StoredFormat {
        version: WINDOWS_KEY_FORMAT,
        written_by: String::new(),
    };
    format::stage_stored(&mut batch, expected.map(|(_, at)| at), &record).expect("stage");
    store.propose(batch).await.expect("the format record");
}

/// The refusal of a held scope: 409 `migrate.takeover.running`, `reason` `job`, the
/// scope's network.
#[track_caller]
fn assert_held<T: std::fmt::Debug>(result: Result<T, MirrorError>, what: &str) {
    let error = result.expect_err(what).to_coded_error();
    assert_eq!(
        (error.code.as_ref(), error.status),
        (TAKEOVER_RUNNING, 409),
        "{what}: {error:?}"
    );
    assert_eq!(
        error.params.get("reason").map(String::as_str),
        Some("job"),
        "{what}"
    );
    assert_eq!(
        error.params.get("scope").map(String::as_str),
        Some(CIDR),
        "{what}"
    );
}

/// The start commits after the removal judged the scope free and before its first chunk:
/// no reservation is deleted, the scope stays, and a retry is refused.
#[tokio::test]
async fn a_removal_judged_before_a_start_deletes_no_reservation_after_it() {
    let lab = Lab::new().await;
    lab.racing.before(1, lab.start_batch().await);
    let removed = lab.remove().await;
    assert_eq!(lab.held().await, Some("job"), "the start went in");
    assert_eq!(lab.reserved().await, RESERVED, "every reservation stays");
    assert!(lab.scope().await, "the scope stays");
    assert_held(removed, "remove");
    assert_held(lab.remove().await, "remove again");
    assert_eq!(lab.reserved().await, RESERVED, "every reservation stays");
}

/// The first chunk commits before the start and the second after it: the second is
/// refused, the first chunk's deletions stay done, the rest and the scope stay.
#[tokio::test]
async fn a_removal_cut_by_a_start_keeps_the_rest_and_the_scope() {
    let lab = Lab::new().await;
    lab.racing.before(2, lab.start_batch().await);
    let removed = lab.remove().await;
    assert_eq!(lab.held().await, Some("job"), "the start went in");
    let left = lab.reserved().await;
    assert!(
        (1..RESERVED).contains(&left),
        "the first chunk deleted, the rest stays: {left} of {RESERVED}"
    );
    assert!(lab.scope().await, "the scope stays");
    assert_held(removed, "remove");
}

/// A held scope, a newer snapshot whose only difference is one more reservation: the later
/// sitting's prepare is refused and writes nothing.
#[tokio::test]
async fn a_reservation_only_prepare_of_a_held_scope_writes_nothing() {
    let lab = Lab::new().await;
    let start = lab.start_batch().await;
    lab.racing.inner.propose(start).await.expect("the start");
    assert_eq!(lab.held().await, Some("job"), "setup: the start holds");
    lab.push(2, RESERVED + 1).await;
    let (sitting, cx) = lab.later_sitting().await;
    let before = lab.revision();
    let prepared = lab
        .service
        .prepare(
            &cx,
            (&*lab.ipam, &*lab.config),
            &sitting,
            lab.mirror,
            cidr(),
        )
        .await;
    assert_held(prepared.map(drop), "prepare");
    assert_eq!(lab.revision(), before, "nothing written");
    assert_eq!(lab.reserved().await, RESERVED, "no reservation written");
}

/// Row A1, A4 of the prepare: a scope of another VRF switched on at, around or inside the
/// run's network answers its addresses: a later sitting's prepare (the delegated session) is
/// refused `migrate.takeover.scope_enabled`, `item` the network, and the body names no other
/// network, VRF or prefix; nothing written. The same scope off: the prepare goes through.
#[tokio::test]
async fn a_scope_of_another_vrf_answering_the_network_refuses_the_prepare() {
    use tenko_core::{
        VrfId,
        dhcp::{DdnsPolicy, Scope},
        ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Stamp, Status},
    };
    for other in ["192.0.2.0/23", CIDR, "192.0.2.128/25"] {
        let lab = Lab::new().await;
        let (id, vrf) = (PrefixId::generate(), VrfId::generate());
        let stamp = Stamp::new(lab.env.now(), lab.admin.principal.clone());
        let prefix = Prefix {
            id,
            vrf,
            cidr: other.parse().expect("cidr"),
            role: PrefixRole::Network,
            status: Status::Active,
            vlan: None,
            site: None,
            alarm: None,
            alloc: AllocPolicy::Lowest,
            dns_reverse: None,
            meta: Meta::new(stamp.clone()),
        };
        let scope = |enabled| Scope {
            prefix: id,
            enabled,
            lease: None,
            authoritative: Some(false),
            server_id: None,
            ddns: DdnsPolicy::default(),
            shared_network: None,
            restricted: false,
            classes: Vec::new(),
            description: None,
            v6: None,
            created: stamp.clone(),
            updated: stamp.clone(),
        };
        let write = |enabled| {
            let mut batch = WriteBatch::for_request(&lab.admin);
            batch
                .put_typed(&tenko_ipam::tables::PREFIXES, &id, &prefix)
                .expect("prefix");
            batch
                .put_typed(&SCOPES, &id, &scope(enabled))
                .expect("scope");
            batch
        };
        lab.env.store.propose(write(true)).await.expect("on");
        lab.push(2, RESERVED + 1).await;
        let (sitting, cx) = lab.later_sitting().await;
        let before = lab.revision();
        let prepare = || {
            lab.service.prepare(
                &cx,
                (&*lab.ipam, &*lab.config),
                &sitting,
                lab.mirror,
                cidr(),
            )
        };
        let error = prepare().await.map(drop).expect_err(other).to_coded_error();
        assert_eq!(
            (error.code.as_ref(), error.status),
            ("migrate.takeover.scope_enabled", 409),
            "{other}: {error:?}"
        );
        assert_eq!(error.params.get("item").map(String::as_str), Some(CIDR));
        assert_eq!(error.params.len(), 1, "{other}: {:?}", error.params);
        let body = format!("{} {:?}", error.detail, error.params);
        for named in [id.to_string(), vrf.to_string()] {
            assert!(!body.contains(&named), "{other}: {body}");
        }
        if other != CIDR {
            assert!(!body.contains(other), "{other}: {body}");
        }
        assert_eq!(lab.revision(), before, "{other}: nothing written");
        assert_eq!(
            lab.reserved().await,
            RESERVED,
            "{other}: no reservation written"
        );
        lab.env.store.propose(write(false)).await.expect("off");
        prepare().await.expect(other);
        assert_eq!(
            lab.reserved().await,
            RESERVED + 1,
            "{other}: prepared once off"
        );
    }
}
