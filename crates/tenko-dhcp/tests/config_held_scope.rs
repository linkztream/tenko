//! A write of the DHCP configuration that judged its scope free before a takeover window
//! started, and commits after the start, must be refused as a write after the start is: a
//! takeover's start writes the scope row again in the batch of its job, so a write that
//! expects the scope row at the revision it judged loses, plans again in a new view and is
//! refused. These tests hold the write's plan until the start's batch has committed (the
//! start first), let the start's batch commit right after the write (the write first), and
//! check the writes that must not change: without a takeover, against a scope write that is
//! no takeover, and the option sets above or beside a scope.
//!
//! The start is staged directly ([`start_batch`]): tenko-dhcp cannot run the takeover's
//! start, which lives in tenko-migrate. Documentation addresses (RFC 5737).
//!
//! | Given | Write | Expected |
//! |---|---|---|
//! | the start commits between the plan and the apply | a pool's deletion; a pool's option set; a scope's or a pool's options cleared; a policy of the scope deleted | 409 `migrate.takeover.running`, `reason` `job`, `scope`; nothing changed; again 409 |
//! | the same, the write names its own row's revision (`If-Match`) | the same writes | 409, not 412 |
//! | the write commits, then the start | the same writes | accepted; the start commits and holds the scope |
//! | no takeover | the same writes | accepted |
//! | no takeover, a scope write between the plan and the apply | the same writes | accepted |
//! | a held scope | the option set of a policy of the scope, set and cleared | 409 as above; the set unchanged |
//! | a held scope, the scope row written again between the plan and the apply | option sets of the server, a shared network, a policy without a scope | accepted in one proposal |

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tenko_core::{
    JobId, MessageKey, ObjectRef, PrefixId, Principal, RangeId, RequestCtx, Revision,
    SystemComponent, Timestamp,
    dhcp::{
        Condition, Join, LeaseTimes, Match, OptionData, OptionOwner, OptionSpace, PolicyAction,
        PolicyId, Term,
        tables::{OPTION_SETS, POLICIES, POOLS, SCOPES},
    },
    ipam::{RangeRole, Stamp},
    migrate::{codes::TAKEOVER_RUNNING, jobs::TAKEOVER},
};
use tenko_dhcp::config::{
    ConfigError, ConfigService, classes::NewPolicy, options::OptionInput, pools::PoolChange,
    scope_held, scopes::NewScope,
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{PrefixInput, RangeInput},
};
use tenko_jobs::{
    Job, JobKind, JobSpec, JobState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, Leadership, MemStore, ReadConsistency, ReadView,
    ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
};

const CIDR: &str = "192.0.2.0/24";

fn principal() -> Principal {
    Principal::system(SystemComponent::Api)
}

fn cx() -> RequestCtx {
    RequestCtx::new(principal())
}

fn at() -> Timestamp {
    "2026-12-01T12:00:00Z".parse().expect("time")
}

/// A store that lands another batch right before its next proposal (`before`) or right
/// after it (`after`, its result kept), and counts its proposals.
#[derive(Default)]
struct Racing {
    inner: MemStore,
    before: Mutex<Option<WriteBatch>>,
    after: Mutex<Option<WriteBatch>>,
    after_result: Mutex<Option<Result<Committed, StoreError>>>,
    proposals: AtomicUsize,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Racing {
    fn before(&self, batch: WriteBatch) {
        *lock(&self.before) = Some(batch);
    }

    fn after(&self, batch: WriteBatch) {
        *lock(&self.after) = Some(batch);
    }

    fn proposals(&self) -> usize {
        self.proposals.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl Store for Racing {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        self.proposals.fetch_add(1, Ordering::SeqCst);
        let before = lock(&self.before).take();
        if let Some(other) = before {
            self.inner.propose(other).await.expect("the batch before");
        }
        let result = self.inner.propose(batch).await;
        let after = lock(&self.after).take();
        if let Some(other) = after {
            let landed = self.inner.propose(other).await;
            *lock(&self.after_result) = Some(landed);
        }
        result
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

/// The network 192.0.2.0/24 with a DHCP pool .100-.199, its scope (off, as a takeover finds
/// it), the pool's settings, a policy of the scope, and option sets of the scope, the pool
/// and the policy.
struct World {
    racing: Arc<Racing>,
    config: Arc<ConfigService>,
    prefix: PrefixId,
    pool: RangeId,
    policy: PolicyId,
}

fn option(code: u16) -> OptionInput {
    OptionInput {
        space: OptionSpace::dhcp4(),
        code,
        data: None,
        typed: Some(OptionData::Ipv4 {
            values: vec![Ipv4Addr::new(192, 0, 2, 1)],
        }),
    }
}

fn policy(name: &str, scope: Option<PrefixId>) -> NewPolicy {
    NewPolicy {
        name: name.to_owned(),
        scope,
        order: None,
        enabled: None,
        condition: Condition {
            join: Join::And,
            terms: vec![Term::Match(Match::Architecture { code: 7 })],
        },
        action: PolicyAction::default(),
        description: None,
    }
}

async fn world() -> World {
    let racing = Arc::new(Racing::default());
    let store: Arc<dyn Store> = racing.clone();
    let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("IPAM");
    let config = ConfigService::with_direct_jobs(store);
    let (prefix, pool) = (PrefixId::generate(), RangeId::generate());
    let commands = [
        IpamCommand::CreatePrefix(PrefixInput {
            id: Some(prefix),
            vrf: None,
            cidr: CIDR.parse().expect("cidr"),
            role: None,
            status: None,
            vlan: None,
            site: None,
            alarm: None,
            alloc: None,
            dns_reverse: None,
            tags: BTreeSet::new(),
            custom: BTreeMap::new(),
            description: None,
        }),
        IpamCommand::CreateRange(RangeInput {
            id: Some(pool),
            prefix,
            first: "192.0.2.100".parse().expect("ip"),
            last: "192.0.2.199".parse().expect("ip"),
            role: RangeRole::DhcpPool,
            status: None,
            lease_secs: None,
            delegated_len: None,
            tags: BTreeSet::new(),
            custom: BTreeMap::new(),
            description: None,
        }),
    ];
    (ipam
        .execute(&commands, &cx(), &PlanOptions::default())
        .await)
        .expect("the network");
    let scope = NewScope {
        prefix,
        enabled: Some(false),
        lease: None,
        authoritative: None,
        server_id: None,
        ddns: None,
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
    };
    (config.create_scope(&cx(), scope, true).await).expect("the scope");
    let change = PoolChange {
        classes: Vec::new(),
        lease: Some(LeaseTimes::fixed(600)),
    };
    (config.set_pool(&cx(), pool, change, None).await).expect("the pool");
    let (policy, _) = (config
        .create_policy(&cx(), policy("uefi", Some(prefix)))
        .await)
        .expect("the policy");
    for owner in [
        OptionOwner::Scope(prefix),
        OptionOwner::Pool(pool),
        OptionOwner::Policy(policy.id),
    ] {
        (config
            .set_option_set(&cx(), owner, vec![option(3)], None, true)
            .await)
            .expect("options");
    }
    World {
        racing,
        config,
        prefix,
        pool,
        policy: policy.id,
    }
}

impl World {
    async fn view(&self) -> Arc<dyn ReadView> {
        self.racing
            .read(ReadConsistency::Local)
            .await
            .expect("view")
    }

    async fn held(&self) -> Option<&'static str> {
        let view = self.view().await;
        let cidr = CIDR.parse().expect("cidr");
        scope_held(view.as_ref(), self.prefix, cidr).expect("scope_held")
    }

    /// The rows the writes change: the pool's settings, the option sets of the scope, the
    /// pool and the policy, and the policy, each with its revision.
    async fn rows(&self) -> Vec<Option<Revision>> {
        let view = self.view().await;
        let set = |owner| {
            (view.get_typed(&OPTION_SETS, &owner))
                .expect("read")
                .map(|(_, revision)| revision)
        };
        vec![
            (view.get_typed(&POOLS, &self.pool))
                .expect("read")
                .map(|(_, revision)| revision),
            set(OptionOwner::Scope(self.prefix)),
            set(OptionOwner::Pool(self.pool)),
            set(OptionOwner::Policy(self.policy)),
            (view.get_typed(&POLICIES, &self.policy))
                .expect("read")
                .map(|(_, revision)| revision),
        ]
    }

    /// The batch of a takeover window's start for this scope, staged against the scope
    /// row as it reads now. The single place that knows the start's batch: an open job of
    /// kind `migrate.takeover` that targets the prefix (its record, state row and target
    /// row, as a submission leaves them), and the scope row written again unchanged, with
    /// the revision read as its precondition. Should the start's batch change, change it
    /// here.
    async fn start_batch(&self) -> WriteBatch {
        let view = self.view().await;
        let (scope, revision) = (view.get_typed(&SCOPES, &self.prefix))
            .expect("read")
            .expect("the scope");
        let job = Job {
            id: JobId::generate(),
            spec: JobSpec {
                kind: JobKind::from_static(TAKEOVER),
                title: MessageKey::from_static("jobs.test.title"),
                targets: vec![ObjectRef::from(self.prefix)],
                steps: Vec::new(),
                timeout: Duration::from_secs(3_600),
                group: None,
                group_limit: None,
                idempotency: None,
                node: None,
            },
            state: JobState::Queued,
            steps: Vec::new(),
            created: Stamp::new(at(), principal()),
            started: None,
            runner: None,
            revision: Revision::ZERO,
            cancel_requested: None,
            error: None,
            finished: None,
        };
        let mut batch = WriteBatch::new(principal(), at());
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

    /// The scope row written again with another description: a scope write that is no
    /// takeover.
    async fn scope_write(&self) -> WriteBatch {
        let view = self.view().await;
        let (mut scope, _) = (view.get_typed(&SCOPES, &self.prefix))
            .expect("read")
            .expect("the scope");
        scope.description = Some("changed by a person".to_owned());
        let mut batch = WriteBatch::new(principal(), at());
        batch
            .put_typed(&SCOPES, &self.prefix, &scope)
            .expect("scope");
        batch
    }

    /// A takeover window's start, committed now.
    async fn start(&self) {
        let batch = self.start_batch().await;
        self.racing.inner.propose(batch).await.expect("the start");
        assert_eq!(self.held().await, Some("job"), "setup: the start holds");
    }
}

/// The writes whose guard judges the scope in one view and whose batch, today, expects
/// only their own rows.
#[derive(Debug, Clone, Copy)]
enum Write {
    DeletePool,
    SetPoolOptions,
    ClearScopeOptions,
    ClearPoolOptions,
    DeletePolicy,
}

impl Write {
    const ALL: [Self; 5] = [
        Self::DeletePool,
        Self::SetPoolOptions,
        Self::ClearScopeOptions,
        Self::ClearPoolOptions,
        Self::DeletePolicy,
    ];

    /// The revision of the write's own row, as an `If-Match` names it.
    async fn own_revision(self, world: &World) -> Revision {
        let view = world.view().await;
        let set = |owner| {
            (view.get_typed(&OPTION_SETS, &owner))
                .expect("read")
                .expect("the set")
                .1
        };
        match self {
            Self::DeletePool => {
                (view.get_typed(&POOLS, &world.pool))
                    .expect("read")
                    .expect("the pool")
                    .1
            }
            Self::SetPoolOptions | Self::ClearPoolOptions => set(OptionOwner::Pool(world.pool)),
            Self::ClearScopeOptions => set(OptionOwner::Scope(world.prefix)),
            Self::DeletePolicy => {
                (view.get_typed(&POLICIES, &world.policy))
                    .expect("read")
                    .expect("the policy")
                    .1
            }
        }
    }

    async fn run(self, world: &World, expect: Option<Revision>) -> Result<(), ConfigError> {
        let config = &world.config;
        match self {
            Self::DeletePool => config
                .delete_pool(&cx(), world.pool, expect)
                .await
                .map(drop),
            Self::SetPoolOptions => {
                let owner = OptionOwner::Pool(world.pool);
                let inputs = vec![option(3), option(6)];
                (config
                    .set_option_set(&cx(), owner, inputs, expect, true)
                    .await)
                    .map(drop)
            }
            Self::ClearScopeOptions => {
                let owner = OptionOwner::Scope(world.prefix);
                (config.delete_option_set(&cx(), owner, expect, true).await).map(drop)
            }
            Self::ClearPoolOptions => {
                let owner = OptionOwner::Pool(world.pool);
                (config.delete_option_set(&cx(), owner, expect, true).await).map(drop)
            }
            Self::DeletePolicy => {
                (config.delete_policy(&cx(), world.policy, expect).await).map(drop)
            }
        }
    }
}

/// The refusal of a held scope: 409 `migrate.takeover.running`, `reason` `job`, the
/// scope's network.
#[track_caller]
fn assert_held(result: Result<(), ConfigError>, what: &str) {
    let error = result.expect_err(what);
    let coded = error.coded();
    assert_eq!(
        (coded.code.as_ref(), coded.status),
        (TAKEOVER_RUNNING, 409),
        "{what}: {error:?}"
    );
    assert_eq!(
        coded.params.get("reason").map(String::as_str),
        Some("job"),
        "{what}"
    );
    assert_eq!(
        coded.params.get("scope").map(String::as_str),
        Some(CIDR),
        "{what}"
    );
}

#[track_caller]
fn assert_accepted(result: Result<(), ConfigError>, what: &str) {
    if let Err(error) = result {
        panic!("{what} refused: {error:?}");
    }
}

/// The start commits between the write's plan and its apply: the write is refused and
/// changes nothing; a retry is refused while the job holds the scope.
async fn refused_after_a_start(write: Write, expect: bool) {
    let world = world().await;
    let rows = world.rows().await;
    let expect = if expect {
        Some(write.own_revision(&world).await)
    } else {
        None
    };
    world.racing.before(world.start_batch().await);
    let what = format!("{write:?} (If-Match {expect:?})");
    assert_held(write.run(&world, expect).await, &what);
    assert_eq!(world.held().await, Some("job"), "{what}: the start went in");
    assert_eq!(world.rows().await, rows, "{what}: nothing changed");
    assert_held(write.run(&world, None).await, &format!("{what}, again"));
    assert_eq!(world.rows().await, rows, "{what}: nothing changed again");
}

#[tokio::test]
async fn a_pool_deletion_planned_before_a_start_is_refused_after_it() {
    refused_after_a_start(Write::DeletePool, false).await;
}

#[tokio::test]
async fn a_pool_option_set_planned_before_a_start_is_refused_after_it() {
    refused_after_a_start(Write::SetPoolOptions, false).await;
}

#[tokio::test]
async fn options_cleared_from_a_scope_or_pool_before_a_start_are_refused_after_it() {
    refused_after_a_start(Write::ClearScopeOptions, false).await;
    refused_after_a_start(Write::ClearPoolOptions, false).await;
}

#[tokio::test]
async fn a_scope_s_policy_deletion_planned_before_a_start_is_refused_after_it() {
    refused_after_a_start(Write::DeletePolicy, false).await;
}

/// The write names its own row's revision, which the start does not change: the scope
/// row's new revision answers the hold's 409, never a 412.
#[tokio::test]
async fn an_if_match_stale_only_by_the_scope_row_answers_the_hold_not_412() {
    for write in Write::ALL {
        refused_after_a_start(write, true).await;
    }
}

/// The write commits first and the start right after it, against the scope row the start
/// read before the write: the write lands, the start's batch still commits (the write
/// changes no scope row) and holds the scope.
#[tokio::test]
async fn a_write_committed_before_a_start_lands_and_the_start_holds() {
    for write in Write::ALL {
        let world = world().await;
        let rows = world.rows().await;
        world.racing.after(world.start_batch().await);
        assert_accepted(write.run(&world, None).await, &format!("{write:?}"));
        let started = lock(&world.racing.after_result).take();
        assert!(
            matches!(started, Some(Ok(_))),
            "{write:?}: the start commits after the write: {started:?}"
        );
        assert_eq!(world.held().await, Some("job"), "{write:?}");
        assert_ne!(world.rows().await, rows, "{write:?}: the write landed");
    }
}

/// Without a takeover each write lands as before.
#[tokio::test]
async fn without_a_takeover_the_writes_land() {
    for write in Write::ALL {
        let world = world().await;
        let rows = world.rows().await;
        assert_accepted(write.run(&world, None).await, &format!("{write:?}"));
        assert_ne!(world.rows().await, rows, "{write:?}: the write landed");
        assert_eq!(world.held().await, None);
    }
}

/// Without a takeover, a person's scope write that commits between the plan and the apply
/// of one of these writes does not stop it: it lands, planned again if need be.
#[tokio::test]
async fn a_scope_write_between_plan_and_apply_does_not_stop_the_writes() {
    for write in Write::ALL {
        let world = world().await;
        let rows = world.rows().await;
        world.racing.before(world.scope_write().await);
        assert_accepted(write.run(&world, None).await, &format!("{write:?}"));
        assert_ne!(world.rows().await, rows, "{write:?}: the write landed");
        let view = world.view().await;
        let (scope, _) = (view.get_typed(&SCOPES, &world.prefix))
            .expect("read")
            .expect("the scope");
        assert_eq!(
            scope.description.as_deref(),
            Some("changed by a person"),
            "{write:?}: the scope write landed too"
        );
    }
}

/// The option set of a policy of a held scope is held as the policy is: its set and its
/// clearing are refused, and the set stays.
#[tokio::test]
async fn a_held_scope_s_policy_option_set_is_neither_set_nor_cleared() {
    let world = world().await;
    world.start().await;
    let rows = world.rows().await;
    let owner = OptionOwner::Policy(world.policy);
    let inputs = vec![option(3), option(6)];
    let set = world
        .config
        .set_option_set(&cx(), owner, inputs, None, true)
        .await;
    assert_held(set.map(drop), "set_option_set policy");
    let cleared = world
        .config
        .delete_option_set(&cx(), owner, None, true)
        .await;
    assert_held(cleared.map(drop), "delete_option_set policy");
    assert_eq!(world.rows().await, rows, "nothing changed");
}

/// The option sets above or beside a held scope (the server's, a shared network's, a
/// policy's without a scope) read no scope row and expect none: a scope row written again
/// between the plan and the apply leaves each write one proposal, accepted.
#[tokio::test]
async fn option_sets_above_or_beside_a_held_scope_expect_no_scope_row() {
    let world = world().await;
    let config = &world.config;
    let (network, _) = (config.create_shared_network(&cx(), "office".to_owned(), None, None))
        .await
        .expect("the shared network");
    let (free, _) = (config.create_policy(&cx(), policy("anywhere", None)).await)
        .expect("a policy without a scope");
    world.start().await;
    for owner in [
        OptionOwner::Server,
        OptionOwner::SharedNetwork(network.id),
        OptionOwner::Policy(free.id),
    ] {
        world.racing.before(world.start_batch().await);
        let before = world.racing.proposals();
        let set = config
            .set_option_set(&cx(), owner, vec![option(3)], None, true)
            .await;
        assert_accepted(set.map(drop), &format!("set {owner:?}"));
        assert_eq!(
            world.racing.proposals() - before,
            1,
            "set {owner:?}: one proposal, no scope row expected"
        );
        world.racing.before(world.start_batch().await);
        let before = world.racing.proposals();
        let cleared = config.delete_option_set(&cx(), owner, None, true).await;
        assert_accepted(cleared.map(drop), &format!("clear {owner:?}"));
        assert_eq!(
            world.racing.proposals() - before,
            1,
            "clear {owner:?}: one proposal, no scope row expected"
        );
    }
}
