//! IPAM's writes of a DHCP pool range in a network whose DHCP scope a takeover holds: a
//! pool's range is what the takeover's check compared with the source server, so a pool
//! range created, changed, deleted or restored, and a range whose role turns into or out of
//! a DHCP pool, are refused while the scope is held, as a renumbering of the prefix is. A
//! write that judged the scope free and commits after a takeover's start is stale and is
//! refused when planned again. A range of another role is written as before.
//!
//! The scope row and the start are staged directly ([`World::start_batch`]): tenko-ipam
//! cannot run the DHCP configuration service or the takeover's start. Documentation
//! addresses (RFC 5737).
//!
//! | Given | Write | Expected |
//! |---|---|---|
//! | a held scope | a pool range created, updated, deleted, restored; a role into or out of `dhcp_pool` | 409 `migrate.takeover.running`, `reason` `job`, `scope`; the ranges unchanged |
//! | the start commits between the plan and the apply | a pool range updated | 409 as above; again 409 |
//! | the update commits, then the start | a pool range updated | accepted; the scope held afterwards |
//! | no takeover | the pool writes | accepted |
//! | a held scope, the scope row written again between the plan and the apply | writes of an infrastructure range | accepted in one proposal |
//! | no takeover | a fixed address in the pool or over a lease row; a pool made smaller | the scope row written again, unchanged |
//! | a held scope | a fixed address in the pool | 409 as above; outside every pool accepted |
//! | a held scope, switched off or on | the end of a reservation outside every pool | accepted; the scope row written again when it is on |

mod common;

use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::{address, fetch, range};
use tenko_core::{
    JobId, MessageKey, ObjectRef, PrefixId, Principal, RangeId, RequestCtx, Revision,
    SystemComponent, Timestamp,
    dhcp::{
        DdnsPolicy, Scope,
        tables::{LEASES, SCOPES},
    },
    ipam::{AssignmentMode, Prefix, RangeRole, Stamp},
    migrate::{codes::TAKEOVER_RUNNING, jobs::TAKEOVER},
};
use tenko_ipam::{
    Applied, IpamCommand, IpamError, IpamService, PlanOptions,
    command::{PrefixInput, RangeInput, RangePatch, UpdateRange},
    tables::RANGES,
    takeover::scope_held,
};
use tenko_jobs::{
    Job, JobKind, JobSpec, JobState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, KeyRange, Leadership, MemStore, ReadConsistency,
    ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter, WriteBatch,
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

/// The network 192.0.2.0/24 with its DHCP scope (off), a pool .100-.199, an
/// infrastructure range .1-.9 and a deleted pool .200-.209.
struct World {
    racing: Arc<Racing>,
    ipam: Arc<IpamService>,
    prefix: PrefixId,
    pool: RangeId,
    infra: RangeId,
    deleted: RangeId,
}

fn with_id(id: RangeId, input: RangeInput) -> RangeInput {
    RangeInput {
        id: Some(id),
        ..input
    }
}

async fn world() -> World {
    let racing = Arc::new(Racing::default());
    let store: Arc<dyn Store> = racing.clone();
    let ipam = IpamService::with_direct_jobs(store).expect("IPAM");
    let (prefix, pool, infra, deleted) = (
        PrefixId::generate(),
        RangeId::generate(),
        RangeId::generate(),
        RangeId::generate(),
    );
    let commands = [
        IpamCommand::CreatePrefix(PrefixInput {
            id: Some(prefix),
            ..common::prefix(None, CIDR)
        }),
        IpamCommand::CreateRange(with_id(
            pool,
            range(prefix, "192.0.2.100", "192.0.2.199", RangeRole::DhcpPool),
        )),
        IpamCommand::CreateRange(with_id(
            infra,
            range(prefix, "192.0.2.1", "192.0.2.9", RangeRole::Infrastructure),
        )),
        IpamCommand::CreateRange(with_id(
            deleted,
            range(prefix, "192.0.2.200", "192.0.2.209", RangeRole::DhcpPool),
        )),
    ];
    (ipam
        .execute(&commands, &cx(), &PlanOptions::default())
        .await)
        .expect("the network");
    let delete = [IpamCommand::Delete {
        object: deleted.into(),
        expected: None,
        cascade: false,
    }];
    (ipam.execute(&delete, &cx(), &PlanOptions::default()).await).expect("the deleted pool");
    let stamp = Stamp::new(at(), principal());
    let scope = Scope {
        prefix,
        enabled: false,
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
        updated: stamp,
    };
    let mut batch = WriteBatch::new(principal(), at());
    batch.put_typed(&SCOPES, &prefix, &scope).expect("scope");
    racing.inner.propose(batch).await.expect("the scope");
    World {
        racing,
        ipam,
        prefix,
        pool,
        infra,
        deleted,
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

    /// Every range row with its revision.
    async fn ranges(&self) -> Vec<(RangeId, Revision)> {
        let view = self.view().await;
        let rows = view.scan_typed(&RANGES, KeyRange::all(), usize::MAX, false);
        (rows.expect("read").into_iter())
            .map(|(id, _, revision)| (id, revision))
            .collect()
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

    /// A takeover window's start, committed now.
    async fn start(&self) {
        let batch = self.start_batch().await;
        self.racing.inner.propose(batch).await.expect("the start");
        assert_eq!(self.held().await, Some("job"), "setup: the start holds");
    }

    async fn run(&self, command: IpamCommand) -> Result<Applied, IpamError> {
        (self.ipam)
            .execute(&[command], &cx(), &PlanOptions::default())
            .await
    }
}

fn update(id: RangeId, patch: RangePatch) -> IpamCommand {
    IpamCommand::UpdateRange(UpdateRange {
        id,
        expected: None,
        patch,
    })
}

/// The writes of a pool range, and the role changes into and out of a pool.
fn pool_writes(world: &World) -> Vec<(&'static str, IpamCommand)> {
    let last = |ip: &str| RangePatch {
        last: Some(ip.parse().expect("ip")),
        ..RangePatch::default()
    };
    let role = |role| RangePatch {
        role: Some(role),
        ..RangePatch::default()
    };
    vec![
        (
            "create a pool",
            IpamCommand::CreateRange(range(
                world.prefix,
                "192.0.2.210",
                "192.0.2.219",
                RangeRole::DhcpPool,
            )),
        ),
        ("update a pool", update(world.pool, last("192.0.2.189"))),
        (
            "delete a pool",
            IpamCommand::Delete {
                object: world.pool.into(),
                expected: None,
                cascade: false,
            },
        ),
        (
            "restore a pool",
            IpamCommand::Restore {
                object: world.deleted.into(),
                expected: None,
            },
        ),
        (
            "turn a range into a pool",
            update(world.infra, role(RangeRole::DhcpPool)),
        ),
        (
            "turn a pool into another range",
            update(world.pool, role(RangeRole::Infrastructure)),
        ),
    ]
}

/// The refusal of a held scope: 409 `migrate.takeover.running`, `reason` `job`, the
/// scope's network.
#[track_caller]
fn assert_held(result: Result<Applied, IpamError>, what: &str) {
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

#[tokio::test]
async fn pool_range_writes_in_a_held_scope_are_refused() {
    let names = pool_writes(&world().await).len();
    for n in 0..names {
        let world = world().await;
        let (what, command) = pool_writes(&world).swap_remove(n);
        world.start().await;
        let ranges = world.ranges().await;
        assert_held(world.run(command).await, what);
        assert_eq!(world.ranges().await, ranges, "{what}: the ranges unchanged");
    }
}

/// The start commits between the update's plan and its apply: the update is stale, is
/// planned again and refused; a retry is refused while the job holds the scope.
#[tokio::test]
async fn a_pool_update_planned_before_a_start_is_refused_after_it() {
    let world = world().await;
    let ranges = world.ranges().await;
    world.racing.before(world.start_batch().await);
    let (what, command) = pool_writes(&world).swap_remove(1);
    assert_held(world.run(command.clone()).await, what);
    assert_eq!(world.held().await, Some("job"), "the start went in");
    assert_eq!(world.ranges().await, ranges, "the ranges unchanged");
    assert_held(world.run(command).await, "again");
    assert_eq!(world.ranges().await, ranges, "the ranges unchanged again");
}

/// The update commits first and the start right after it: the update lands. The start's
/// batch read the scope row before the update; it commits, or, when the update wrote the
/// scope row again as a renumbering does, it loses and a start after it commits. Either
/// way the scope is held afterwards.
#[tokio::test]
async fn a_pool_update_committed_before_a_start_lands() {
    let world = world().await;
    let ranges = world.ranges().await;
    world.racing.after(world.start_batch().await);
    let (what, command) = pool_writes(&world).swap_remove(1);
    world.run(command).await.expect(what);
    assert_ne!(world.ranges().await, ranges, "the update landed");
    let started = lock(&world.racing.after_result).take();
    match started {
        Some(Ok(_)) => {}
        Some(Err(StoreError::PreconditionFailed(_))) => world.start().await,
        other => panic!("the start after the update: {other:?}"),
    }
    assert_eq!(world.held().await, Some("job"));
}

/// Without a takeover each pool write lands.
#[tokio::test]
async fn without_a_takeover_pool_range_writes_land() {
    let names = pool_writes(&world().await).len();
    for n in 0..names {
        let world = world().await;
        let (what, command) = pool_writes(&world).swap_remove(n);
        let ranges = world.ranges().await;
        world.run(command).await.expect(what);
        assert_ne!(world.ranges().await, ranges, "{what}: landed");
    }
}

/// A range of another role in a held prefix is written as before and expects no scope
/// row: a scope row written again between the plan and the apply leaves each write one
/// proposal, accepted.
#[tokio::test]
async fn ranges_of_another_role_in_a_held_scope_expect_no_scope_row() {
    let world = world().await;
    world.start().await;
    let other = RangeId::generate();
    let last = RangePatch {
        last: Some("192.0.2.8".parse().expect("ip")),
        ..RangePatch::default()
    };
    let delete = |id: RangeId| IpamCommand::Delete {
        object: id.into(),
        expected: None,
        cascade: false,
    };
    let commands = [
        (
            "create",
            IpamCommand::CreateRange(with_id(
                other,
                range(
                    world.prefix,
                    "192.0.2.20",
                    "192.0.2.29",
                    RangeRole::Infrastructure,
                ),
            )),
        ),
        ("update", update(world.infra, last)),
        ("delete", delete(other)),
        (
            "restore",
            IpamCommand::Restore {
                object: other.into(),
                expected: None,
            },
        ),
    ];
    for (what, command) in commands {
        world.racing.before(world.start_batch().await);
        let before = world.racing.proposals.load(Ordering::SeqCst);
        world.run(command).await.expect(what);
        assert_eq!(
            world.racing.proposals.load(Ordering::SeqCst) - before,
            1,
            "{what}: one proposal, no scope row expected"
        );
    }
}

/// The fixed addresses and the pool writes of T13, and whether each writes the scope's row
/// again: an address taken in a pool or over a lease row does, and a pool that loses addresses.
fn takes(world: &World) -> Vec<(&'static str, IpamCommand, bool)> {
    let take = |ip| IpamCommand::CreateAddress(address(None, ip));
    let described = RangePatch {
        description: Some(Some("the same pool".to_owned())),
        ..RangePatch::default()
    };
    let mut takes = vec![
        ("an address in the pool", take("192.0.2.150"), true),
        ("an address over a released lease", take("192.0.2.60"), true),
        ("an address outside the pools", take("192.0.2.50"), false),
        ("a description", update(world.pool, described), false),
    ];
    let smaller = pool_writes(world).into_iter().filter(|(what, _)| {
        [
            "update a pool",
            "delete a pool",
            "turn a pool into another range",
        ]
        .contains(what)
    });
    takes.extend(smaller.map(|(what, command)| (what, command, true)));
    takes
}

/// T13: the row is written again with the same content, `updated` included, so a lease decided
/// before fails; every other write leaves it alone, so no lease under way fails for nothing.
#[tokio::test]
async fn t13_a_taken_address_or_a_smaller_pool_writes_the_scope_row_again_unchanged() {
    let mut wrong = Vec::new();
    for n in 0..takes(&world().await).len() {
        let world = world().await;
        let (what, command, again) = takes(&world).swap_remove(n);
        let vrf = fetch::<Prefix>(&world.ipam, world.prefix).await.vrf;
        let released = serde_json::from_value(serde_json::json!({
            "addr": "192.0.2.60", "vrf": vrf, "scope": world.prefix, "state": "released",
            "client": { "htype": 1, "chaddr": "00005e005309" }, "cltt": at(), "ends": at(), "node": 1
        }));
        let key = (vrf, "192.0.2.60".parse().expect("ip"));
        let mut batch = WriteBatch::new(principal(), at());
        (batch.put_typed(&LEASES, &key, &released.expect("a lease"))).expect("a row");
        world.racing.propose(batch).await.expect("the lease row");
        let row = async || {
            let row = world.view().await.get_typed(&SCOPES, &world.prefix);
            row.expect("read").expect("the scope")
        };
        let (before, old) = row().await;
        world.run(command).await.expect(what);
        let (after, new) = row().await;
        assert_eq!(after, before, "{what}: the same content");
        if (new != old) != again {
            wrong.push(what);
        }
    }
    assert!(
        wrong.is_empty(),
        "written again or not, against the rule: {wrong:?}"
    );
}

#[tokio::test]
async fn t13_a_held_scope_refuses_a_fixed_address_in_its_pool() {
    let world = world().await;
    world.start().await;
    let take = |ip| world.run(IpamCommand::CreateAddress(address(None, ip)));
    take("192.0.2.50").await.expect("outside the pools");
    assert_held(take("192.0.2.150").await, "an address in the pool");
}

/// Freeing an address is never refused. A takeover's window expects the row of its scope, which is
/// off and gives no lease, so the end of a reservation leaves that row alone.
#[tokio::test]
async fn a_reservation_ends_in_a_held_scope() {
    for on in [false, true] {
        let world = world().await;
        let (host, interface) = common::host(
            "printer01",
            AssignmentMode::Reserved,
            Some("00:00:5e:00:53:01"),
        );
        let mut reserved = address(None, "192.0.2.50");
        reserved.interface = Some(interface);
        world
            .run(IpamCommand::CreateHost(host))
            .await
            .expect("the host");
        let reserved = world.run(IpamCommand::CreateAddress(reserved)).await;
        let reserved = reserved.expect("the reservation").results[0];
        let row = async || {
            let row = world.view().await.get_typed(&SCOPES, &world.prefix);
            row.expect("read").expect("the scope")
        };
        let (mut scope, _) = row().await;
        scope.enabled = on;
        let mut batch = WriteBatch::new(principal(), at());
        (batch.put_typed(&SCOPES, &world.prefix, &scope)).expect("scope");
        world.racing.inner.propose(batch).await.expect("the switch");
        world.start().await;
        let (_, before) = row().await;
        let delete = IpamCommand::Delete {
            object: reserved,
            expected: None,
            cascade: false,
        };
        world.run(delete).await.expect("the reservation ends");
        assert_eq!(row().await.1 != before, on, "switched on: {on}");
    }
}
