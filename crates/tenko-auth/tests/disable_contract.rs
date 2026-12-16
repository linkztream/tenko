//! An administrator can always disable an account, also when the disk has no room for
//! ordinary writes: the contract of the disable at every free-space level, tested from its
//! public interfaces by somebody who did not write it.
//!
//! The real `AuthService` on a single-voter `RaftStore` whose free space the test hook
//! `FREE_BYTES` stands in for. A recording store in front of the Raft store keeps every
//! batch the service proposes, so a test reads what a disable writes; it can also refuse a
//! chosen batch before it reaches the store, hold one until the test lets it go, or make two
//! marked batches wait for each other.
//!
//! The people of the tests: the administrator on a full disk; the disabled person with an
//! open session, a token and a pending second factor; an honest holder whose access came
//! through the disabled person; somebody who tries to use the disable's way past the disk
//! guard for other writes.

use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tenko_auth::{
    AuthError, LoginOutcome, NewSession,
    model::{ACCESS_ENDS, GRANTS, GrantId, GrantRecord, USERS, UserRecord},
    recovery::StoredRecoveryCode,
    roles::RoleName,
    service::{
        CodeLogin, GrantCreate, PasswordLogin, TokenCreate, TotpEnrollFinish, UserCreate,
        UserUpdate, types::SecretString,
    },
    settings::Profile,
    testing::TestEnv,
    totp::{self, TotpParams},
};
use tenko_core::{
    Action, Anchors, AuthStrength, Coded, CounterKey, Credentials, ObjectKind, ObjectRef, PrefixId,
    Principal, RequestCtx, Revision, ScopeRule, SessionId, Timestamp, UserId, VrfId,
    audit::AuditRecord, testing::wait_until_async,
};
use tenko_store::{
    AnchorResolver, ChangeStream, Committed, DerivedIndex, KeyRange, Mutation, Precondition,
    Pressure, ReadConsistency, ReadView, ReadViewExt, SignIn, Store, StoreError, StoreSafety,
    StoreStatus, WatchFilter, WriteBatch,
    api::DISK_FLOOR_BYTES,
    raft::{RaftStore, RaftStoreConfig},
    tables,
    test_hooks::{FAIL_LOG, FREE_BYTES},
};
use tenko_vault::{KekRing, MemKek, StoreVault};
use tokio::sync::{Barrier, Notify};
use uuid::Uuid;

/// How long the recording store waits for an order the test sets up; reaching it means the
/// order did not happen.
const LIMIT: Duration = Duration::from_secs(30);

const V1: VrfId = VrfId::from_uuid(Uuid::from_u128(0x01));
/// 192.0.2.0/24.
const P1: PrefixId = PrefixId::from_uuid(Uuid::from_u128(0x21));
/// 192.0.2.0/25, inside P1.
const P2: PrefixId = PrefixId::from_uuid(Uuid::from_u128(0x22));
const HOST_P2: ObjectRef = ObjectRef::new(ObjectKind::Host, Uuid::from_u128(0x31));

const ADMINS: CounterKey = CounterKey::new("auth.admins");

// Documentation PINs for the Home profile.
const PIN_X: &str = "593618";
const PIN_H: &str = "720459";
const PIN_S: &str = "836251";
/// An administrator's password meets the administrator rule, which a PIN does not.
const ADMIN_PASS: &str = "lantern harbor quartz 4821";

fn prefix(id: PrefixId) -> ScopeRule {
    ScopeRule::Prefix { id, subtree: true }
}

/// The anchors of P1, P2 and a host in P2.
struct Anchored;

impl AnchorResolver for Anchored {
    fn anchors(&self, _: &dyn ReadView, object: &ObjectRef) -> Result<Anchors, StoreError> {
        let p1 = Anchors {
            vrf: Some(V1),
            prefixes: vec![vec![P1]],
            ..Anchors::default()
        };
        let p2 = Anchors {
            vrf: Some(V1),
            prefixes: vec![vec![P2, P1]],
            ..Anchors::default()
        };
        let anchors = if *object == ObjectRef::from(P1) {
            p1
        } else if *object == ObjectRef::from(P2) || *object == HOST_P2 {
            p2
        } else if *object == ObjectRef::from(V1) {
            Anchors {
                vrf: Some(V1),
                ..Anchors::default()
            }
        } else {
            return Err(StoreError::Storage(format!("no anchors for {object}")));
        };
        Ok(Anchors {
            object: Some(*object),
            ..anchors
        })
    }
}

// ---------------------------------------------------------------------------------------
// The recording store
// ---------------------------------------------------------------------------------------

type Choice = Box<dyn Fn(&WriteBatch) -> bool + Send + Sync>;

/// A batch the service proposed, and whether the store took it.
#[derive(Clone)]
struct Seen {
    batch: WriteBatch,
    committed: bool,
}

/// A store in front of a [`RaftStore`] that records every proposal (see the module).
struct Recorder {
    inner: Arc<RaftStore>,
    seen: Mutex<Vec<Seen>>,
    refuse: Mutex<Option<Choice>>,
    hold: Mutex<Option<Choice>>,
    arrived: Notify,
    released: Notify,
    /// Marked batches that still wait at the barrier for another one.
    pair: Mutex<usize>,
    barrier: Barrier,
}

impl Recorder {
    fn new(inner: Arc<RaftStore>) -> Self {
        Self {
            inner,
            seen: Mutex::new(Vec::new()),
            refuse: Mutex::new(None),
            hold: Mutex::new(None),
            arrived: Notify::new(),
            released: Notify::new(),
            pair: Mutex::new(0),
            barrier: Barrier::new(2),
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("seen").clone()
    }

    fn clear(&self) {
        self.seen.lock().expect("seen").clear();
    }

    /// The marked batches proposed since the last [`Recorder::clear`].
    fn marked(&self) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|seen| seen.batch.sign_in() == Some(SignIn::Removal))
            .collect()
    }

    /// Refuses every batch `chosen` picks before it reaches the store, as a process that
    /// stops before its write does.
    fn refuse(&self, chosen: impl Fn(&WriteBatch) -> bool + Send + Sync + 'static) {
        *self.refuse.lock().expect("refuse") = Some(Box::new(chosen));
    }

    fn stop_refusing(&self) {
        *self.refuse.lock().expect("refuse") = None;
    }

    /// Holds the next batch `chosen` picks before it reaches the store.
    fn hold(&self, chosen: impl Fn(&WriteBatch) -> bool + Send + Sync + 'static) {
        *self.hold.lock().expect("hold") = Some(Box::new(chosen));
    }

    async fn held(&self) {
        tokio::time::timeout(LIMIT, self.arrived.notified())
            .await
            .expect("the chosen batch reaches the store: the order did not happen");
    }

    fn release(&self) {
        self.released.notify_one();
    }

    /// Makes the next two marked batches wait for each other before either reaches the
    /// store: both requests have read before either writes.
    fn pair_marked(&self) {
        *self.pair.lock().expect("pair") = 2;
    }
}

#[async_trait::async_trait]
impl Store for Recorder {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let refused = self
            .refuse
            .lock()
            .expect("refuse")
            .as_ref()
            .is_some_and(|chosen| chosen(&batch));
        if refused {
            self.seen.lock().expect("seen").push(Seen {
                batch,
                committed: false,
            });
            return Err(StoreError::Storage("refused by the test".to_owned()));
        }
        let paired = batch.sign_in() == Some(SignIn::Removal) && {
            let mut left = self.pair.lock().expect("pair");
            let paired = *left > 0;
            *left = left.saturating_sub(1);
            paired
        };
        if paired {
            tokio::time::timeout(LIMIT, self.barrier.wait())
                .await
                .expect("two marked batches meet: the race did not happen");
        }
        let held = self
            .hold
            .lock()
            .expect("hold")
            .take_if(|chosen| chosen(&batch))
            .is_some();
        if held {
            self.arrived.notify_one();
            tokio::time::timeout(LIMIT, self.released.notified())
                .await
                .expect("the test releases the held batch: the order did not happen");
        }
        let result = self.inner.propose(batch.clone()).await;
        self.seen.lock().expect("seen").push(Seen {
            batch,
            committed: result.is_ok(),
        });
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

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }

    fn max_batch_bytes(&self) -> usize {
        self.inner.max_batch_bytes()
    }

    fn pressure(&self) -> tokio::sync::watch::Receiver<Pressure> {
        self.inner.pressure()
    }

    fn safety(&self) -> Option<StoreSafety> {
        self.inner.safety()
    }

    fn sole_voter(&self) -> bool {
        self.inner.sole_voter()
    }
}

// ---------------------------------------------------------------------------------------
// The installation
// ---------------------------------------------------------------------------------------

type Env = TestEnv<Recorder, StoreVault>;

struct Lab {
    env: Env,
    raft: Arc<RaftStore>,
    admin: RequestCtx,
    admin_id: UserId,
}

fn config(dir: &Path, max_batch_bytes: Option<usize>) -> RaftStoreConfig {
    let mut config = RaftStoreConfig::new(dir);
    config.fsync_probe_samples = 0;
    if let Some(bytes) = max_batch_bytes {
        config.coalescer.max_batch_bytes = bytes;
    }
    config
}

/// The service over an open Raft store.
async fn service_over(raft: Arc<RaftStore>, kek: &Arc<MemKek>) -> Env {
    let recorder = Arc::new(Recorder::new(raft));
    let store: Arc<dyn Store> = recorder.clone();
    let vault = Arc::new(
        StoreVault::open(store, KekRing::new(kek.clone()))
            .await
            .expect("the vault"),
    );
    let env = TestEnv::over(recorder, vault).await;
    env.service.set_anchor_resolver(Arc::new(Anchored));
    env
}

impl Lab {
    /// A Home installation (PINs meet every requirement) on a Raft store in `dir`.
    async fn open(dir: &Path, kek: &Arc<MemKek>, max_batch_bytes: Option<usize>) -> Self {
        let raft = Arc::new(
            RaftStore::open(config(dir, max_batch_bytes))
                .await
                .expect("open"),
        );
        let env = service_over(raft.clone(), kek).await;
        let session = env.setup(Profile::Home).await.expect("setup");
        let admin_id = session.info.user.id;
        let admin = env.session_ctx(&session).await.expect("ctx");
        let lab = Self {
            env,
            raft,
            admin,
            admin_id,
        };
        lab.room().await;
        lab
    }

    /// The service again over the store in `dir`, as a start after a stop.
    async fn reopen(dir: &Path, kek: &Arc<MemKek>, admin_id: UserId) -> Self {
        let raft = Arc::new(RaftStore::open(config(dir, None)).await.expect("reopen"));
        let env = service_over(raft.clone(), kek).await;
        let admin = admin_ctx(&env, admin_id);
        Self {
            env,
            raft,
            admin,
            admin_id,
        }
    }

    fn rec(&self) -> &Recorder {
        &self.env.store
    }

    async fn free_space(&self, free: u64, pressure: Pressure) {
        free_space(&self.raft, free, pressure).await;
    }

    async fn below_the_margin(&self) {
        let reserve = self.raft.safety().expect("safety").reserve_bytes;
        self.free_space(reserve / 2 * 3, Pressure::Margin).await;
    }

    async fn below_the_reserve(&self) {
        self.free_space(DISK_FLOOR_BYTES + 1024 * 1024, Pressure::Reserve)
            .await;
    }

    async fn room(&self) {
        self.free_space(u64::MAX, Pressure::Normal).await;
    }

    async fn user(&self, name: &str, pin: &str, roles: &[RoleName]) -> UserId {
        self.env
            .service
            .create_user(
                &self.admin,
                &UserCreate {
                    name: name.to_owned(),
                    display_name: None,
                    password: Some(SecretString::new(pin)),
                    roles: roles.to_vec(),
                    language: None,
                },
            )
            .await
            .expect("the user is created")
            .id
    }

    async fn sign_in(&self, name: &str, pin: &str) -> NewSession {
        let outcome = self
            .env
            .service
            .login_password(
                &self.env.public_ctx(),
                Some("test-agent"),
                &PasswordLogin {
                    user_name: name.to_owned(),
                    password: SecretString::new(pin),
                    provider: None,
                },
            )
            .await
            .expect("the sign-in");
        let LoginOutcome::Session(session) = outcome else {
            panic!("a session");
        };
        self.env.accept_password(session.info.user.id).await;
        session
    }

    async fn grant(
        &self,
        ctx: &RequestCtx,
        subject: UserId,
        role: RoleName,
        scope: ScopeRule,
    ) -> Result<GrantId, AuthError> {
        self.env
            .service
            .create_grant(
                ctx,
                &GrantCreate {
                    subject,
                    role,
                    scope,
                    delegable: true,
                },
            )
            .await
            .map(|grant| grant.id)
    }

    async fn disable(&self, ctx: &RequestCtx, id: UserId) -> Result<(), AuthError> {
        self.update(
            ctx,
            id,
            UserUpdate {
                disabled: Some(true),
                ..UserUpdate::default()
            },
        )
        .await
    }

    async fn update(
        &self,
        ctx: &RequestCtx,
        id: UserId,
        update: UserUpdate,
    ) -> Result<(), AuthError> {
        self.env
            .service
            .update_user(ctx, id, &update, None)
            .await
            .map(drop)
    }

    async fn user_row(&self, id: UserId) -> Option<UserRecord> {
        let view = self.view().await;
        view.get_typed(&USERS, &id)
            .expect("read")
            .map(|(user, _)| user)
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("view")
    }

    async fn stored_grants(&self) -> BTreeSet<GrantId> {
        self.view()
            .await
            .scan_typed(&GRANTS, KeyRange::all(), 1_000_000, false)
            .expect("grants")
            .into_iter()
            .map(|(id, _, _)| id)
            .collect()
    }

    async fn ends(&self) -> Vec<UserId> {
        self.view()
            .await
            .scan_typed(&ACCESS_ENDS, KeyRange::all(), 10_000, false)
            .expect("ends")
            .into_iter()
            .map(|(id, _, _)| id)
            .collect()
    }

    /// The grants an administrator's list shows.
    async fn listed(&self) -> BTreeSet<GrantId> {
        self.env
            .service
            .list_grants(&self.admin, None)
            .await
            .expect("the list")
            .into_iter()
            .map(|grant| grant.id)
            .collect()
    }

    /// Whether `holder` may read the host in P2 now, by the index.
    fn reads(&self, holder: UserId) -> bool {
        self.env
            .service
            .authorizer()
            .check(&person(holder), Action::Read, &HOST_P2)
            .is_ok()
    }

    async fn audit(&self) -> Vec<AuditRecord> {
        self.view()
            .await
            .scan_typed(&tables::AUDIT, KeyRange::all(), 1_000_000, false)
            .expect("the audit log")
            .into_iter()
            .map(|(_, record, _)| record)
            .collect()
    }

    /// Writes `count` grant rows to `subject` under `parent`, issued by `by`, straight into
    /// the store in batches below its limit.
    async fn rows_under(
        &self,
        parent: GrantId,
        by: UserId,
        subject: UserId,
        count: usize,
    ) -> Vec<GrantId> {
        let rows: Vec<GrantRecord> = (0..count)
            .map(|_| row(parent, by, subject, self.env.now(), false))
            .collect();
        for chunk in rows.chunks(150) {
            let mut batch = WriteBatch::new(
                Principal::system(tenko_core::SystemComponent::Auth),
                self.env.now(),
            );
            for row in chunk {
                batch.put_typed(&GRANTS, &row.id, row).expect("encode");
            }
            self.raft.propose(batch).await.expect("the rows");
        }
        rows.iter().map(|row| row.id).collect()
    }

    async fn put_row(&self, row: &GrantRecord) {
        let mut batch = WriteBatch::new(
            Principal::system(tenko_core::SystemComponent::Auth),
            self.env.now(),
        );
        batch.put_typed(&GRANTS, &row.id, row).expect("encode");
        self.raft.propose(batch).await.expect("the row");
    }

    async fn shutdown(self) {
        self.raft.shutdown().await.expect("shutdown");
    }
}

fn row(
    parent: GrantId,
    by: UserId,
    subject: UserId,
    at: Timestamp,
    delegable: bool,
) -> GrantRecord {
    GrantRecord {
        id: GrantId::generate(),
        subject,
        role: RoleName::Viewer,
        scope: prefix(P2),
        delegable,
        granted_by: Some(by),
        granted_at: at,
        parent: Some(parent),
    }
}

fn person(id: UserId) -> Principal {
    Principal::User {
        id,
        session: SessionId::generate(),
        strength: AuthStrength::Passkey,
        delegation: None,
    }
}

/// An administrator's request after a restart, when no session of the earlier process is
/// at hand: the service decides on the principal.
fn admin_ctx(env: &Env, id: UserId) -> RequestCtx {
    RequestCtx::new(person(id)).at(env.now())
}

async fn free_space(raft: &RaftStore, free: u64, pressure: Pressure) {
    fs::write(raft.config().data_dir.join(FREE_BYTES), free.to_string()).expect("free space");
    wait_until_async("the store reads its free space", async || {
        let safety = raft.safety().expect("safety");
        safety.free_bytes == free && safety.pressure == pressure
    })
    .await;
}

/// The stable code of a refusal.
fn code_of<T: std::fmt::Debug>(result: Result<T, AuthError>) -> &'static str {
    match result {
        Err(error) => error.code(),
        Ok(value) => panic!("expected a refusal, got {value:?}"),
    }
}

fn refused_for_room<T: std::fmt::Debug>(result: &Result<T, AuthError>, what: &str) {
    assert!(
        matches!(
            result,
            Err(AuthError::Store(StoreError::DiskReserve { .. }))
        ),
        "{what}: {result:?}"
    );
}

fn deletes(batch: &WriteBatch, table: &tenko_core::TableName) -> usize {
    batch
        .mutations
        .iter()
        .filter(|m| matches!(m, Mutation::Delete { table: t, .. } if t == table))
        .count()
}

fn puts_to(batch: &WriteBatch, table: &tenko_core::TableName) -> bool {
    batch
        .mutations
        .iter()
        .any(|m| matches!(m, Mutation::Put { table: t, .. } if t == table))
}

/// How often `dead_rows` names `id` across the audit chain.
fn named_dead(audit: &[AuditRecord], id: GrantId) -> usize {
    let id = id.to_string();
    audit
        .iter()
        .filter_map(|record| record.draft.details.context.get("dead_rows"))
        .map(|rows| rows.matches(id.as_str()).count())
        .sum()
}

fn temp() -> tempfile::TempDir {
    tempfile::tempdir().expect("a directory")
}

fn kek() -> Arc<MemKek> {
    Arc::new(MemKek::generate("disable-contract-1"))
}

/// X with a root grant over P1, a delegate H under it, and a chain of depth three under H's
/// row (H1 > H2 > H3), all in force.
struct Tree {
    x: UserId,
    h: UserId,
    root: GrantId,
    /// The rows under X's root: H's and the chain's.
    under: Vec<GrantId>,
    chain: Vec<UserId>,
}

async fn tree(lab: &Lab) -> Tree {
    let x = lab.user("xavier", PIN_X, &[]).await;
    let h = lab.user("helga", PIN_H, &[]).await;
    let root = lab
        .grant(&lab.admin, x, RoleName::Operator, prefix(P1))
        .await
        .expect("X's root");
    let x_session = lab.sign_in("xavier", PIN_X).await;
    let x_ctx = lab.env.session_ctx(&x_session).await.expect("ctx");
    let delegated = lab
        .grant(&x_ctx, h, RoleName::Viewer, prefix(P2))
        .await
        .expect("X delegates to H");
    let mut under = vec![delegated];
    let mut chain = Vec::new();
    let mut parent = delegated;
    let mut by = h;
    for n in 0..3 {
        let holder = lab.user(&format!("chain{n}"), PIN_S, &[]).await;
        let link = row(parent, by, holder, lab.env.now(), true);
        lab.put_row(&link).await;
        under.push(link.id);
        chain.push(holder);
        parent = link.id;
        by = holder;
    }
    assert!(lab.reads(h), "H reads through X before the disable");
    for holder in &chain {
        assert!(lab.reads(*holder), "the chain reads before the disable");
    }
    Tree {
        x,
        h,
        root,
        under,
        chain,
    }
}

/// Nothing under X's root, nor the root, is in force: not in the index, not in the list.
async fn out_of_force(lab: &Lab, tree: &Tree) {
    assert!(!lab.reads(tree.h), "H reads nothing through X");
    for holder in &tree.chain {
        assert!(
            !lab.reads(*holder),
            "a holder at depth 2 to 4 reads nothing"
        );
    }
    assert!(!lab.reads(tree.x), "X reads nothing");
    let listed = lab.listed().await;
    assert!(!listed.contains(&tree.root), "X's root is listed");
    for id in &tree.under {
        assert!(!listed.contains(id), "a row under X is listed");
    }
}

// ---------------------------------------------------------------------------------------
// What the marked batch holds
// ---------------------------------------------------------------------------------------

/// Checks that `seen` is the one marked batch of the disable of `id`: an expect and a Put of
/// the account (disabled, both generations one up), a Put of its end, the expect and bump of
/// the administrators' counter when it administers, one draft, nothing else; and that it is
/// committed.
fn the_disable_batch(seen: &[Seen], before: &UserRecord, administers: bool) {
    assert_eq!(seen.len(), 1, "one marked batch for one disable");
    let Seen { batch, committed } = &seen[0];
    assert!(committed, "the marked batch commits");
    let id = before.id;
    let user_key = USERS.key(&id);
    let end_key = ACCESS_ENDS.key(&id);
    let mut puts = Vec::new();
    let mut bumps = Vec::new();
    for mutation in &batch.mutations {
        match mutation {
            Mutation::Put { table, key, value } => {
                puts.push((table.clone(), key.clone(), value.clone()));
            }
            Mutation::Bump { counter } => bumps.push(counter.clone()),
            Mutation::Delete { table, .. } => panic!("the marked batch deletes in {table}"),
        }
    }
    assert_eq!(puts.len(), 2, "two Puts: {puts:?}");
    let user = puts
        .iter()
        .find(|(table, key, _)| table == USERS.name() && *key == user_key)
        .expect("a Put of the account");
    let after = USERS.decode(&user.2).expect("the account");
    assert!(after.disabled);
    assert_eq!(after.sessions_generation, before.sessions_generation + 1);
    assert_eq!(after.tokens_generation, before.tokens_generation + 1);
    assert!(
        puts.iter()
            .any(|(table, key, _)| table == ACCESS_ENDS.name() && *key == end_key),
        "a Put of the account's end"
    );
    let expects_user = batch.preconditions.iter().any(|p| {
        matches!(p, Precondition::Version { table, key, .. } if table == USERS.name() && *key == user_key)
    });
    assert!(expects_user, "the batch expects the account's revision");
    let expects_admins = batch
        .preconditions
        .iter()
        .any(|p| matches!(p, Precondition::Counter { counter, .. } if *counter == ADMINS));
    assert_eq!(expects_admins, administers, "the administrators' expect");
    assert_eq!(batch.preconditions.len(), 1 + usize::from(administers));
    if administers {
        assert_eq!(bumps, vec![ADMINS]);
    } else {
        assert!(bumps.is_empty(), "{bumps:?}");
    }
    assert_eq!(batch.audit.len(), 1, "one draft");
    assert!(batch.payload_size() <= 4096, "{}", batch.payload_size());
}

/// From the side of the administrator on a full disk: at every pressure the disable of an
/// enabled account is one marked batch with exactly the writes of the contract, for an
/// account that holds grants (whose deletes are not in it) and for an administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_marked_batch_holds_the_account_its_end_the_admins_counter_and_one_draft() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), None).await;
    let tree = tree(&lab).await;
    let admins = [
        lab.user("ada", ADMIN_PASS, &[RoleName::Admin]).await,
        lab.user("ben", ADMIN_PASS, &[RoleName::Admin]).await,
        lab.user("cid", ADMIN_PASS, &[RoleName::Admin]).await,
    ];
    let others = [
        lab.user("dot", PIN_S, &[]).await,
        lab.user("eve", PIN_S, &[]).await,
    ];

    let cases: [(UserId, bool, Pressure); 5] = [
        (tree.x, false, Pressure::Reserve),
        (admins[0], true, Pressure::Normal),
        (admins[1], true, Pressure::Margin),
        (admins[2], true, Pressure::Reserve),
        (others[0], false, Pressure::Margin),
    ];
    for (id, administers, pressure) in cases {
        match pressure {
            Pressure::Normal => lab.room().await,
            Pressure::Margin => lab.below_the_margin().await,
            Pressure::Reserve => lab.below_the_reserve().await,
        }
        let before = lab.user_row(id).await.expect("the account");
        lab.rec().clear();
        lab.disable(&lab.admin, id)
            .await
            .unwrap_or_else(|error| panic!("the disable at {pressure:?}: {error:?}"));
        the_disable_batch(&lab.rec().marked(), &before, administers);
        if id == tree.x {
            // At the disable's revision, nothing under X acts.
            out_of_force(&lab, &tree).await;
        }
    }
    lab.room().await;
    lab.rec().clear();
    lab.disable(&lab.admin, others[1]).await.expect("with room");
    assert_eq!(
        lab.rec().marked().len(),
        1,
        "one marked batch with room as well"
    );
    lab.shutdown().await;
}

/// From the side of somebody who tries to use the disable's way past the guard: no other
/// account change is marked. Below the margin a disable with another field, an enable, a
/// password reset and a second disable of a disabled account write nothing marked, and the
/// ones that write answer 507 as before; a delete and a revoke are not marked either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_no_other_account_change_rides_on_the_mark() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), None).await;
    let tree = tree(&lab).await;
    let y = lab.user("yuri", PIN_S, &[]).await;
    let z = lab.user("zoe", PIN_S, &[]).await;
    lab.disable(&lab.admin, z)
        .await
        .expect("Z disabled with room");
    let other_grant = lab
        .grant(&lab.admin, y, RoleName::Viewer, prefix(P2))
        .await
        .expect("a grant to Y");
    lab.below_the_margin().await;
    lab.rec().clear();

    refused_for_room(
        &lab.update(
            &lab.admin,
            tree.x,
            UserUpdate {
                disabled: Some(true),
                display_name: Some("Someone else".to_owned()),
                ..UserUpdate::default()
            },
        )
        .await,
        "a disable with a display name",
    );
    refused_for_room(
        &lab.update(
            &lab.admin,
            tree.x,
            UserUpdate {
                disabled: Some(true),
                language: Some("sv".to_owned()),
                ..UserUpdate::default()
            },
        )
        .await,
        "a disable with a language",
    );
    refused_for_room(
        &lab.update(
            &lab.admin,
            z,
            UserUpdate {
                disabled: Some(false),
                ..UserUpdate::default()
            },
        )
        .await,
        "an enable",
    );
    refused_for_room(
        &lab.update(
            &lab.admin,
            y,
            UserUpdate {
                password: Some(SecretString::new("481263")),
                ..UserUpdate::default()
            },
        )
        .await,
        "a password reset",
    );
    let again = lab.disable(&lab.admin, z).await;
    assert!(
        lab.rec().marked().is_empty(),
        "a disable of a disabled account is not marked: {again:?}"
    );
    let deleted = lab.env.service.delete_user(&lab.admin, y).await;
    let revoked = lab.env.service.revoke_grant(&lab.admin, other_grant).await;
    let marked = lab.rec().marked();
    assert!(
        marked.is_empty(),
        "nothing but the disable is marked (delete {deleted:?}, revoke {revoked:?}): {} marked",
        marked.len()
    );
    assert!(
        !lab.user_row(tree.x).await.expect("X").disabled,
        "X unchanged"
    );
    assert!(lab.user_row(z).await.expect("Z").disabled, "Z unchanged");
    assert!(lab.reads(tree.h), "H still reads through X");
    lab.shutdown().await;
}

/// A disable together with a password reset is the ordinary write. With room it does
/// both and ends every grant held under the account; below the margin it answers 507 and
/// changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disable_with_a_password_reset_is_the_ordinary_write() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), None).await;
    let tree = tree(&lab).await;
    let both = || UserUpdate {
        disabled: Some(true),
        password: Some(SecretString::new("481263")),
        ..UserUpdate::default()
    };
    let before = lab.user_row(tree.x).await.expect("X");

    lab.below_the_margin().await;
    lab.rec().clear();
    refused_for_room(
        &lab.update(&lab.admin, tree.x, both()).await,
        "below the margin",
    );
    assert!(lab.rec().marked().is_empty(), "not marked");
    assert_eq!(
        lab.user_row(tree.x).await.expect("X"),
        before,
        "nothing changed"
    );
    assert!(lab.reads(tree.h));

    lab.room().await;
    lab.update(&lab.admin, tree.x, both())
        .await
        .expect("with room");
    assert!(lab.rec().marked().is_empty(), "not marked with room either");
    let after = lab.user_row(tree.x).await.expect("X");
    assert!(after.disabled, "disabled");
    assert!(after.password_change_required, "and the password reset");
    assert_ne!(after.password, before.password);
    out_of_force(&lab, &tree).await;
    lab.shutdown().await;
}

/// The API's largest account: every bounded field of the record at its bound (a
/// 64-character name and a 128-character display name of four-byte characters, every role,
/// TOTP, ten used recovery codes, a lock on an IPv6 /64, a 60-byte language tag, an owner);
/// its disable below the reserve passes, in one marked batch of at most 4 KiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_largest_account_record_is_disabled_below_the_reserve_in_4_kib() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), None).await;
    let x = lab.user("xavier", PIN_X, &[]).await;
    let session = lab.sign_in("xavier", PIN_X).await;
    enroll_totp(&lab, &session).await;
    let mut user = lab.user_row(x).await.expect("X");
    let wide = '\u{1D11E}';
    user.name = std::iter::repeat_n(wide, 64).collect();
    user.display_name = std::iter::repeat_n(wide, 128).collect();
    user.roles = RoleName::ALL.to_vec();
    user.recovery_codes = (0..10)
        .map(|n| StoredRecoveryCode {
            salt: [n; 16],
            hash: [n; 32],
            used_at: Some(lab.env.now()),
        })
        .collect();
    user.lock = Some(tenko_auth::model::AccountLock {
        since: lab.env.now(),
        until: lab.env.now(),
        until_unlock: true,
        network: Some("2001:db8:ffff:ffff::/64".to_owned()),
    });
    user.language = Some(format!("en-{}abc", "abcdefgh-".repeat(6)));
    user.password_change_required = true;
    user.unlocked_at = Some(lab.env.now());
    user.owner = Some(lab.admin_id);
    user.sessions_generation = u64::MAX - 1;
    user.tokens_generation = u64::MAX - 1;
    assert_eq!(user.language.as_deref().map(str::len), Some(60));
    assert!(user.totp.is_some(), "TOTP enrolled");
    let mut batch = WriteBatch::new(
        Principal::system(tenko_core::SystemComponent::Auth),
        lab.env.now(),
    );
    batch.put_typed(&USERS, &x, &user).expect("encode");
    lab.raft.propose(batch).await.expect("the largest record");
    let before = lab.user_row(x).await.expect("X");
    let record_bytes = USERS.encode(&before).expect("encode").len();

    lab.below_the_reserve().await;
    lab.rec().clear();
    lab.disable(&lab.admin, x)
        .await
        .expect("the largest account is disabled below the reserve");
    let marked = lab.rec().marked();
    the_disable_batch(&marked, &before, true);
    eprintln!(
        "largest record {record_bytes} B, draft {} B, payload {} B",
        tenko_core::codec::to_cbor(&marked[0].batch.audit[0])
            .expect("draft")
            .len(),
        marked[0].batch.payload_size()
    );
    lab.shutdown().await;
}

async fn enroll_totp(lab: &Lab, session: &NewSession) -> Vec<u8> {
    let ctx = lab.env.session_ctx(session).await.expect("ctx");
    let enrollment = lab
        .env
        .service
        .totp_enroll_start(&ctx)
        .await
        .expect("start");
    let seed = tenko_auth::encoding::base32_decode(enrollment.secret.expose()).expect("seed");
    lab.env
        .service
        .totp_enroll_finish(
            &ctx,
            &TotpEnrollFinish {
                enrollment_id: enrollment.enrollment_id,
                code: code(lab, &seed),
            },
        )
        .await
        .expect("enrolled");
    seed
}

fn code(lab: &Lab, seed: &[u8]) -> SecretString {
    let now = u64::try_from(lab.env.now().0.unix_timestamp()).expect("time");
    SecretString::new(totp::code_at(seed, &TotpParams::default(), now).as_str())
}

// ---------------------------------------------------------------------------------------
// The disabled person
// ---------------------------------------------------------------------------------------

/// From the side of the disabled person: below the reserve, after the disable, X's open
/// session, personal token and pending second factor act nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_reserve_the_disabled_persons_session_token_and_pending_factor_act_nowhere() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), None).await;
    let x = lab.user("xavier", PIN_X, &[RoleName::Operator]).await;
    let session = lab.sign_in("xavier", PIN_X).await;
    let ctx = lab.env.session_ctx(&session).await.expect("ctx");
    let seed = enroll_totp(&lab, &session).await;
    let token = lab
        .env
        .service
        .create_token(
            &ctx,
            &TokenCreate {
                name: "ci".to_owned(),
                expires_in_days: None,
            },
        )
        .await
        .expect("a token")
        .token;
    let bearer = Credentials::Bearer(token.expose().to_owned());
    lab.env
        .ctx_for(&bearer)
        .await
        .expect("the token acts before");
    let pending = lab
        .env
        .service
        .login_password(
            &lab.env.public_ctx(),
            Some("test-agent"),
            &PasswordLogin {
                user_name: "xavier".to_owned(),
                password: SecretString::new(PIN_X),
                provider: None,
            },
        )
        .await
        .expect("the password step");
    let LoginOutcome::SecondFactor { challenge_id, .. } = pending else {
        panic!("a second factor is asked for");
    };

    lab.below_the_reserve().await;
    lab.disable(&lab.admin, x)
        .await
        .expect("the disable below the reserve");
    assert_eq!(
        code_of(lab.env.session_ctx(&session).await),
        "auth.unauthenticated",
        "the session acts"
    );
    assert_eq!(
        code_of(lab.env.ctx_for(&bearer).await),
        "auth.unauthenticated",
        "the token acts"
    );
    lab.env.clock.advance(Duration::from_secs(30));
    let finished = lab
        .env
        .service
        .login_totp(
            &lab.env.public_ctx(),
            Some("test-agent"),
            &CodeLogin {
                challenge_id,
                code: code(&lab, &seed),
            },
        )
        .await;
    assert!(
        !matches!(finished, Ok(LoginOutcome::Session(_))),
        "the pending factor signs in: {finished:?}"
    );
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------------------
// The honest holder
// ---------------------------------------------------------------------------------------

/// From the side of the honest holder: a delegation from X to H that read before the
/// disable and commits after it is in force nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegation_under_x_that_commits_after_the_disable_is_in_force_nowhere() {
    let dir = temp();
    let lab = Arc::new(Lab::open(dir.path(), &kek(), None).await);
    let x = lab.user("xavier", PIN_X, &[]).await;
    let h = lab.user("helga", PIN_H, &[]).await;
    lab.grant(&lab.admin, x, RoleName::Operator, prefix(P1))
        .await
        .expect("X's root");
    let x_ctx = lab
        .env
        .session_ctx(&lab.sign_in("xavier", PIN_X).await)
        .await
        .expect("ctx");
    lab.rec().hold(|batch| puts_to(batch, GRANTS.name()));
    let racing = {
        let lab = Arc::clone(&lab);
        tokio::spawn(async move { lab.grant(&x_ctx, h, RoleName::Viewer, prefix(P2)).await })
    };
    lab.rec().held().await;
    lab.below_the_reserve().await;
    lab.disable(&lab.admin, x).await.expect("the disable");
    lab.room().await;
    lab.rec().release();
    let delegation = racing.await.expect("the task");
    assert!(!lab.reads(h), "the late delegation acts: {delegation:?}");
    if let Ok(id) = delegation {
        assert!(
            !lab.listed().await.contains(&id),
            "the late delegation is listed"
        );
    }
    lab.raft.shutdown().await.expect("shutdown");
}

/// From the side of the honest holder's administrator: a grant to a disabled account
/// is refused with 400 on `subject` and writes nothing; a grant that read the subject
/// enabled and commits after its disable answers 409.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_to_a_disabled_account_is_refused_also_when_it_raced_the_disable() {
    let dir = temp();
    let lab = Arc::new(Lab::open(dir.path(), &kek(), None).await);
    let x = lab.user("xavier", PIN_X, &[]).await;
    let y = lab.user("yuri", PIN_S, &[]).await;
    lab.disable(&lab.admin, x).await.expect("X disabled");
    let stored = lab.stored_grants().await;
    let refused = lab
        .grant(&lab.admin, x, RoleName::Viewer, prefix(P2))
        .await
        .expect_err("a grant to a disabled account");
    assert!(
        matches!(
            refused,
            AuthError::Invalid {
                field: "subject",
                ..
            }
        ),
        "{refused:?}"
    );
    assert_eq!(refused.code(), "auth.invalid_request");
    assert_eq!(refused.http_status(), 400);
    assert_eq!(lab.stored_grants().await, stored, "nothing written");

    lab.rec().hold(|batch| puts_to(batch, GRANTS.name()));
    let racing = {
        let lab = Arc::clone(&lab);
        let admin = lab.admin.clone();
        tokio::spawn(async move { lab.grant(&admin, y, RoleName::Viewer, prefix(P2)).await })
    };
    lab.rec().held().await;
    lab.disable(&lab.admin, y).await.expect("Y disabled");
    lab.rec().release();
    let late = racing.await.expect("the task");
    assert!(matches!(late, Err(AuthError::Conflict)), "{late:?}");
    assert_eq!(lab.stored_grants().await, stored, "nothing written");
    lab.raft.shutdown().await.expect("shutdown");
}

// ---------------------------------------------------------------------------------------
// The administrator on a full disk
// ---------------------------------------------------------------------------------------

/// From the side of the administrator on a full disk: X holds a root whose
/// rows under it pass the batch limit many times. The disable passes below the reserve
/// and with room; its record counts what it ended and names nothing; the sweep at Normal
/// pressure deletes the rows in pages that name each row once; the delete of X passes and
/// nothing of X comes back into force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disable_past_the_batch_limit_passes_and_the_sweep_names_each_row_once() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), Some(64 * 1024)).await;
    let mut big = tree(&lab).await;
    big.under
        .extend(lab.rows_under(big.root, big.x, big.h, 3_000).await);
    let w = lab.user("wanda", PIN_S, &[]).await;
    let w_root = lab
        .grant(&lab.admin, w, RoleName::Operator, prefix(P1))
        .await
        .expect("W's root");
    // W's delegate is another holder, so that H holds access through X alone.
    let k = lab.user("kurt", PIN_S, &[]).await;
    let w_under = lab.rows_under(w_root, w, k, 3_000).await;
    let g = lab.user("gina", PIN_S, &[]).await;
    let unrelated = lab
        .grant(&lab.admin, g, RoleName::Viewer, ScopeRule::Vrf(V1))
        .await
        .expect("G's own grant");

    // Below the reserve: the disable passes and deletes nothing yet.
    lab.below_the_reserve().await;
    lab.disable(&lab.admin, big.x)
        .await
        .expect("below the reserve");
    out_of_force(&lab, &big).await;
    assert!(
        lab.stored_grants().await.contains(&big.root),
        "nothing deleted below the reserve"
    );
    let records = lab.audit().await;
    let record = records
        .iter()
        .rev()
        .find(|r| r.draft.action.as_str() == "auth.user.update")
        .expect("the disable's record");
    let context = &record.draft.details.context;
    assert_eq!(
        context.get("grants_revoked"),
        Some(&(big.under.len() + 1).to_string()),
        "the count of rows the rule ends: {context:?}"
    );
    for count in ["ended_count", "unnamed_count"] {
        assert!(context.contains_key(count), "{count}: {context:?}");
    }
    assert!(
        tenko_core::codec::to_cbor(&record.draft)
            .expect("draft")
            .len()
            <= 1024,
        "the draft names nothing"
    );

    // With room: W's disable passes too, at Normal pressure.
    lab.room().await;
    lab.disable(&lab.admin, w).await.expect("with room");
    lab.env
        .service
        .resume_account_ends(lab.env.now())
        .await
        .expect("the sweep");
    wait_until_async("the sweep empties both ends", async || {
        lab.ends().await.is_empty()
    })
    .await;
    let left = lab.stored_grants().await;
    for id in big.under.iter().chain(&w_under).chain([&big.root, &w_root]) {
        assert!(!left.contains(id), "a dead row is left");
    }
    assert!(left.contains(&unrelated), "G's own grant stays");
    assert!(lab.listed().await.contains(&unrelated));
    assert!(lab.reads(g), "G reads by its own grant");
    let audit = lab.audit().await;
    for id in big.under.iter().chain(&w_under).chain([&big.root, &w_root]) {
        assert_eq!(named_dead(&audit, *id), 1, "{id} named once");
    }
    assert_eq!(named_dead(&audit, unrelated), 0);

    // The delete of disabled X passes; nothing of it returns to force.
    lab.env
        .service
        .delete_user(&lab.admin, big.x)
        .await
        .expect("the delete of disabled X");
    assert!(lab.user_row(big.x).await.is_none());
    out_of_force(&lab, &big).await;
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------------------
// The enable
// ---------------------------------------------------------------------------------------

/// After an enable nothing X held before it acts again: not its old session, not its
/// token, not its grant rows; the rows under X's former rows stay out of force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_an_enable_nothing_the_account_held_before_acts_again() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), None).await;
    let tree = tree(&lab).await;
    let session = lab.sign_in("xavier", PIN_X).await;
    let ctx = lab.env.session_ctx(&session).await.expect("ctx");
    let token = lab
        .env
        .service
        .create_token(
            &ctx,
            &TokenCreate {
                name: "ci".to_owned(),
                expires_in_days: None,
            },
        )
        .await
        .expect("a token")
        .token;
    lab.below_the_margin().await;
    lab.disable(&lab.admin, tree.x).await.expect("the disable");
    lab.room().await;
    lab.update(
        &lab.admin,
        tree.x,
        UserUpdate {
            disabled: Some(false),
            ..UserUpdate::default()
        },
    )
    .await
    .expect("the enable");
    assert!(!lab.user_row(tree.x).await.expect("X").disabled);
    assert_eq!(
        code_of(lab.env.session_ctx(&session).await),
        "auth.unauthenticated",
        "the old session acts"
    );
    assert_eq!(
        code_of(
            lab.env
                .ctx_for(&Credentials::Bearer(token.expose().to_owned()))
                .await
        ),
        "auth.unauthenticated",
        "the old token acts"
    );
    out_of_force(&lab, &tree).await;
    let left = lab.stored_grants().await;
    assert!(
        !left.contains(&tree.root),
        "X's own row is still stored after the enable"
    );
    assert!(
        lab.ends().await.is_empty(),
        "X's end is still stored after the enable"
    );
    lab.shutdown().await;
}

/// A sweep error answers the enable with the error; the account stays disabled; the
/// pages that committed deleted only rows that were not in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enable_whose_sweep_fails_answers_the_error_and_the_account_stays_disabled() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), Some(64 * 1024)).await;
    let mut tree = tree(&lab).await;
    tree.under
        .extend(lab.rows_under(tree.root, tree.x, tree.h, 3_000).await);
    let g = lab.user("gina", PIN_S, &[]).await;
    let unrelated = lab
        .grant(&lab.admin, g, RoleName::Viewer, ScopeRule::Vrf(V1))
        .await
        .expect("G's own grant");
    let before = lab.stored_grants().await;
    lab.below_the_margin().await;
    lab.disable(&lab.admin, tree.x).await.expect("the disable");

    // The second page of grant deletes fails, as a store error does.
    let pages = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&pages);
    lab.rec().refuse(move |batch| {
        deletes(batch, GRANTS.name()) > 0 && counted.fetch_add(1, Ordering::SeqCst) == 1
    });
    lab.room().await;
    let enable = lab
        .update(
            &lab.admin,
            tree.x,
            UserUpdate {
                disabled: Some(false),
                ..UserUpdate::default()
            },
        )
        .await;
    lab.rec().stop_refusing();
    assert_eq!(
        code_of(enable),
        StoreError::STORAGE,
        "the enable answers the sweep's error"
    );
    assert!(
        pages.load(Ordering::SeqCst) >= 2,
        "the sweep reached its second page"
    );
    assert!(
        lab.user_row(tree.x).await.expect("X").disabled,
        "X stays disabled"
    );
    assert_eq!(lab.ends().await, vec![tree.x], "X's end stays");
    let left = lab.stored_grants().await;
    let gone: BTreeSet<GrantId> = before.difference(&left).copied().collect();
    let dead: BTreeSet<GrantId> = tree.under.iter().copied().chain([tree.root]).collect();
    assert!(!gone.is_empty(), "the first page committed");
    assert!(gone.is_subset(&dead), "a row in force was deleted");
    assert!(left.contains(&unrelated));
    out_of_force(&lab, &tree).await;
    assert!(lab.listed().await.contains(&unrelated));
    assert!(lab.reads(g), "G reads by its own grant");
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------------------
// Copies and restarts
// ---------------------------------------------------------------------------------------

/// The disable below the margin, then a stop. The lists leave X's rows at the
/// disable; a raw copy of the store taken before the sweep still holds them and, opened as
/// a fresh store, judges them by the rule; the restarted store builds its index by the rule,
/// and the hourly sweep finishes the deletes at Normal pressure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_stop_or_a_copy_the_rows_of_a_disabled_account_are_judged_by_the_rule() {
    let dir = temp();
    let copy = temp();
    let copy_dir = copy.path().join("state");
    let kek = kek();
    let lab = Lab::open(dir.path(), &kek, None).await;
    let tree = tree(&lab).await;
    let admin_id = lab.admin_id;
    lab.below_the_margin().await;
    lab.disable(&lab.admin, tree.x).await.expect("the disable");
    let listed = lab.listed().await;
    assert!(!listed.contains(&tree.root));
    let stored = lab.stored_grants().await;
    assert!(
        stored.contains(&tree.root),
        "the raw rows stay until the sweep"
    );
    lab.raft.copy_state_to(&copy_dir).await.expect("a raw copy");
    lab.shutdown().await;

    // The copy, opened as a fresh store.
    fs::write(copy_dir.join(FREE_BYTES), u64::MAX.to_string()).expect("free space");
    let restored = Lab::reopen(&copy_dir, &kek, admin_id).await;
    assert!(
        restored.stored_grants().await.contains(&tree.root),
        "the copy holds the rows"
    );
    out_of_force(&restored, &tree).await;
    restored.shutdown().await;

    // The store itself, started again.
    fs::write(dir.path().join(FREE_BYTES), u64::MAX.to_string()).expect("free space");
    let lab = Lab::reopen(dir.path(), &kek, admin_id).await;
    out_of_force(&lab, &tree).await;
    assert_eq!(
        lab.ends().await,
        vec![tree.x],
        "the end waits for the sweep"
    );
    lab.env
        .service
        .resume_account_ends(lab.env.now())
        .await
        .expect("the hourly sweep");
    assert!(lab.ends().await.is_empty(), "the sweep finished");
    let left = lab.stored_grants().await;
    for id in tree.under.iter().chain([&tree.root]) {
        assert!(!left.contains(id), "a dead row is left");
    }
    out_of_force(&lab, &tree).await;
    lab.shutdown().await;
}

/// A disable whose write never reaches the log changes nothing, also after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disable_stopped_before_its_commit_changes_nothing() {
    let dir = temp();
    let kek = kek();
    let lab = Lab::open(dir.path(), &kek, None).await;
    let tree = tree(&lab).await;
    let admin_id = lab.admin_id;
    let before = lab.user_row(tree.x).await.expect("X");
    lab.below_the_margin().await;
    fs::write(dir.path().join(FAIL_LOG), b"").expect("fail the log writes");
    let failed = lab.disable(&lab.admin, tree.x).await;
    assert_eq!(code_of(failed), StoreError::STOPPED);
    fs::remove_file(dir.path().join(FAIL_LOG)).expect("heal");
    let _ = lab.raft.shutdown().await;
    drop(lab);

    fs::write(dir.path().join(FREE_BYTES), u64::MAX.to_string()).expect("free space");
    let lab = Lab::reopen(dir.path(), &kek, admin_id).await;
    assert_eq!(
        lab.user_row(tree.x).await.expect("X"),
        before,
        "X unchanged"
    );
    assert_eq!(lab.ends().await, Vec::new());
    assert!(lab.reads(tree.h), "H still reads through X");
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------------------
// Disables at the same time
// ---------------------------------------------------------------------------------------

/// Two disables of X that both read X enabled: one commits, the other answers 409 or
/// writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_disables_of_one_account_at_once_commit_once() {
    let dir = temp();
    let lab = Arc::new(Lab::open(dir.path(), &kek(), None).await);
    let x = lab.user("xavier", PIN_X, &[]).await;
    lab.user("sam", ADMIN_PASS, &[RoleName::Admin]).await;
    let s_ctx = lab
        .env
        .session_ctx(&lab.sign_in("sam", ADMIN_PASS).await)
        .await
        .expect("ctx");
    lab.below_the_reserve().await;
    lab.rec().clear();
    lab.rec().pair_marked();
    let first = {
        let lab = Arc::clone(&lab);
        let admin = lab.admin.clone();
        tokio::spawn(async move { lab.disable(&admin, x).await })
    };
    let second = {
        let lab = Arc::clone(&lab);
        tokio::spawn(async move { lab.disable(&s_ctx, x).await })
    };
    let results = [first.await.expect("task"), second.await.expect("task")];
    let committed = lab
        .rec()
        .marked()
        .iter()
        .filter(|seen| seen.committed)
        .count();
    assert_eq!(committed, 1, "one disable commits: {results:?}");
    assert!(
        results.iter().any(Result::is_ok),
        "one disable answers 200: {results:?}"
    );
    for result in &results {
        assert!(
            matches!(result, Ok(()) | Err(AuthError::Conflict)),
            "200 or 409: {result:?}"
        );
    }
    assert!(lab.user_row(x).await.expect("X").disabled);
    lab.raft.shutdown().await.expect("shutdown");
}

/// Two administrators, the only two, disable each other at once: the expect on the
/// administrators' counter lets one through, so one administrator stays. The one left
/// cannot disable itself either (the rule on one's own account answers first; the refusal
/// of the last administrator is not reachable from here).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_administrators_disabling_each_other_leave_one() {
    let dir = temp();
    let lab = Arc::new(Lab::open(dir.path(), &kek(), None).await);
    let s = lab.user("sam", ADMIN_PASS, &[RoleName::Admin]).await;
    let s_ctx = lab
        .env
        .session_ctx(&lab.sign_in("sam", ADMIN_PASS).await)
        .await
        .expect("ctx");
    let admin_id = lab.admin_id;
    lab.below_the_reserve().await;
    lab.rec().clear();
    lab.rec().pair_marked();
    let first = {
        let lab = Arc::clone(&lab);
        let admin = lab.admin.clone();
        tokio::spawn(async move { lab.disable(&admin, s).await })
    };
    let second = {
        let lab = Arc::clone(&lab);
        let s_ctx = s_ctx.clone();
        tokio::spawn(async move { lab.disable(&s_ctx, admin_id).await })
    };
    let results = [first.await.expect("task"), second.await.expect("task")];
    let enabled: Vec<UserId> = {
        let mut enabled = Vec::new();
        for id in [admin_id, s] {
            if !lab.user_row(id).await.expect("account").disabled {
                enabled.push(id);
            }
        }
        enabled
    };
    assert_eq!(enabled.len(), 1, "one administrator stays: {results:?}");
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{results:?}"
    );
    let last = enabled[0];
    let last_ctx = if last == admin_id {
        lab.admin.clone()
    } else {
        s_ctx
    };
    let alone = lab.disable(&last_ctx, last).await;
    assert_eq!(
        code_of(alone),
        "auth.invalid_request",
        "the last administrator disabled itself"
    );
    assert!(!lab.user_row(last).await.expect("account").disabled);
    lab.raft.shutdown().await.expect("shutdown");
}

// ---------------------------------------------------------------------------------------
// Somebody who tries to use the disable's way
// ---------------------------------------------------------------------------------------

/// From the side of an account without the right to administer: its disable of another
/// account is refused below the reserve and nothing marked reaches the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_reserve_a_non_administrators_disable_is_refused_and_writes_nothing() {
    let dir = temp();
    let lab = Lab::open(dir.path(), &kek(), None).await;
    let x = lab.user("xavier", PIN_X, &[]).await;
    lab.user("mallory", PIN_H, &[RoleName::Operator]).await;
    let m_ctx = lab
        .env
        .session_ctx(&lab.sign_in("mallory", PIN_H).await)
        .await
        .expect("ctx");
    lab.below_the_reserve().await;
    lab.rec().clear();
    let refused = lab.disable(&m_ctx, x).await;
    assert!(matches!(refused, Err(AuthError::Denied(_))), "{refused:?}");
    assert!(lab.rec().marked().is_empty(), "nothing marked");
    assert!(!lab.user_row(x).await.expect("X").disabled);
    lab.shutdown().await;
}
