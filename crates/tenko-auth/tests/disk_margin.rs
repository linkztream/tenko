//! Sign-ins on a Raft store whose disk is short of room (`docs/cluster.md` section 12.12):
//! the real `AuthService` on a `RaftStore` held below its margin, and below its reserve, by
//! the free space its test hook stands in for. Each account may take a share of the
//! completed sign-ins' budget a minute; every test runs inside one minute.

use std::{fs, net::IpAddr, ops::RangeInclusive, sync::Arc, time::Duration};

use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use tenko_auth::{
    AuthError, LoginOutcome, NewSession,
    model::{
        ALARMS, GRANTS, GrantId, GrantRecord, KNOWN_DEVICES, LOCKS, SESSIONS, USERS, UserRecord,
    },
    password::{hash::PasswordHash, policy::normalize},
    roles::RoleName,
    service::{
        CodeLogin, GrantCreate, PasswordLogin, TotpEnrollFinish, WebAuthnLoginFinish,
        WebAuthnLoginStart, WebAuthnRegisterFinish, WebAuthnRegisterStart, types::SecretString,
    },
    settings::Profile,
    testing::{
        SoftAttestation, SoftAuthenticator, SoftKeyAlg, TestEnv,
        env::{ADMIN, ADMIN_PASSWORD, ORIGIN},
    },
    totp::{self, TotpParams},
};
use tenko_core::{
    Anchors, Coded, ObjectRef, Principal, RequestCtx, ScopeRule, SystemComponent, TableName,
    UserId, VrfId, audit::AuditOutcome, testing::wait_until_async,
};
use tenko_store::{
    AnchorResolver, KeyRange, Pressure, ReadConsistency, ReadView, ReadViewExt, Store, StoreError,
    WriteBatch,
    api::{DISK_FLOOR_BYTES, SIGN_IN_ACCOUNT_BYTES_PER_MINUTE, SIGN_IN_BYTES_PER_MINUTE},
    raft::{RaftStore, RaftStoreConfig},
    tables,
    test_hooks::FREE_BYTES,
};
use tenko_vault::{KekRing, MemKek, StoreVault};

type Env = TestEnv<RaftStore, StoreVault>;

const SECOND: &str = "boris";
const SECOND_PASSWORD: &str = "lantern harbor quartz 4821";
const ATTACKER: &str = "192.0.2.66";
const WRONG: &str = "not the password at all";

/// A Standard installation on a single-voter Raft store, with a second administrator so
/// that [`ADMIN`] is not the last one (the last one never locks).
async fn installed() -> (Env, NewSession) {
    installed_with(|_| {}).await
}

/// [`installed`] on a store whose configuration `configure` changes.
async fn installed_with(configure: impl FnOnce(&mut RaftStoreConfig)) -> (Env, NewSession) {
    let mut config = RaftStoreConfig::new("unused");
    config.fsync_probe_samples = 0;
    configure(&mut config);
    let raft = Arc::new(RaftStore::open_temp(config).await.expect("open"));
    let store: Arc<dyn Store> = raft.clone();
    let ring = KekRing::new(Arc::new(MemKek::generate("disk-margin-1")));
    let vault = Arc::new(StoreVault::open(store, ring).await.expect("the vault"));
    let env = TestEnv::over(raft, vault).await;
    let session = env.setup(Profile::Standard).await.expect("setup");
    env.add_admin(SECOND, SECOND_PASSWORD).await;
    (env, session)
}

/// Makes the store see `free` bytes and waits until it shows `pressure`.
async fn free_space(env: &Env, free: u64, pressure: Pressure) {
    let file = env.store.config().data_dir.join(FREE_BYTES);
    fs::write(file, free.to_string()).expect("the free space");
    wait_until_async("the store reads its free space", async || {
        let safety = env.store.safety().expect("safety");
        safety.free_bytes == free && safety.pressure == pressure
    })
    .await;
}

async fn below_the_margin(env: &Env) {
    let reserve = env.store.safety().expect("safety").reserve_bytes;
    free_space(env, reserve / 2 * 3, Pressure::Margin).await;
}

async fn below_the_reserve(env: &Env) {
    free_space(env, DISK_FLOOR_BYTES + 1024 * 1024, Pressure::Reserve).await;
}

async fn room(env: &Env) {
    free_space(env, u64::MAX, Pressure::Normal).await;
}

fn ctx_from(env: &Env, source: &str) -> RequestCtx {
    let ip: IpAddr = source.parse().expect("an address");
    RequestCtx::system(SystemComponent::Api)
        .at(env.now())
        .with_source_ip(ip)
}

async fn login(env: &Env, source: &str, password: &str) -> Result<LoginOutcome, AuthError> {
    login_as(env, source, ADMIN, password).await
}

async fn login_as(
    env: &Env,
    source: &str,
    name: &str,
    password: &str,
) -> Result<LoginOutcome, AuthError> {
    env.service
        .login_password(
            &ctx_from(env, source),
            Some("test-agent"),
            &PasswordLogin {
                user_name: name.to_owned(),
                password: SecretString::new(password),
                provider: None,
            },
        )
        .await
}

/// A wrong sign-in that waits out any wait first.
async fn fail(env: &Env, source: &str) -> Result<(), AuthError> {
    fail_as(env, source, ADMIN).await
}

async fn fail_as(env: &Env, source: &str, name: &str) -> Result<(), AuthError> {
    loop {
        match login_as(env, source, name, WRONG).await {
            Err(AuthError::InvalidCredentials) => return Ok(()),
            Err(AuthError::Throttled {
                retry_after: Some(secs),
            }) => env.clock.advance(Duration::from_secs(secs)),
            Err(other) => return Err(other),
            Ok(_) => panic!("a wrong password signed in"),
        }
    }
}

async fn rows<K, V>(env: &Env, table: &tenko_core::table::TableDef<K, V>) -> Vec<V>
where
    K: tenko_core::codec::key::KeyCodec,
    V: serde::Serialize + serde::de::DeserializeOwned,
{
    let view = env.store.read(ReadConsistency::Local).await.expect("view");
    view.scan_typed(table, KeyRange::all(), 10_000, false)
        .expect("rows")
        .into_iter()
        .map(|(_, value, _)| value)
        .collect()
}

async fn admin(env: &Env) -> UserRecord {
    rows(env, &USERS)
        .await
        .into_iter()
        .find(|user| user.name == ADMIN)
        .expect("the administrator")
}

fn signed_in(outcome: &Result<LoginOutcome, AuthError>) {
    assert!(
        matches!(outcome, Ok(LoginOutcome::Session(_))),
        "{outcome:?}"
    );
}

fn refused_for_room<T: std::fmt::Debug>(outcome: &Result<T, AuthError>) {
    assert!(
        matches!(
            outcome,
            Err(AuthError::Store(StoreError::DiskReserve { .. }))
        ),
        "{outcome:?}"
    );
}

/// Signs in through `sign_in` until the store refuses it for room, after a number of
/// sign-ins in `range`: the count measured from the size of the path's writes, give or take
/// two.
async fn until_refused<T>(
    range: RangeInclusive<u32>,
    mut sign_in: impl AsyncFnMut() -> Result<T, AuthError>,
) {
    let mut passed = 0;
    loop {
        match sign_in().await {
            Ok(_) => passed += 1,
            Err(refusal) => {
                assert!(
                    matches!(refusal, AuthError::Store(StoreError::DiskReserve { .. })),
                    "{refusal:?}"
                );
                break;
            }
        }
        assert!(passed <= *range.end(), "{passed} sign-ins passed");
    }
    assert!(range.contains(&passed), "{passed} sign-ins passed");
}

/// The password step of a second-factor account: its challenge.
async fn challenge(env: &Env) -> Result<String, AuthError> {
    match login(env, "192.0.2.10", ADMIN_PASSWORD).await? {
        LoginOutcome::SecondFactor { challenge_id, .. } => Ok(challenge_id),
        LoginOutcome::Session(_) => panic!("a second factor is asked for"),
    }
}

/// Enrolls TOTP for the session's account; answers the seed.
async fn enroll_totp(env: &Env, session: &NewSession) -> Vec<u8> {
    let ctx = env.session_ctx(session).await.expect("ctx");
    let enrollment = env.service.totp_enroll_start(&ctx).await.expect("start");
    let seed = tenko_auth::encoding::base32_decode(enrollment.secret.expose()).expect("seed");
    env.service
        .totp_enroll_finish(
            &ctx,
            &TotpEnrollFinish {
                enrollment_id: enrollment.enrollment_id,
                code: code(env, &seed),
            },
        )
        .await
        .expect("enrolled");
    seed
}

fn code(env: &Env, seed: &[u8]) -> SecretString {
    let now = u64::try_from(env.now().0.unix_timestamp()).expect("time");
    SecretString::new(totp::code_at(seed, &TotpParams::default(), now).as_str())
}

async fn login_totp(
    env: &Env,
    challenge_id: String,
    code: SecretString,
) -> Result<NewSession, AuthError> {
    let outcome = env
        .service
        .login_totp(
            &ctx_from(env, "192.0.2.10"),
            Some("test-agent"),
            &CodeLogin { challenge_id, code },
        )
        .await?;
    let LoginOutcome::Session(session) = outcome else {
        panic!("a session");
    };
    Ok(session)
}

/// Registers a key for the session's account.
async fn register_key(env: &Env, session: &NewSession, security_key: bool) -> SoftAuthenticator {
    let ctx = env.session_ctx(session).await.expect("ctx");
    let options = env
        .service
        .webauthn_register_start(
            &ctx,
            &WebAuthnRegisterStart {
                label: Some("Test key".to_owned()),
                security_key,
            },
        )
        .await
        .expect("start");
    let mut key = SoftAuthenticator::new(SoftKeyAlg::Es256, SoftAttestation::PackedCertificate);
    let credential = key.register(&options.public_key, ORIGIN);
    env.service
        .webauthn_register_finish(
            &ctx,
            &WebAuthnRegisterFinish {
                ceremony_id: options.ceremony_id,
                credential,
            },
        )
        .await
        .expect("registered");
    key
}

/// A passkey sign-in, or with `challenge_id` the passkey step of a password sign-in.
async fn passkey(
    env: &Env,
    key: &mut SoftAuthenticator,
    challenge_id: Option<String>,
) -> Result<NewSession, AuthError> {
    let options = env
        .service
        .webauthn_login_start(
            &env.public_ctx(),
            &WebAuthnLoginStart {
                user_name: None,
                challenge_id,
            },
        )
        .await?;
    let credential = key.assert(&options.public_key, ORIGIN);
    env.service
        .webauthn_login_finish(
            &env.public_ctx(),
            None,
            &WebAuthnLoginFinish {
                ceremony_id: options.ceremony_id,
                credential,
            },
        )
        .await
}

/// The second account signs in, its share untouched.
async fn second_signs_in(env: &Env) {
    signed_in(&login_as(env, "192.0.2.20", SECOND, SECOND_PASSWORD).await);
}

/// The failed password sign-ins on record that tried `name`.
async fn failures_of(env: &Env, name: &str) -> usize {
    rows(env, &tables::AUDIT)
        .await
        .into_iter()
        .filter(|record| {
            record.draft.action.as_str() == "auth.login.password"
                && record
                    .draft
                    .details
                    .context
                    .get("user_name")
                    .map(String::as_str)
                    == Some(name)
        })
        .count()
}

/// A password sign-in from a new browser (a new known-device row), and one whose stored
/// hash is rehashed (a fourth row), pass below the margin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_a_password_sign_in_passes_with_its_new_browser_and_its_rehash() {
    let (env, _) = installed().await;
    // A hash weaker than the profile's, so that the next sign-in rehashes it.
    let mut user = admin(&env).await;
    let weak = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(1024, 1, 1, Some(32)).expect("params"),
    )
    .hash_password_with_salt(normalize(ADMIN_PASSWORD).as_bytes(), b"disk-margin-salt")
    .expect("a hash")
    .to_string();
    let password = user.password.as_mut().expect("a password");
    password.hash = PasswordHash::from_phc(weak.clone()).expect("a PHC string");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), env.now());
    batch.put_typed(&USERS, &user.id, &user).expect("encode");
    env.store.propose(batch).await.expect("the weak hash");
    let sessions = rows(&env, &SESSIONS).await.len();
    let devices = rows(&env, &KNOWN_DEVICES).await.len();

    below_the_margin(&env).await;
    signed_in(&login(&env, "192.0.2.10", ADMIN_PASSWORD).await);
    assert_eq!(rows(&env, &SESSIONS).await.len(), sessions + 1);
    assert_eq!(
        rows(&env, &KNOWN_DEVICES).await.len(),
        devices + 1,
        "the new browser's mark"
    );
    let rehashed = admin(&env).await;
    assert_ne!(
        rehashed.password.expect("a password").hash.as_str(),
        weak,
        "rehashed"
    );
    env.store.shutdown().await.expect("shutdown");
}

/// Password sign-ins of one account pass below the margin until its share is spent; then
/// its right and its wrong password both answer 507, while a wrong password for another
/// account or an unknown name answers 401 and is recorded, and the other account signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_an_accounts_password_sign_ins_stop_at_its_share_alike_right_or_wrong() {
    let (env, _) = installed().await;
    below_the_margin(&env).await;
    // About 1.1 KiB each: 30 measured.
    until_refused(28..=32, async || {
        login(&env, "192.0.2.10", ADMIN_PASSWORD).await
    })
    .await;
    refused_for_room(&fail(&env, ATTACKER).await);
    fail_as(&env, "192.0.2.67", "nobody")
        .await
        .expect("an unknown name answers 401");
    let before = failures_of(&env, SECOND).await;
    fail_as(&env, "192.0.2.68", SECOND)
        .await
        .expect("another account answers 401");
    assert_eq!(
        failures_of(&env, SECOND).await,
        before + 1,
        "and is recorded"
    );
    second_signs_in(&env).await;
    env.store.shutdown().await.expect("shutdown");
}

/// The password step and the second-factor code pass below the margin until the account's
/// share is spent; then a wrong code answers 507 too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_sign_ins_with_a_code_stop_at_the_accounts_share() {
    let (env, session) = installed().await;
    let seed = enroll_totp(&env, &session).await;
    below_the_margin(&env).await;
    // Each code takes the challenge of the step before, so one challenge is left unused
    // whichever step is refused. The floor and about 2.9 KiB each: 10 measured.
    let mut held = challenge(&env).await.expect("the first password step");
    until_refused(8..=12, async || {
        // The code of the step before is used.
        env.clock.advance(Duration::from_secs(30));
        let next = challenge(&env).await?;
        login_totp(&env, std::mem::replace(&mut held, next), code(&env, &seed)).await
    })
    .await;
    refused_for_room(&login_totp(&env, held, SecretString::new("000000")).await);
    second_signs_in(&env).await;
    env.store.shutdown().await.expect("shutdown");
}

/// The passkey step of a password sign-in passes below the margin until the account's share
/// is spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_sign_ins_with_a_passkey_step_stop_at_the_accounts_share() {
    let (env, session) = installed().await;
    enroll_totp(&env, &session).await;
    let mut key = register_key(&env, &session, false).await;
    below_the_margin(&env).await;
    // The floor twice and about 1.9 KiB each: 11 measured.
    until_refused(9..=13, async || {
        let challenge_id = challenge(&env).await?;
        passkey(&env, &mut key, Some(challenge_id)).await
    })
    .await;
    second_signs_in(&env).await;
    env.store.shutdown().await.expect("shutdown");
}

/// Passkey sign-ins pass below the margin until the account's share is spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_passkey_sign_ins_stop_at_the_accounts_share() {
    let (env, session) = installed().await;
    let mut key = register_key(&env, &session, false).await;
    below_the_margin(&env).await;
    // About 1.9 KiB each: 17 measured.
    until_refused(15..=19, async || passkey(&env, &mut key, None).await).await;
    second_signs_in(&env).await;
    env.store.shutdown().await.expect("shutdown");
}

/// The break-glass account signs in with its hardware key below the margin: the alarm that
/// goes with it rides in the same completed sign-in's budget, until the account's share is
/// spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_break_glass_sign_ins_pass_with_their_alarm_up_to_the_share() {
    let (env, _) = installed().await;
    let id = env.add_admin("emergency", ADMIN_PASSWORD).await;
    let Ok(LoginOutcome::Session(session)) = env
        .service
        .login_password(
            &ctx_from(&env, "192.0.2.10"),
            Some("test-agent"),
            &PasswordLogin {
                user_name: "emergency".to_owned(),
                password: SecretString::new(ADMIN_PASSWORD),
                provider: None,
            },
        )
        .await
    else {
        panic!("a password sign-in before the designation");
    };
    let mut key = register_key(&env, &session, true).await;
    // The designation itself needs a strong session of another administrator; the row is
    // what the sign-in reads.
    let mut user = rows(&env, &USERS)
        .await
        .into_iter()
        .find(|user| user.id == id)
        .expect("the account");
    user.break_glass = true;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), env.now());
    batch.put_typed(&USERS, &user.id, &user).expect("encode");
    env.store.propose(batch).await.expect("designated");

    below_the_margin(&env).await;
    let glass = passkey(&env, &mut key, None)
        .await
        .expect("a break-glass sign-in within the completed budget");
    assert!(glass.info.flags.break_glass);
    assert!(!rows(&env, &ALARMS).await.is_empty(), "the alarm");
    // About 1.7 KiB each: 18 measured after the first.
    until_refused(16..=20, async || passkey(&env, &mut key, None).await).await;
    second_signs_in(&env).await;
    env.store.shutdown().await.expect("shutdown");
}

/// Wrong passwords below the margin are recorded within the failures' budget, raise the
/// alarm and lock the account, which still holds against the right password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_wrong_passwords_are_recorded_alarmed_and_lock() {
    let (env, _) = installed().await;
    let failed = || async {
        rows(&env, &tables::AUDIT)
            .await
            .into_iter()
            .filter(|record| {
                record.draft.action.as_str() == "auth.login.password"
                    && record.draft.details.context.contains_key("user_name")
            })
            .count()
    };
    let before = failed().await;
    below_the_margin(&env).await;
    let mut tries = 0;
    while rows(&env, &LOCKS).await.is_empty() {
        fail(&env, ATTACKER)
            .await
            .expect("a failure within the budget");
        tries += 1;
        assert!(tries < 50, "no lock after {tries} failures");
    }
    assert_eq!(failed().await, before + tries, "one record per failure");
    assert!(!rows(&env, &ALARMS).await.is_empty(), "the alarm");
    assert!(
        matches!(
            login(&env, ATTACKER, ADMIN_PASSWORD).await,
            Err(AuthError::Throttled { .. })
        ),
        "the lock holds"
    );
    env.store.shutdown().await.expect("shutdown");
}

/// Below the reserve a right and a wrong password get the same answer, and the failures
/// come back as one summary record once the disk has room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_reserve_a_right_and_a_wrong_password_answer_alike_and_are_summed_up() {
    let (env, _) = installed().await;
    below_the_reserve(&env).await;
    let right = login(&env, "192.0.2.10", ADMIN_PASSWORD)
        .await
        .expect_err("refused for room");
    let wrong = fail(&env, ATTACKER).await.expect_err("refused for room");
    for answer in [&right, &wrong] {
        assert!(
            matches!(answer, AuthError::Store(StoreError::DiskReserve { .. })),
            "{answer:?}"
        );
        assert_eq!(answer.http_status(), 507);
        assert!(answer.to_string().contains("12.12"), "{answer}");
    }
    assert_eq!(right.code(), wrong.code());

    room(&env).await;
    let summary = wait_until_async("the summary record", async || {
        rows(&env, &tables::AUDIT)
            .await
            .into_iter()
            .find(|record| record.draft.details.context.contains_key("summary"))
    })
    .await;
    let context = &summary.draft.details.context;
    assert_eq!(summary.draft.action.as_str(), "auth.login.password");
    assert_eq!(context["attempts"], "1");
    assert_eq!(context["accounts"], ADMIN);
    assert!(context["networks"].starts_with("192.0.2."), "{context:?}");
    env.store.shutdown().await.expect("shutdown");
}

/// A batch of `bytes` marked as `user`'s completed sign-in, as a peer could forward it.
#[allow(
    clippy::disallowed_methods,
    reason = "a synthetic sign-in that fills the budget to a byte"
)]
async fn marked(env: &Env, user: UserId, bytes: u64) {
    const ROWS: TableName = TableName::from_static("auth.disk_margin_rows");
    let key = user.uuid().as_bytes().to_vec();
    let mut batch = WriteBatch::completed_sign_in(user, env.now());
    let value = usize::try_from(bytes).expect("fits")
        - batch.payload_size()
        - ROWS.as_str().len()
        - key.len();
    batch.put(ROWS, key, vec![0_u8; value]);
    assert_eq!(batch.payload_size(), usize::try_from(bytes).expect("fits"));
    env.store.propose(batch).await.expect("a marked batch");
}

/// A refusal by an account's share takes nothing of the shared budget: with the budget one
/// byte short of its line, the account is refused and another still signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_by_an_accounts_share_takes_nothing_from_the_shared_budget() {
    let (env, _) = installed().await;
    let admin = admin(&env).await.id;
    below_the_margin(&env).await;
    marked(&env, admin, SIGN_IN_ACCOUNT_BYTES_PER_MINUTE).await;
    marked(
        &env,
        UserId::generate(),
        SIGN_IN_BYTES_PER_MINUTE - SIGN_IN_ACCOUNT_BYTES_PER_MINUTE - 1,
    )
    .await;
    refused_for_room(&login(&env, "192.0.2.10", ADMIN_PASSWORD).await);
    second_signs_in(&env).await;
    env.store.shutdown().await.expect("shutdown");
}

const VRF: VrfId = VrfId::from_uuid(uuid::Uuid::from_u128(0x01));

/// The anchors of one VRF, so that a grant on it can be asked for.
struct OneVrf;

impl AnchorResolver for OneVrf {
    fn anchors(&self, _: &dyn ReadView, object: &ObjectRef) -> Result<Anchors, StoreError> {
        Ok(Anchors {
            object: Some(*object),
            vrf: Some(VRF),
            ..Anchors::default()
        })
    }
}

/// A grant refused below the margin is logged, not stored, like any refused action: it
/// takes nothing of the failed sign-ins' budget, so a wrong password is still recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_a_refused_grant_is_not_stored_and_leaves_the_failures_budget() {
    let (env, _) = installed().await;
    env.service.set_anchor_resolver(Arc::new(OneVrf));
    // A person without grants: an administrator's row, its role taken away.
    let password = "copper meadow signal 7305";
    let id = env.add_admin("dana", password).await;
    let mut user = rows(&env, &USERS)
        .await
        .into_iter()
        .find(|user| user.id == id)
        .expect("the account");
    user.roles = Vec::new();
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), env.now());
    batch.put_typed(&USERS, &id, &user).expect("encode");
    env.store.propose(batch).await.expect("no role");
    let Ok(LoginOutcome::Session(signed)) = login_as(&env, "192.0.2.30", "dana", password).await
    else {
        panic!("a session");
    };
    let ctx = env.session_ctx(&signed).await.expect("ctx");
    let refusals = || async {
        rows(&env, &tables::AUDIT)
            .await
            .into_iter()
            .filter(|record| {
                matches!(&record.draft.outcome, AuditOutcome::Failed { code } if code == "auth.grant.exceeds_own")
            })
            .count()
    };
    let before = refusals().await;

    below_the_margin(&env).await;
    // Marked as failed sign-ins, these would spend the failures' 64 KiB several times.
    for _ in 0..400 {
        let refused = env
            .service
            .create_grant(
                &ctx,
                &GrantCreate {
                    subject: id,
                    role: RoleName::Viewer,
                    scope: ScopeRule::Vrf(VRF),
                    delegable: false,
                },
            )
            .await;
        assert_eq!(
            refused.expect_err("beyond its own"),
            AuthError::GrantExceedsOwn
        );
    }
    assert_eq!(refusals().await, before, "logged, not stored");
    let failures = failures_of(&env, SECOND).await;
    fail_as(&env, ATTACKER, SECOND)
        .await
        .expect("a wrong password answers 401");
    assert_eq!(
        failures_of(&env, SECOND).await,
        failures + 1,
        "and is recorded"
    );
    env.store.shutdown().await.expect("shutdown");
}

/// Below the margin a removal deletes and names no grant row that is not in force, so that
/// its record stays within the 1 KiB the margin lets through. A revoke of a grant with three
/// grants under it frees more than its record takes and passes, as it did before rows could
/// be dead, also with twenty dead rows stored (from eleven on, their names made the record
/// too large). The rows go with a removal once the room is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_margin_a_revoke_passes_and_leaves_the_rows_not_in_force() {
    let (env, _) = installed().await;
    env.service.set_anchor_resolver(Arc::new(OneVrf));
    // The administrator with a passkey's strength, which every grant write needs.
    let admin_ctx = RequestCtx::new(Principal::User {
        id: admin(&env).await.id,
        session: tenko_core::SessionId::generate(),
        strength: tenko_core::AuthStrength::Passkey,
        delegation: None,
    })
    .at(env.now());
    let subject = env.add_admin("dana", "copper meadow signal 7305").await;
    let grant = GrantCreate {
        subject,
        role: RoleName::Viewer,
        scope: ScopeRule::Vrf(VRF),
        delegable: true,
    };
    let row = |parent: GrantId| GrantRecord {
        id: GrantId::generate(),
        subject,
        role: RoleName::Viewer,
        scope: ScopeRule::Vrf(VRF),
        delegable: false,
        granted_by: Some(subject),
        granted_at: env.now(),
        parent: Some(parent),
    };
    let held = env
        .service
        .create_grant(&admin_ctx, &grant)
        .await
        .expect("a grant");
    let under: Vec<GrantRecord> = (0..3).map(|_| row(held.id)).collect();
    let dead: Vec<GrantRecord> = (0..20).map(|_| row(GrantId::generate())).collect();
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), env.now());
    for row in under.iter().chain(&dead) {
        batch.put_typed(&GRANTS, &row.id, row).expect("encode");
    }
    env.store.propose(batch).await.expect("the rows");
    let stored = async || -> Vec<GrantId> {
        rows(&env, &GRANTS)
            .await
            .into_iter()
            .map(|row| row.id)
            .collect()
    };

    below_the_margin(&env).await;
    let revoked = env
        .service
        .revoke_grant(&admin_ctx, held.id)
        .await
        .expect("the revoke passes below the margin");
    assert_eq!(revoked.revoked.len(), 4);
    let left = stored().await;
    assert_eq!(
        left,
        dead.iter().map(|row| row.id).collect::<Vec<_>>(),
        "the ended grants are deleted, and below the margin no dead row"
    );

    room(&env).await;
    let other = env
        .service
        .create_grant(&admin_ctx, &grant)
        .await
        .expect("another grant");
    env.service
        .revoke_grant(&admin_ctx, other.id)
        .await
        .expect("a revoke with room");
    assert!(stored().await.is_empty(), "with room the dead rows go");
    env.store.shutdown().await.expect("shutdown");
}

/// The batch limit of the store in the disable tests: an account's grant rows below pass it.
const SMALL_BATCH: usize = 64 * 1024;
/// The grant rows each disabled account holds: their deletes pass [`SMALL_BATCH`].
const HELD_ROWS: usize = 3_000;

/// An account to disable: an administrator signed in, holding [`HELD_ROWS`] grants over the
/// VRF (written straight into the store), one of them delegable with a viewer's grant under
/// it held by `reader`, a person with no role.
struct Holder {
    id: UserId,
    session: NewSession,
    reader: UserId,
    under: GrantId,
}

async fn holder(env: &Env, name: &str) -> Holder {
    let password = "amber river falcon 2290";
    let id = env.add_admin(name, password).await;
    let Ok(LoginOutcome::Session(session)) = login_as(env, "192.0.2.40", name, password).await
    else {
        panic!("a session");
    };
    let reader = UserRecord::new(
        format!("{name}-reader"),
        format!("{name} reader"),
        Vec::new(),
        env.now(),
    );
    let row = |subject: UserId, parent: Option<GrantId>| GrantRecord {
        id: GrantId::generate(),
        subject,
        role: RoleName::Viewer,
        scope: ScopeRule::Vrf(VRF),
        delegable: true,
        granted_by: None,
        granted_at: env.now(),
        parent,
    };
    let held: Vec<GrantRecord> = (0..HELD_ROWS).map(|_| row(id, None)).collect();
    let under = row(reader.id, Some(held[0].id));
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), env.now());
    batch
        .put_typed(&USERS, &reader.id, &reader)
        .expect("encode");
    batch.put_typed(&GRANTS, &under.id, &under).expect("encode");
    env.store.propose(batch).await.expect("the reader");
    for chunk in held.chunks(200) {
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), env.now());
        for row in chunk {
            batch.put_typed(&GRANTS, &row.id, row).expect("encode");
        }
        env.store.propose(batch).await.expect("the rows");
    }
    Holder {
        id,
        session,
        reader: reader.id,
        under: under.id,
    }
}

impl Holder {
    /// Whether the reader may read the VRF through the grant under the holder's.
    fn reader_reads(&self, env: &Env) -> bool {
        let reader = Principal::User {
            id: self.reader,
            session: tenko_core::SessionId::generate(),
            strength: tenko_core::AuthStrength::Passkey,
            delegation: None,
        };
        env.service
            .authorizer()
            .check(&reader, tenko_core::Action::Read, &ObjectRef::from(VRF))
            .is_ok()
    }

    /// The stored grant rows of the holder and the row under them.
    async fn stored(&self, env: &Env) -> usize {
        rows(env, &GRANTS)
            .await
            .into_iter()
            .filter(|row| row.subject == self.id || row.id == self.under)
            .count()
    }

    /// Asserts that nothing of the holder's acts: its session, its grants, the grant under
    /// them, in the index and in the administrator's list.
    async fn assert_ended(&self, env: &Env, admin: &RequestCtx, label: &str) {
        let session = env.session_ctx(&self.session).await;
        assert!(
            matches!(session, Err(AuthError::Unauthenticated)),
            "{label}: the session acts: {session:?}"
        );
        assert!(!self.reader_reads(env), "{label}: the grant under it acts");
        let listed = env
            .service
            .list_grants(admin, None)
            .await
            .expect("the list");
        assert!(
            listed
                .iter()
                .all(|grant| grant.subject.id != self.id && grant.id != self.under),
            "{label}: a list shows an ended grant"
        );
        let holder = Principal::User {
            id: self.id,
            session: tenko_core::SessionId::generate(),
            strength: tenko_core::AuthStrength::Passkey,
            delegation: None,
        };
        let decided = env
            .service
            .authorizer()
            .check(&holder, tenko_core::Action::Read, &ObjectRef::from(VRF))
            .map_or_else(|denied| denied.code(), |()| "ok");
        assert_eq!(decided, "auth.unauthenticated", "{label}: the holder acts");
    }
}

async fn disable(
    env: &Env,
    admin: &RequestCtx,
    id: UserId,
    disabled: bool,
) -> Result<(), AuthError> {
    env.service
        .update_user(
            admin,
            id,
            &tenko_auth::service::UserUpdate {
                disabled: Some(disabled),
                ..Default::default()
            },
            None,
        )
        .await
        .map(drop)
}

/// An administrator with a live session disables an account at every free-space level the
/// store's own guard knows, down to the floor, also when the deletes of the account's grant
/// rows would pass the batch limit: at that revision nothing of the account acts and no
/// grant under its grants. Below the margin nothing is deleted; once there is room the
/// hourly sweep deletes the rows and names each. An enable after a disable below the margin
/// brings none of it back, and a delete of a disabled account passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disable_passes_at_every_free_space_level_and_ends_every_grant_under_the_account() {
    let (env, session) = installed_with(|config| {
        config.coalescer.max_batch_bytes = SMALL_BATCH;
    })
    .await;
    env.service.set_anchor_resolver(Arc::new(OneVrf));
    let normal = holder(&env, "dana").await;
    let margin = holder(&env, "erin").await;
    let reserve = holder(&env, "finn").await;
    let other = holder(&env, "gus").await;
    assert!(
        normal.reader_reads(&env),
        "the grant under the holder's acts"
    );
    // The administrator signs in with a second factor, as administering users asks.
    let seed = enroll_totp(&env, &session).await;
    env.clock.advance(Duration::from_secs(30));
    let challenge_id = challenge(&env).await.expect("the password step");
    let session = login_totp(&env, challenge_id, code(&env, &seed))
        .await
        .expect("a session with a second factor");
    let admin = env.session_ctx(&session).await.expect("the administrator");

    disable(&env, &admin, normal.id, true)
        .await
        .expect("a disable with room");
    normal.assert_ended(&env, &admin, "with room").await;
    assert_eq!(
        normal.stored(&env).await,
        0,
        "with room the sweep deletes them"
    );
    let records = rows(&env, &tables::AUDIT).await;
    let record = records
        .iter()
        .rev()
        .find(|record| record.draft.action.as_str() == "auth.user.update")
        .expect("the disable's record");
    let ended = (HELD_ROWS + 1).to_string();
    assert_eq!(record.draft.details.context["grants_revoked"], ended);
    assert_eq!(record.draft.details.context["ended_count"], ended);

    below_the_margin(&env).await;
    disable(&env, &admin, margin.id, true)
        .await
        .expect("a disable below the margin");
    margin.assert_ended(&env, &admin, "below the margin").await;
    assert_eq!(margin.stored(&env).await, HELD_ROWS + 1, "nothing deleted");
    // Anything else of a user's below the margin is refused as before.
    refused_for_room(&disable(&env, &admin, normal.id, false).await);
    refused_for_room(
        &env.service
            .update_user(
                &admin,
                other.id,
                &tenko_auth::service::UserUpdate {
                    disabled: Some(true),
                    display_name: Some("Gus".to_owned()),
                    ..Default::default()
                },
                None,
            )
            .await,
    );

    below_the_reserve(&env).await;
    disable(&env, &admin, reserve.id, true)
        .await
        .expect("a disable below the reserve");
    reserve
        .assert_ended(&env, &admin, "below the reserve")
        .await;
    assert_eq!(reserve.stored(&env).await, HELD_ROWS + 1, "nothing deleted");
    free_space(&env, DISK_FLOOR_BYTES - 1, Pressure::Reserve).await;
    let floor = disable(&env, &admin, other.id, true).await;
    assert!(
        matches!(&floor, Err(AuthError::Store(StoreError::DiskReserve { needed, .. })) if *needed == DISK_FLOOR_BYTES),
        "{floor:?}"
    );
    assert!(
        other.reader_reads(&env),
        "a refused disable changed nothing"
    );

    room(&env).await;
    enable_then_sweep(&env, &admin, &margin, &reserve).await;
    env.store.shutdown().await.expect("shutdown");
}

/// With room: an enable of `enabled` deletes first what its disable below the margin ended,
/// so nothing comes back; the hourly sweep deletes the rows of `swept`, naming each once, and
/// a delete of that disabled account passes.
async fn enable_then_sweep(env: &Env, admin: &RequestCtx, enabled: &Holder, swept: &Holder) {
    // With room: an enable deletes first what the disable ended; nothing comes back.
    disable(env, admin, enabled.id, false)
        .await
        .expect("an enable");
    assert_eq!(enabled.stored(env).await, 0, "the enable's sweep");
    assert!(!enabled.reader_reads(env), "the grant under it came back");
    assert!(
        env.service
            .list_grants(admin, None)
            .await
            .expect("the list")
            .iter()
            .all(|grant| grant.subject.id != enabled.id && grant.id != enabled.under),
        "a grant came back"
    );
    // The hourly sweep deletes the rest, naming each row once with its holder.
    env.service
        .resume_account_ends(env.now())
        .await
        .expect("the hourly sweep");
    assert_eq!(swept.stored(env).await, 0, "the hourly sweep");
    let named: usize = rows(env, &tables::AUDIT)
        .await
        .iter()
        .filter_map(|record| record.draft.details.context.get("dead_rows"))
        .map(|dead| dead.matches(&format!(":holder:{}", swept.id)).count())
        .sum();
    assert_eq!(named, HELD_ROWS + 1, "each deleted row named once");
    env.service
        .delete_user(admin, swept.id)
        .await
        .expect("a delete of the disabled account");
}
