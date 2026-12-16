//! Scoped access through the service (IAM-01, IAM-06, IAM-10): grants and their delegation,
//! service accounts, scoped tokens, the MFA policy per role, and the unlock watch.
//!
//! The service is called directly, not through HTTP. Anchors come from a fixed in-memory
//! resolver, since `tenko-auth` cannot depend on `tenko-ipam`:
//!
//! ```text
//! VRF V1:  P1 192.0.2.0/24 (site S1) > P2 192.0.2.0/25 (site S2, a child of S1)
//! VRF V2:  P3 198.51.100.0/24 (site S3)
//! hosts:   HOST_P2 in P2, HOST_P1 in P1, HOST_P3 in P3
//! ```

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

use tenko_auth::{
    AuthConfig, AuthError, AuthService, LoginOutcome, NewSession,
    authz::{AUDIT_OBJECT, AuthIndex, METRICS_OBJECT, anywhere},
    lockout::LockoutMode,
    model::{
        GRANTS, GrantId, GrantRecord, RoleMfa, TOKENS, TokenGrant, TokenRecord, TokenScope,
        USER_TOKENS, USERS,
    },
    roles::{RoleName, default_policy, required_strength},
    secret::{TOKEN_PREFIX, hash_secret},
    service::{
        GrantCreate, GrantView, MirrorTokenTerms, PasswordLogin, RolePolicyUpdate,
        ServiceAccountCreate, TokenCreate, TokenRequest, UserCreate, UserInfo, UserUpdate,
        types::SecretString,
    },
    settings::{Profile, SettingsPatch, TokenMaxLifetime},
    testing::{TestEnv, env::ADMIN_PASSWORD},
};
use tenko_core::{
    Action, Anchors, ApiTokenId, AuthStrength, Coded, Credentials, Denied, DenyReason, ObjectKind,
    ObjectRef, PrefixId, Principal, RequestCtx, ScopeFilter, ScopeRule, SessionId, SiteId,
    SystemComponent, Timestamp, UserId, VrfId,
    audit::{AuditOutcome, AuditRecord},
};
use tenko_store::{
    AnchorResolver, CoalescerConfig, IndexImage, KeyRange, MemStore, MemStoreConfig, Mutation,
    ReadConsistency, ReadView, ReadViewExt, Store, StoreError, WriteBatch, tables,
};
use tenko_vault::MemVault;
use uuid::Uuid;

mod gate;

use gate::GatedStore;

const V1: VrfId = VrfId::from_uuid(Uuid::from_u128(0x01));
const V2: VrfId = VrfId::from_uuid(Uuid::from_u128(0x02));
const S1: SiteId = SiteId::from_uuid(Uuid::from_u128(0x11));
const S2: SiteId = SiteId::from_uuid(Uuid::from_u128(0x12));
const S3: SiteId = SiteId::from_uuid(Uuid::from_u128(0x13));
/// 192.0.2.0/24.
const P1: PrefixId = PrefixId::from_uuid(Uuid::from_u128(0x21));
/// 192.0.2.0/25, inside P1.
const P2: PrefixId = PrefixId::from_uuid(Uuid::from_u128(0x22));
/// 198.51.100.0/24, in another VRF.
const P3: PrefixId = PrefixId::from_uuid(Uuid::from_u128(0x23));

const HOST_P2: ObjectRef = ObjectRef::new(ObjectKind::Host, Uuid::from_u128(0x31));
const HOST_P1: ObjectRef = ObjectRef::new(ObjectKind::Host, Uuid::from_u128(0x32));
const HOST_P3: ObjectRef = ObjectRef::new(ObjectKind::Host, Uuid::from_u128(0x33));

// Documentation PINs for the Home profile (all unlike each other, none sequential).
const PIN_DANA: &str = "593618";
const PIN_ERIN: &str = "720459";
const PIN_FINN: &str = "836251";
const PIN_GUS: &str = "914063";

fn prefix(id: PrefixId, subtree: bool) -> ScopeRule {
    ScopeRule::Prefix { id, subtree }
}

fn site(id: SiteId, subtree: bool) -> ScopeRule {
    ScopeRule::Site { id, subtree }
}

// ---------------------------------------------------------------------------------------
// The anchors
// ---------------------------------------------------------------------------------------

/// A fixed map from object to anchors. Prefix chains start with the prefix itself and list
/// its ancestors; site lists start with the object's own site and list its ancestors.
struct FixedAnchors(HashMap<ObjectRef, Anchors>);

impl FixedAnchors {
    fn new() -> Self {
        let mut map = HashMap::new();
        let mut put = |object: ObjectRef, anchors: Anchors| {
            map.insert(
                object,
                Anchors {
                    object: Some(object),
                    ..anchors
                },
            );
        };
        put(
            ObjectRef::from(V1),
            Anchors {
                vrf: Some(V1),
                ..Anchors::default()
            },
        );
        put(
            ObjectRef::from(V2),
            Anchors {
                vrf: Some(V2),
                ..Anchors::default()
            },
        );
        put(
            ObjectRef::from(S1),
            Anchors {
                sites: vec![S1],
                ..Anchors::default()
            },
        );
        put(
            ObjectRef::from(S2),
            Anchors {
                sites: vec![S2, S1],
                ..Anchors::default()
            },
        );
        put(
            ObjectRef::from(S3),
            Anchors {
                sites: vec![S3],
                ..Anchors::default()
            },
        );
        let p1 = Anchors {
            vrf: Some(V1),
            sites: vec![S1],
            prefixes: vec![vec![P1]],
            ..Anchors::default()
        };
        let p2 = Anchors {
            vrf: Some(V1),
            sites: vec![S2, S1],
            prefixes: vec![vec![P2, P1]],
            ..Anchors::default()
        };
        let p3 = Anchors {
            vrf: Some(V2),
            sites: vec![S3],
            prefixes: vec![vec![P3]],
            ..Anchors::default()
        };
        put(HOST_P1, p1.clone());
        put(HOST_P2, p2.clone());
        put(HOST_P3, p3.clone());
        put(ObjectRef::from(P1), p1);
        put(ObjectRef::from(P2), p2);
        put(ObjectRef::from(P3), p3);
        Self(map)
    }
}

impl AnchorResolver for FixedAnchors {
    fn anchors(&self, _view: &dyn ReadView, object: &ObjectRef) -> Result<Anchors, StoreError> {
        self.0
            .get(object)
            .cloned()
            .ok_or_else(|| StoreError::Storage(format!("no anchors for {object}")))
    }
}

// ---------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------

/// An installation under the Home profile (PIN passwords, so every session meets every
/// requirement unless a test raises one) with the anchors wired.
struct Lab<S = MemStore> {
    env: TestEnv<S, MemVault>,
    admin_session: NewSession,
    admin_id: UserId,
}

impl Lab {
    async fn new() -> Lab {
        let lab = Lab::unwired().await;
        lab.env
            .service
            .set_anchor_resolver(Arc::new(FixedAnchors::new()));
        lab
    }

    async fn unwired() -> Lab {
        let (env, admin_session) = TestEnv::installed(Profile::Home).await;
        let admin_id = admin_session.info.user.id;
        Lab {
            env,
            admin_session,
            admin_id,
        }
    }
}

impl Lab<GatedStore> {
    /// A wired installation over a [`GatedStore`], whose modes order concurrent requests.
    async fn gated() -> Self {
        let mem = Arc::new(MemStore::default());
        Lab::over(Arc::new(GatedStore::new(mem.clone())), mem).await
    }
}

impl<S: Store + 'static> Lab<S> {
    /// A wired installation over `store`, whose writes land in `mem` (the vault's store).
    async fn over(store: Arc<S>, mem: Arc<MemStore>) -> Self {
        let env = TestEnv::over(store, Arc::new(MemVault::with_store(mem))).await;
        let admin_session = env.setup(Profile::Home).await.expect("setup");
        let admin_id = admin_session.info.user.id;
        env.service
            .set_anchor_resolver(Arc::new(FixedAnchors::new()));
        Lab {
            env,
            admin_session,
            admin_id,
        }
    }

    async fn admin(&self) -> RequestCtx {
        self.env
            .session_ctx(&self.admin_session)
            .await
            .expect("the administrator's context")
    }

    /// A person created by the administrator.
    async fn user(&self, name: &str, pin: Option<&str>, roles: &[RoleName]) -> UserInfo {
        self.env
            .service
            .create_user(
                &self.admin().await,
                &UserCreate {
                    name: name.to_owned(),
                    display_name: None,
                    password: pin.map(SecretString::new),
                    roles: roles.to_vec(),
                    language: None,
                },
            )
            .await
            .expect("the user is created")
    }

    /// Signs a user in and returns the context of the session.
    async fn sign_in(&self, name: &str, pin: &str) -> RequestCtx {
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
            .expect("the login");
        let LoginOutcome::Session(session) = outcome else {
            panic!("expected a session");
        };
        self.env.accept_password(session.info.user.id).await;
        self.env.session_ctx(&session).await.expect("a context")
    }

    /// A grant created by the administrator.
    async fn grant(
        &self,
        subject: UserId,
        role: RoleName,
        scope: ScopeRule,
        delegable: bool,
    ) -> GrantView {
        self.try_grant(&self.admin().await, subject, role, scope, delegable)
            .await
            .expect("the grant is created")
    }

    async fn try_grant(
        &self,
        ctx: &RequestCtx,
        subject: UserId,
        role: RoleName,
        scope: ScopeRule,
        delegable: bool,
    ) -> Result<GrantView, AuthError> {
        self.env
            .service
            .create_grant(
                ctx,
                &GrantCreate {
                    subject,
                    role,
                    scope,
                    delegable,
                },
            )
            .await
    }

    /// The decision of the authorizer as its stable code: `ok` or the code of the refusal.
    fn code(&self, principal: &Principal, action: Action, object: ObjectRef) -> &'static str {
        self.env
            .service
            .authorizer()
            .check(principal, action, &object)
            .map_or_else(|denied| denied.code(), |()| "ok")
    }

    /// The refusal reason of a decision.
    fn refusal(
        &self,
        principal: &Principal,
        action: Action,
        object: ObjectRef,
    ) -> Option<DenyReason> {
        self.env
            .service
            .authorizer()
            .check(principal, action, &object)
            .err()
            .map(|Denied { reason, .. }| reason)
    }

    /// The context of a bearer token.
    async fn token_ctx(&self, token: &str) -> RequestCtx {
        self.env
            .ctx_for(&Credentials::Bearer(token.to_owned()))
            .await
            .expect("the token authenticates")
    }

    async fn audit(&self, action: &str) -> Vec<AuditRecord> {
        let view = self
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("a view");
        view.scan_typed(&tables::AUDIT, KeyRange::all(), 100_000, false)
            .expect("the audit log")
            .into_iter()
            .map(|(_, record, _)| record)
            .filter(|record| record.draft.action.as_str() == action)
            .collect()
    }
}

/// A session principal of the given strength. The authorizer decides on the principal
/// alone, so every strength can be tried without a login.
fn person(id: UserId, strength: AuthStrength) -> Principal {
    Principal::User {
        id,
        session: SessionId::generate(),
        strength,
        delegation: None,
    }
}

fn grant_ids(grants: &[GrantView]) -> BTreeSet<GrantId> {
    grants.iter().map(|grant| grant.id).collect()
}

fn code_of<T: std::fmt::Debug>(result: Result<T, AuthError>) -> &'static str {
    match result {
        Err(error) => error.code(),
        Ok(value) => panic!("expected an error, got {value:?}"),
    }
}

fn denied_reason<T: std::fmt::Debug>(result: Result<T, AuthError>) -> DenyReason {
    match result {
        Err(AuthError::Denied(denied)) => denied.reason,
        other => panic!("expected a denial, got {other:?}"),
    }
}

fn scoped(role: RoleName, scope: ScopeRule) -> TokenRequest {
    TokenRequest {
        name: "ci".to_owned(),
        expires_in_days: None,
        grants: Some(vec![TokenGrant {
            role,
            scope: Some(scope),
        }]),
        scopes: Vec::new(),
        ..Default::default()
    }
}

fn with_scopes(scopes: &[TokenScope]) -> TokenRequest {
    TokenRequest {
        name: "monitoring".to_owned(),
        expires_in_days: None,
        grants: None,
        scopes: scopes.to_vec(),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn an_administrator_grants_a_role_over_a_scope_and_the_holder_has_it_at_once() {
    let lab = Lab::new().await;
    let ines = lab.user("ines", None, &[]).await;
    let nobody = person(ines.id, AuthStrength::Pin);
    assert_eq!(lab.code(&nobody, Action::Read, HOST_P2), "auth.forbidden");

    let granted = lab
        .grant(ines.id, RoleName::Viewer, prefix(P1, true), false)
        .await;
    assert_eq!(granted.subject.id, ines.id);
    assert_eq!(granted.subject.name, "ines");
    assert_eq!(granted.role, RoleName::Viewer);
    assert_eq!(granted.scope, prefix(P1, true));
    assert!(!granted.delegable);
    assert_eq!(granted.granted_by, Some(lab.admin_id));
    assert_eq!(granted.parent, None);

    assert_eq!(lab.code(&nobody, Action::Read, HOST_P2), "ok");
    assert_eq!(
        lab.code(&nobody, Action::Read, HOST_P3),
        "auth.out_of_scope"
    );
    assert_eq!(lab.code(&nobody, Action::Update, HOST_P2), "auth.forbidden");
    let audit = lab.audit("auth.grant.create").await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].draft.outcome, AuditOutcome::Success);
    assert!(audit[0].draft.objects.contains(&ObjectRef::from(ines.id)));
    assert_eq!(
        audit[0].draft.details.context.get("grant"),
        Some(&granted.id.to_string())
    );
}

#[tokio::test]
async fn the_same_grant_twice_is_a_duplicate_and_a_different_scope_or_role_is_not() {
    let lab = Lab::new().await;
    let ines = lab.user("ines", None, &[]).await;
    lab.grant(ines.id, RoleName::Viewer, site(S1, true), false)
        .await;
    let again = lab
        .try_grant(
            &lab.admin().await,
            ines.id,
            RoleName::Viewer,
            site(S1, true),
            true,
        )
        .await;
    assert_eq!(code_of(again), "auth.grant.duplicate");
    for (role, scope) in [
        (RoleName::Operator, site(S1, true)),
        (RoleName::Viewer, site(S1, false)),
        (RoleName::Viewer, ScopeRule::Vrf(V2)),
    ] {
        lab.grant(ines.id, role, scope, false).await;
    }
    assert_eq!(
        lab.env
            .service
            .list_grants(&lab.admin().await, Some(ines.id))
            .await
            .expect("the list")
            .len(),
        4
    );
}

#[tokio::test]
async fn roles_that_are_global_only_cannot_be_granted_over_a_scope() {
    let lab = Lab::new().await;
    let ines = lab.user("ines", None, &[]).await;
    for role in [RoleName::Admin, RoleName::Auditor] {
        let result = lab
            .try_grant(&lab.admin().await, ines.id, role, ScopeRule::Vrf(V1), false)
            .await;
        assert_eq!(
            result.expect_err("refused"),
            AuthError::GrantInvalidRole {
                role: role.as_str()
            }
        );
    }
    assert_eq!(
        code_of(
            lab.try_grant(
                &lab.admin().await,
                ines.id,
                RoleName::Admin,
                ScopeRule::Vrf(V1),
                false
            )
            .await
        ),
        "auth.grant.invalid_role"
    );
}

#[tokio::test]
async fn scopes_that_cannot_be_granted_or_do_not_exist_are_refused() {
    let lab = Lab::new().await;
    let ines = lab.user("ines", None, &[]).await;
    let refused = [
        // Tenant and object rules exist in the model but are not granted in Phase 1.
        ScopeRule::Tenant(tenko_core::TenantId::generate()),
        ScopeRule::Object(HOST_P2),
        // Rules that name nothing.
        ScopeRule::Vrf(VrfId::generate()),
        site(SiteId::generate(), true),
        prefix(PrefixId::generate(), false),
        // An identifier of another kind is not the object the rule names.
        prefix(PrefixId::from_uuid(Uuid::from_u128(0x11)), true),
    ];
    for scope in refused {
        let result = lab
            .try_grant(
                &lab.admin().await,
                ines.id,
                RoleName::Viewer,
                scope.clone(),
                false,
            )
            .await;
        assert!(
            matches!(result, Err(AuthError::GrantInvalidScope(_))),
            "{scope:?}: {result:?}"
        );
        assert_eq!(code_of(result), "auth.grant.invalid_scope");
    }
}

#[tokio::test]
async fn a_grant_for_an_unknown_subject_is_not_found() {
    let lab = Lab::new().await;
    let result = lab
        .try_grant(
            &lab.admin().await,
            UserId::generate(),
            RoleName::Viewer,
            ScopeRule::Vrf(V1),
            false,
        )
        .await;
    assert_eq!(
        result.expect_err("refused"),
        AuthError::NotFound { kind: "user" }
    );
}

#[tokio::test]
async fn without_a_resolver_of_anchors_no_scope_can_be_granted() {
    let lab = Lab::unwired().await;
    let ines = lab.user("ines", None, &[]).await;
    let result = lab
        .try_grant(
            &lab.admin().await,
            ines.id,
            RoleName::Viewer,
            ScopeRule::Vrf(V1),
            false,
        )
        .await;
    assert_eq!(result.expect_err("refused"), AuthError::ScopeUnavailable);
    // A rule that can never be granted is refused as such, resolver or not.
    let result = lab
        .try_grant(
            &lab.admin().await,
            ines.id,
            RoleName::Viewer,
            ScopeRule::Object(HOST_P2),
            false,
        )
        .await;
    assert_eq!(code_of(result), "auth.grant.invalid_scope");
}

#[tokio::test]
async fn an_administrator_lists_every_grant_and_a_holder_its_own_and_those_issued_under_them() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", Some(PIN_ERIN), &[]).await;
    let finn = lab.user("finn", Some(PIN_FINN), &[]).await;
    lab.user("gus", Some(PIN_GUS), &[]).await;
    let delegable = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let issued = lab
        .try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
        .await
        .expect("a delegation");
    let separate = lab
        .grant(finn.id, RoleName::Viewer, ScopeRule::Vrf(V2), false)
        .await;

    let list = |ctx: RequestCtx, subject: Option<UserId>| {
        let service = Arc::clone(&lab.env.service);
        async move { service.list_grants(&ctx, subject).await.expect("the list") }
    };
    let admin = lab.admin().await;
    let all = list(admin.clone(), None).await;
    assert_eq!(
        grant_ids(&all),
        BTreeSet::from([delegable.id, issued.id, separate.id])
    );
    assert_eq!(
        grant_ids(&list(admin, Some(erin.id)).await),
        BTreeSet::from([issued.id])
    );
    assert_eq!(
        grant_ids(&list(dana_ctx.clone(), None).await),
        BTreeSet::from([delegable.id, issued.id]),
        "the holder sees its grant and the one issued under it, not finn's"
    );
    assert_eq!(
        list(dana_ctx, Some(finn.id)).await,
        Vec::new(),
        "the subject filter does not widen what the holder sees"
    );
    let erin_ctx = lab.sign_in("erin", PIN_ERIN).await;
    assert_eq!(
        grant_ids(&list(erin_ctx, None).await),
        BTreeSet::from([issued.id])
    );
    let gus_ctx = lab.sign_in("gus", PIN_GUS).await;
    assert_eq!(list(gus_ctx, None).await, Vec::new());
}

// ---------------------------------------------------------------------------------------
// Delegation
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn the_holder_of_a_delegable_grant_grants_a_role_no_higher_over_a_scope_inside() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    let parent = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let reader = person(erin.id, AuthStrength::Pin);

    for (role, scope, delegable) in [
        (RoleName::Viewer, prefix(P2, true), false),
        (RoleName::Operator, prefix(P2, true), true),
        (RoleName::Viewer, prefix(P1, false), false),
    ] {
        let granted = lab
            .try_grant(&dana_ctx, erin.id, role, scope.clone(), delegable)
            .await
            .unwrap_or_else(|error| panic!("{role} {scope:?}: {error}"));
        assert_eq!(granted.parent, Some(parent.id), "{role} {scope:?}");
        assert_eq!(granted.granted_by, Some(dana.id));
        assert_eq!(granted.delegable, delegable);
    }
    assert_eq!(lab.code(&reader, Action::Update, HOST_P2), "ok");
    assert_eq!(
        lab.code(&reader, Action::Read, HOST_P3),
        "auth.out_of_scope"
    );
    let audit = lab.audit("auth.grant.create").await;
    assert_eq!(audit.len(), 4, "the administrator's grant and three more");
    assert_eq!(
        audit[3].draft.details.context.get("parent"),
        Some(&parent.id.to_string())
    );
}

/// Disabling an account ends the grants it holds and the grants issued under them, as its
/// sessions and tokens end: a delegate keeps no delegation its source no longer stands
/// behind.
#[tokio::test]
async fn disabling_a_holder_revokes_their_grants_and_the_grants_issued_under_them() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    let parent = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let issued = lab
        .try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
        .await
        .expect("a delegation");
    assert_eq!(issued.parent, Some(parent.id));
    let reader = person(erin.id, AuthStrength::Pin);
    assert_eq!(lab.code(&reader, Action::Read, HOST_P2), "ok");

    let admin = lab.admin().await;
    lab.env
        .service
        .update_user(
            &admin,
            dana.id,
            &tenko_auth::service::UserUpdate {
                disabled: Some(true),
                ..tenko_auth::service::UserUpdate::default()
            },
            None,
        )
        .await
        .expect("disable");
    assert_eq!(
        lab.env
            .service
            .list_grants(&admin, None)
            .await
            .expect("grants"),
        Vec::new()
    );
    assert_eq!(
        lab.code(&reader, Action::Read, HOST_P2),
        "auth.forbidden",
        "the delegate lost the delegation"
    );
    let audit = lab.audit("auth.user.update").await;
    let disabled = audit.last().expect("the change is audited");
    assert_eq!(
        disabled.draft.details.context.get("grants_revoked"),
        Some(&"2".to_owned())
    );
}

#[tokio::test]
async fn a_delegation_beyond_the_holders_own_grant_is_refused_and_audited() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let hal = lab.user("hal", Some(PIN_ERIN), &[]).await;
    lab.user("gil", Some(PIN_FINN), &[RoleName::Operator]).await;
    let erin = lab.user("erin", None, &[]).await;
    lab.grant(dana.id, RoleName::Operator, prefix(P2, true), true)
        .await;
    lab.grant(hal.id, RoleName::Viewer, prefix(P1, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let hal_ctx = lab.sign_in("hal", PIN_ERIN).await;
    let gil_ctx = lab.sign_in("gil", PIN_FINN).await;

    let mut refusals = 0;
    // A wider scope: the parent of the holder's prefix, another prefix, the VRF, a site.
    for scope in [
        prefix(P1, true),
        prefix(P3, false),
        ScopeRule::Vrf(V1),
        site(S1, true),
    ] {
        let result = lab
            .try_grant(&dana_ctx, erin.id, RoleName::Viewer, scope.clone(), false)
            .await;
        assert_eq!(
            result.expect_err(&format!("{scope:?} is wider")),
            AuthError::GrantExceedsOwn
        );
        refusals += 1;
    }
    // A higher role over a scope inside.
    let result = lab
        .try_grant(
            &hal_ctx,
            erin.id,
            RoleName::Operator,
            prefix(P2, true),
            false,
        )
        .await;
    assert_eq!(code_of(result), "auth.grant.exceeds_own");
    refusals += 1;
    // A global role is not a delegable grant.
    let result = lab
        .try_grant(&gil_ctx, erin.id, RoleName::Viewer, prefix(P2, true), false)
        .await;
    assert_eq!(code_of(result), "auth.grant.exceeds_own");
    refusals += 1;

    let failed: Vec<_> = lab
        .audit("auth.grant.create")
        .await
        .into_iter()
        .filter(|record| {
            matches!(&record.draft.outcome, AuditOutcome::Failed { code } if code == "auth.grant.exceeds_own")
        })
        .collect();
    assert_eq!(failed.len(), refusals, "every refusal is on record");
}

/// A caller who may not delegate a role over a scope gets `auth.grant.exceeds_own`, audited,
/// before anything is said about the subject (unknown, break-glass), the scope (absent) or
/// a grant the subject holds (a duplicate). A delegator entitled to the role and scope gets
/// the answers about them as before.
#[tokio::test]
async fn a_caller_who_may_not_delegate_learns_nothing_about_the_subject_or_its_grants() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    lab.user("gil", Some(PIN_FINN), &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    let guard = lab.user("guard", None, &[]).await;
    let view = lab
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    let (mut record, _) = view
        .get_typed(&USERS, &guard.id)
        .expect("read")
        .expect("the account");
    record.break_glass = true;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), lab.env.now());
    batch.put_typed(&USERS, &guard.id, &record).expect("encode");
    lab.env.store.propose(batch).await.expect("break-glass");
    lab.grant(dana.id, RoleName::Operator, prefix(P2, true), true)
        .await;
    lab.grant(erin.id, RoleName::Viewer, prefix(P1, true), false)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let gil_ctx = lab.sign_in("gil", PIN_FINN).await;

    // Gil may delegate nothing; P1 is outside Dana's P2.
    let probes = [
        ("an unknown subject", UserId::generate(), prefix(P1, true)),
        ("the break-glass account", guard.id, prefix(P1, true)),
        ("a grant erin holds", erin.id, prefix(P1, true)),
        (
            "a prefix that is not",
            erin.id,
            prefix(PrefixId::generate(), false),
        ),
    ];
    let mut refusals = 0;
    for ctx in [&gil_ctx, &dana_ctx] {
        for (label, subject, scope) in probes.clone() {
            let result = lab
                .try_grant(ctx, subject, RoleName::Viewer, scope, false)
                .await;
            assert_eq!(code_of(result), "auth.grant.exceeds_own", "{label}");
            refusals += 1;
        }
    }
    let failed = lab
        .audit("auth.grant.create")
        .await
        .into_iter()
        .filter(|record| {
            matches!(&record.draft.outcome, AuditOutcome::Failed { code } if code == "auth.grant.exceeds_own")
        })
        .count();
    assert_eq!(failed, refusals, "every refusal is on record");

    // Inside her own scope Dana gets the answers about the subject and its grants.
    let inside = |subject| {
        lab.try_grant(
            &dana_ctx,
            subject,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
    };
    assert_eq!(
        inside(UserId::generate()).await.expect_err("unknown"),
        AuthError::NotFound { kind: "user" }
    );
    assert_eq!(code_of(inside(guard.id).await), "auth.invalid_request");
    inside(erin.id).await.expect("a delegation");
    assert_eq!(
        inside(erin.id).await.expect_err("twice"),
        AuthError::GrantDuplicate
    );
}

#[tokio::test]
async fn a_grant_that_is_not_delegable_cannot_be_passed_on() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    lab.grant(dana.id, RoleName::Operator, prefix(P1, true), false)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let result = lab
        .try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
        .await;
    assert_eq!(result.expect_err("refused"), AuthError::GrantExceedsOwn);
}

#[tokio::test]
async fn revoking_a_delegable_grant_revokes_every_level_in_one_batch() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", Some(PIN_ERIN), &[]).await;
    let finn = lab.user("finn", None, &[]).await;
    let top = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let middle = lab
        .try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Operator,
            prefix(P2, true),
            true,
        )
        .await
        .expect("level two");
    let erin_ctx = lab.sign_in("erin", PIN_ERIN).await;
    let bottom = lab
        .try_grant(
            &erin_ctx,
            finn.id,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
        .await
        .expect("level three");
    let unrelated = lab
        .grant(finn.id, RoleName::Viewer, ScopeRule::Vrf(V2), false)
        .await;
    let finn_principal = person(finn.id, AuthStrength::Pin);
    assert_eq!(lab.code(&finn_principal, Action::Read, HOST_P2), "ok");

    let revoked = lab
        .env
        .service
        .revoke_grant(&lab.admin().await, top.id)
        .await
        .expect("the cascade");
    assert_eq!(
        revoked.revoked.first(),
        Some(&top.id),
        "the requested one first"
    );
    assert_eq!(
        revoked.revoked.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([top.id, middle.id, bottom.id])
    );
    assert_eq!(revoked.revoked.len(), 3);

    let left = lab
        .env
        .service
        .list_grants(&lab.admin().await, None)
        .await
        .expect("the list");
    assert_eq!(grant_ids(&left), BTreeSet::from([unrelated.id]));
    assert_eq!(
        lab.code(&finn_principal, Action::Read, HOST_P2),
        "auth.out_of_scope"
    );
    assert_eq!(
        lab.code(&person(erin.id, AuthStrength::Pin), Action::Read, HOST_P2),
        "auth.forbidden"
    );
    let audit = lab.audit("auth.grant.revoke").await;
    assert_eq!(audit.len(), 1, "one batch, one record");
    let context = &audit[0].draft.details.context;
    assert_eq!(context.get("grant"), Some(&top.id.to_string()));
    for id in [top.id, middle.id, bottom.id] {
        assert!(
            context["revoked"].contains(&id.to_string()),
            "{id} is listed"
        );
    }
}

#[tokio::test]
async fn a_holder_revokes_grants_issued_under_its_own_and_finds_no_others() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", Some(PIN_ERIN), &[]).await;
    let own = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let other = lab
        .grant(erin.id, RoleName::Viewer, ScopeRule::Vrf(V2), false)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let issued = lab
        .try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
        .await
        .expect("a delegation");

    let erin_ctx = lab.sign_in("erin", PIN_ERIN).await;
    assert_eq!(
        lab.env
            .service
            .revoke_grant(&erin_ctx, own.id)
            .await
            .expect_err("not hers"),
        AuthError::NotFound { kind: "grant" },
        "a grant outside the caller's reach looks like a missing one"
    );
    assert_eq!(
        lab.env
            .service
            .revoke_grant(&dana_ctx, other.id)
            .await
            .expect_err("not under hers"),
        AuthError::NotFound { kind: "grant" }
    );
    let revoked = lab
        .env
        .service
        .revoke_grant(&dana_ctx, issued.id)
        .await
        .expect("her delegation");
    assert_eq!(revoked.revoked, [issued.id]);
}

#[tokio::test]
async fn a_token_cannot_create_or_revoke_grants_even_for_an_administrator() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    let held = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let admin = lab.admin().await;
    for session in [&dana_ctx, &admin] {
        let created = lab
            .env
            .service
            .create_token(
                session,
                &TokenCreate {
                    name: "automation".to_owned(),
                    expires_in_days: None,
                },
            )
            .await
            .expect("a personal token");
        let token_ctx = lab.token_ctx(created.token.expose()).await;
        assert!(matches!(token_ctx.principal, Principal::Token { .. }));
        assert_eq!(
            denied_reason(
                lab.try_grant(
                    &token_ctx,
                    erin.id,
                    RoleName::Viewer,
                    prefix(P2, true),
                    false
                )
                .await
            ),
            DenyReason::MissingPermission
        );
        assert_eq!(
            denied_reason(lab.env.service.revoke_grant(&token_ctx, held.id).await),
            DenyReason::MissingPermission
        );
    }
    let still = lab
        .env
        .service
        .list_grants(&lab.admin().await, None)
        .await
        .expect("the list");
    assert_eq!(grant_ids(&still), BTreeSet::from([held.id]));
}

// ---------------------------------------------------------------------------------------
// Service accounts
// ---------------------------------------------------------------------------------------

async fn service_account(lab: &Lab, name: &str, roles: &[RoleName]) -> UserInfo {
    lab.env
        .service
        .create_service_account(
            &lab.admin().await,
            &ServiceAccountCreate {
                name: name.to_owned(),
                display_name: None,
                roles: roles.to_vec(),
            },
        )
        .await
        .expect("the service account is created")
}

#[tokio::test]
async fn an_administrator_creates_a_service_account_without_a_password_owned_by_itself() {
    let lab = Lab::new().await;
    let account = service_account(&lab, "svc-ipam", &[]).await;
    assert_eq!(account.kind, tenko_auth::model::UserKind::Service);
    assert_eq!(account.owner, Some(lab.admin_id));
    assert_eq!(account.roles, Vec::<RoleName>::new());
    assert!(!account.factors.password && account.factors.webauthn == 0);

    let listed = lab
        .env
        .service
        .list_service_accounts(&lab.admin().await)
        .await
        .expect("the list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, account.id);
    assert_eq!(lab.audit("auth.service_account.create").await.len(), 1);

    let again = lab
        .env
        .service
        .create_service_account(
            &lab.admin().await,
            &ServiceAccountCreate {
                name: "svc-ipam".to_owned(),
                display_name: None,
                roles: Vec::new(),
            },
        )
        .await;
    assert_eq!(again.expect_err("taken"), AuthError::UserNameTaken);

    let olga = lab
        .user("olga", Some(PIN_DANA), &[RoleName::Operator])
        .await;
    let olga_ctx = lab.sign_in("olga", PIN_DANA).await;
    let by_operator = lab
        .env
        .service
        .create_service_account(
            &olga_ctx,
            &ServiceAccountCreate {
                name: "svc-other".to_owned(),
                display_name: None,
                roles: Vec::new(),
            },
        )
        .await;
    assert_eq!(denied_reason(by_operator), DenyReason::MissingPermission);
    assert_ne!(olga.id, lab.admin_id);
}

#[tokio::test]
async fn a_service_account_cannot_sign_in_with_a_password() {
    let lab = Lab::new().await;
    service_account(&lab, "svc-ipam", &[RoleName::Viewer]).await;
    for password in [PIN_DANA, "", "svc-ipam"] {
        let result = lab
            .env
            .service
            .login_password(
                &lab.env.public_ctx(),
                None,
                &PasswordLogin {
                    user_name: "svc-ipam".to_owned(),
                    password: SecretString::new(password),
                    provider: None,
                },
            )
            .await;
        assert_eq!(
            result.expect_err("no password, no session"),
            AuthError::InvalidCredentials
        );
    }
}

#[tokio::test]
async fn a_personal_token_of_a_service_account_authenticates_nowhere() {
    let lab = Lab::new().await;
    let account = service_account(&lab, "svc-ipam", &[RoleName::Viewer]).await;
    // No route creates one (a personal token is made in a session, and the account has
    // none), so the record is written the way a damaged or hand-edited store would hold it.
    let secret = format!("{TOKEN_PREFIX}{}", "q".repeat(43));
    let hash = hash_secret(&secret);
    let record = TokenRecord {
        id: ApiTokenId::generate(),
        owner: account.id,
        name: "stray".to_owned(),
        created_at: lab.env.now(),
        expires_at: None,
        last_used_at: None,
        issued_with: AuthStrength::Password,
        prefix: secret.chars().take(12).collect(),
        generation: 0,
    };
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), lab.env.now());
    batch.put_typed(&TOKENS, &hash, &record).expect("encode");
    batch
        .put_typed(&USER_TOKENS, &(account.id, record.id), &hash)
        .expect("encode");
    lab.env.store.propose(batch).await.expect("commit");

    let result = lab
        .env
        .service
        .authenticate_credentials(&Credentials::Bearer(secret), lab.env.now())
        .await;
    assert_eq!(
        result.expect_err("refused"),
        AuthError::Unauthenticated,
        "authentication refuses it"
    );
    let principal = Principal::Token {
        id: record.id,
        owner: account.id,
    };
    assert_eq!(
        lab.refusal(&principal, Action::Read, HOST_P2),
        Some(DenyReason::Unauthenticated),
        "and so does the authorizer"
    );
}

#[tokio::test]
async fn scoped_tokens_of_a_service_account_are_created_listed_and_revoked() {
    let lab = Lab::new().await;
    let account = service_account(&lab, "svc-ipam", &[]).await;
    lab.grant(account.id, RoleName::Viewer, ScopeRule::Vrf(V1), false)
        .await;
    let admin = lab.admin().await;
    let created = lab
        .env
        .service
        .create_account_token(
            &admin,
            account.id,
            &scoped(RoleName::Viewer, ScopeRule::Vrf(V1)),
        )
        .await
        .expect("a scoped token");
    assert!(created.token.expose().starts_with(TOKEN_PREFIX));
    assert!(created.info.scoped);

    let listed = lab
        .env
        .service
        .list_account_tokens(&admin, account.id)
        .await
        .expect("the list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, created.info.id);
    assert_eq!(
        listed[0].grants,
        [TokenGrant {
            role: RoleName::Viewer,
            scope: Some(ScopeRule::Vrf(V1))
        }]
    );
    assert!(
        listed[0].prefix.len() < created.token.expose().len(),
        "only a prefix is listed"
    );
    let authenticated = lab
        .env
        .service
        .authenticate_credentials(
            &Credentials::Bearer(created.token.expose().to_owned()),
            lab.env.now(),
        )
        .await
        .expect("the token authenticates");
    assert_eq!(authenticated.user, Some(account.id));

    // Neither a person nor an unknown account has service-account tokens.
    let person_id = lab.user("ines", None, &[]).await.id;
    for id in [person_id, UserId::generate()] {
        let result = lab
            .env
            .service
            .create_account_token(&admin, id, &scoped(RoleName::Viewer, ScopeRule::Vrf(V1)))
            .await;
        assert_eq!(
            result.expect_err("not a service account"),
            AuthError::NotFound {
                kind: "service_account"
            }
        );
    }

    lab.env
        .service
        .revoke_account_token(&admin, account.id, created.info.id)
        .await
        .expect("the revocation");
    assert_eq!(
        lab.env
            .service
            .list_account_tokens(&admin, account.id)
            .await
            .expect("the list")
            .len(),
        0
    );
    let result = lab
        .env
        .service
        .authenticate_credentials(
            &Credentials::Bearer(created.token.expose().to_owned()),
            lab.env.now(),
        )
        .await;
    assert_eq!(result.expect_err("revoked"), AuthError::Unauthenticated);
    let again = lab
        .env
        .service
        .revoke_account_token(&admin, account.id, created.info.id)
        .await;
    assert_eq!(
        again.expect_err("gone"),
        AuthError::NotFound { kind: "token" }
    );
}

#[tokio::test]
async fn a_service_account_token_acts_within_the_grants_of_its_account() {
    let lab = Lab::new().await;
    let account = service_account(&lab, "svc-ipam", &[]).await;
    lab.grant(account.id, RoleName::Viewer, ScopeRule::Vrf(V1), false)
        .await;
    let admin = lab.admin().await;
    let created = lab
        .env
        .service
        .create_account_token(
            &admin,
            account.id,
            &scoped(RoleName::Viewer, ScopeRule::Vrf(V1)),
        )
        .await
        .expect("a scoped token");
    let ctx = lab.token_ctx(created.token.expose()).await;
    let token = ctx.principal.clone();
    assert_eq!(
        token,
        Principal::Token {
            id: created.info.id,
            owner: account.id
        }
    );
    assert_eq!(lab.code(&token, Action::Read, HOST_P2), "ok");
    assert_eq!(lab.code(&token, Action::Read, HOST_P3), "auth.out_of_scope");
    assert_eq!(lab.code(&token, Action::Update, HOST_P2), "auth.forbidden");
    assert_eq!(
        lab.code(&token, Action::Read, ObjectRef::singleton(ObjectKind::User)),
        "auth.forbidden"
    );

    // The account holds only a viewer grant, so a token cannot be an operator.
    let result = lab
        .env
        .service
        .create_account_token(
            &admin,
            account.id,
            &scoped(RoleName::Operator, ScopeRule::Vrf(V1)),
        )
        .await;
    assert_eq!(
        result.expect_err("beyond the account"),
        AuthError::GrantExceedsOwn
    );
    // A request for nothing at all is a malformed one.
    let nothing = TokenRequest {
        name: "empty".to_owned(),
        expires_in_days: None,
        grants: Some(Vec::new()),
        scopes: Vec::new(),
        ..Default::default()
    };
    let result = lab
        .env
        .service
        .create_account_token(&admin, account.id, &nothing)
        .await;
    assert!(
        matches!(
            result,
            Err(AuthError::Invalid {
                field: "grants",
                ..
            })
        ),
        "{result:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Scoped tokens
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn a_scoped_token_must_lie_inside_the_grants_of_its_owner() {
    let lab = Lab::new().await;
    let ines = lab.user("ines", Some(PIN_DANA), &[]).await;
    lab.grant(ines.id, RoleName::Viewer, prefix(P1, true), false)
        .await;
    let ctx = lab.sign_in("ines", PIN_DANA).await;
    let create = |request: TokenRequest| {
        let service = Arc::clone(&lab.env.service);
        let ctx = ctx.clone();
        async move { service.create_token_with(&ctx, &request).await }
    };

    for (role, scope) in [
        (RoleName::Viewer, prefix(P2, true)),
        (RoleName::Viewer, prefix(P1, false)),
        (RoleName::Viewer, prefix(P1, true)),
    ] {
        let created = create(scoped(role, scope.clone()))
            .await
            .unwrap_or_else(|error| panic!("{role} {scope:?}: {error}"));
        assert!(created.info.scoped);
    }
    for (role, scope) in [
        (RoleName::Operator, prefix(P2, true)),
        (RoleName::Viewer, prefix(P3, true)),
        (RoleName::Viewer, ScopeRule::Vrf(V1)),
        (RoleName::Viewer, site(S1, true)),
    ] {
        let result = create(scoped(role, scope.clone())).await;
        assert_eq!(
            result.expect_err(&format!("{role} {scope:?} is beyond the owner")),
            AuthError::GrantExceedsOwn
        );
    }
    // Nothing global without a global role.
    let global = TokenRequest {
        grants: Some(vec![TokenGrant {
            role: RoleName::Viewer,
            scope: None,
        }]),
        ..scoped(RoleName::Viewer, ScopeRule::Vrf(V1))
    };
    assert_eq!(
        create(global).await.expect_err("global"),
        AuthError::GrantExceedsOwn
    );
    // Scopes that cannot exist are invalid, whatever the owner holds.
    for scope in [
        ScopeRule::Vrf(VrfId::generate()),
        ScopeRule::Tenant(tenko_core::TenantId::generate()),
    ] {
        let result = create(scoped(RoleName::Viewer, scope)).await;
        assert_eq!(code_of(result), "auth.grant.invalid_scope");
    }
    let result = create(scoped(RoleName::Admin, prefix(P2, true))).await;
    assert_eq!(code_of(result), "auth.grant.invalid_role");
}

#[tokio::test]
async fn a_token_acts_with_the_intersection_of_its_grants_and_those_of_its_owner() {
    let lab = Lab::new().await;
    // An operator over the whole installation with a token that reads one VRF.
    lab.user("olga", Some(PIN_DANA), &[RoleName::Operator])
        .await;
    let olga = lab.sign_in("olga", PIN_DANA).await;
    let narrow = lab
        .env
        .service
        .create_token_with(&olga, &scoped(RoleName::Viewer, ScopeRule::Vrf(V1)))
        .await
        .expect("a narrower token");
    let narrow = lab.token_ctx(narrow.token.expose()).await.principal;
    assert_eq!(lab.code(&narrow, Action::Read, HOST_P2), "ok");
    assert_eq!(
        lab.code(&narrow, Action::Read, HOST_P3),
        "auth.out_of_scope",
        "the owner reaches P3, the token does not"
    );
    assert_eq!(
        lab.code(&narrow, Action::Update, HOST_P2),
        "auth.forbidden",
        "the owner may update, the token has no such grant"
    );
    assert_eq!(
        lab.env
            .service
            .authorizer()
            .scope(&narrow, Action::Read, ObjectKind::Host),
        ScopeFilter::Only(vec![ScopeRule::Vrf(V1)])
    );

    // A scoped owner with a token inside the grant: the scope answers narrow to the token.
    let ines = lab.user("ines", Some(PIN_ERIN), &[]).await;
    let owner_grant = lab
        .grant(ines.id, RoleName::Operator, prefix(P1, true), false)
        .await;
    let ines_ctx = lab.sign_in("ines", PIN_ERIN).await;
    let created = lab
        .env
        .service
        .create_token_with(&ines_ctx, &scoped(RoleName::Viewer, prefix(P2, true)))
        .await
        .expect("a token inside the grant");
    let token = lab.token_ctx(created.token.expose()).await.principal;
    assert_eq!(lab.code(&token, Action::Read, HOST_P2), "ok");
    assert_eq!(lab.code(&token, Action::Read, HOST_P1), "auth.out_of_scope");
    assert_eq!(lab.code(&token, Action::Update, HOST_P2), "auth.forbidden");
    let authorizer = lab.env.service.authorizer();
    assert_eq!(
        authorizer.scope(&token, Action::Read, ObjectKind::Host),
        ScopeFilter::Only(vec![prefix(P2, true)])
    );
    assert_eq!(
        authorizer.scope(&token, Action::Update, ObjectKind::Host),
        ScopeFilter::Nothing
    );

    // The owner's grant is replaced by one the token does not lie in: nothing is left.
    lab.env
        .service
        .revoke_grant(&lab.admin().await, owner_grant.id)
        .await
        .expect("the revocation");
    lab.grant(ines.id, RoleName::Operator, prefix(P3, true), false)
        .await;
    assert_eq!(lab.code(&token, Action::Read, HOST_P2), "auth.out_of_scope");
    assert_eq!(
        authorizer.scope(&token, Action::Read, ObjectKind::Host),
        ScopeFilter::Nothing
    );
}

#[tokio::test]
async fn a_token_loses_its_right_at_once_when_the_grant_of_its_owner_is_revoked() {
    let lab = Lab::new().await;
    let ines = lab.user("ines", Some(PIN_DANA), &[]).await;
    let owner_grant = lab
        .grant(ines.id, RoleName::Operator, prefix(P1, true), false)
        .await;
    let ctx = lab.sign_in("ines", PIN_DANA).await;
    let created = lab
        .env
        .service
        .create_token_with(&ctx, &scoped(RoleName::Operator, prefix(P2, true)))
        .await
        .expect("a token");
    let token_ctx = lab.token_ctx(created.token.expose()).await;
    let token = token_ctx.principal.clone();
    assert_eq!(lab.code(&token, Action::Update, HOST_P2), "ok");

    lab.env
        .service
        .revoke_grant(&lab.admin().await, owner_grant.id)
        .await
        .expect("the revocation");
    assert_eq!(lab.code(&token, Action::Update, HOST_P2), "auth.forbidden");
    assert_eq!(lab.code(&token, Action::Read, HOST_P2), "auth.forbidden");
    assert_eq!(
        lab.env
            .service
            .authorizer()
            .scope(&token, Action::Read, ObjectKind::Host),
        ScopeFilter::Nothing
    );
    // The token itself still authenticates; it just reaches nothing.
    lab.env
        .service
        .authenticate_credentials(
            &Credentials::Bearer(created.token.expose().to_owned()),
            lab.env.now(),
        )
        .await
        .expect("still a token of a live account");
}

#[tokio::test]
async fn the_special_scopes_read_the_metrics_or_the_audit_log_and_nothing_else() {
    let lab = Lab::new().await;
    lab.user("mona", Some(PIN_DANA), &[RoleName::Viewer]).await;
    let ctx = lab.sign_in("mona", PIN_DANA).await;
    let token = |scopes: &[TokenScope]| {
        let service = Arc::clone(&lab.env.service);
        let ctx = ctx.clone();
        let request = with_scopes(scopes);
        async move {
            service
                .create_token_with(&ctx, &request)
                .await
                .expect("a token")
        }
    };

    let metrics = token(&[TokenScope::Metrics]).await;
    let metrics = lab.token_ctx(metrics.token.expose()).await.principal;
    assert_eq!(lab.code(&metrics, Action::Read, METRICS_OBJECT), "ok");
    for (action, object) in [
        (Action::Read, AUDIT_OBJECT),
        (Action::Read, ObjectRef::singleton(ObjectKind::System)),
        (Action::Update, METRICS_OBJECT),
        (Action::Read, HOST_P2),
        (Action::Read, anywhere(ObjectKind::Prefix)),
    ] {
        assert_eq!(
            lab.code(&metrics, action, object),
            "auth.forbidden",
            "{action:?} {object}"
        );
    }

    let audit = token(&[TokenScope::AuditRead]).await;
    let audit = lab.token_ctx(audit.token.expose()).await.principal;
    assert_eq!(lab.code(&audit, Action::Read, AUDIT_OBJECT), "ok");
    assert_eq!(
        lab.code(&audit, Action::Read, METRICS_OBJECT),
        "auth.forbidden"
    );
    assert_eq!(
        lab.code(&audit, Action::Delete, AUDIT_OBJECT),
        "auth.forbidden"
    );

    let both = token(&[TokenScope::Metrics, TokenScope::AuditRead]).await;
    let both = lab.token_ctx(both.token.expose()).await.principal;
    assert_eq!(lab.code(&both, Action::Read, METRICS_OBJECT), "ok");
    assert_eq!(lab.code(&both, Action::Read, AUDIT_OBJECT), "ok");
}

// WP14.0: the mirror scope is minted by the creation of a mirror, never requested.
#[tokio::test]
async fn a_mirror_scope_cannot_be_requested_through_the_token_api() {
    let lab = Lab::new().await;
    let account = service_account(&lab, "svc-mirror", &[]).await;
    let scope = TokenScope::Mirror(tenko_core::MirrorId::generate());
    let result = lab
        .env
        .service
        .create_account_token(&lab.admin().await, account.id, &with_scopes(&[scope]))
        .await;
    let error = result.expect_err("the mirror scope is refused");
    assert_mirror_refusal(&error);
    lab.user("mona", Some(ADMIN_PASSWORD), &[RoleName::Admin])
        .await;
    let ctx = lab.sign_in("mona", ADMIN_PASSWORD).await;
    let result = lab
        .env
        .service
        .create_token_with(&ctx, &with_scopes(&[TokenScope::Metrics, scope]))
        .await;
    assert_mirror_refusal(&result.expect_err("refused beside another scope too"));
    // The same request without the mirror scope passes, so the scope alone was refused.
    lab.env
        .service
        .create_token_with(&ctx, &with_scopes(&[TokenScope::Metrics]))
        .await
        .expect("the metrics scope alone");
    // Nothing was minted behind the refusals: one token, the metrics one.
    let tokens = lab.env.service.list_tokens(&ctx).await.expect("list");
    assert_eq!(tokens.len(), 1, "{tokens:?}");
}

/// The refusal of a requested mirror scope: an invalid request naming the `scopes` field.
fn assert_mirror_refusal(error: &AuthError) {
    match error {
        AuthError::Invalid { field, .. } => assert_eq!(*field, "scopes", "{error}"),
        other => panic!("expected an invalid `scopes` field, got {other:?}"),
    }
    assert_eq!(error.code(), "auth.invalid_request");
    assert!(error.to_string().contains("mirror"), "{error}");
}

#[tokio::test]
async fn special_scopes_need_an_owner_who_reads_the_system_or_a_service_account() {
    let lab = Lab::new().await;
    let ines = lab.user("ines", Some(PIN_DANA), &[]).await;
    lab.grant(ines.id, RoleName::Viewer, prefix(P1, true), false)
        .await;
    let ctx = lab.sign_in("ines", PIN_DANA).await;
    let result = lab
        .env
        .service
        .create_token_with(&ctx, &with_scopes(&[TokenScope::Metrics]))
        .await;
    assert_eq!(
        result.expect_err("a scoped viewer does not read the system"),
        AuthError::GrantExceedsOwn
    );

    let account = service_account(&lab, "svc-metrics", &[]).await;
    let created = lab
        .env
        .service
        .create_account_token(
            &lab.admin().await,
            account.id,
            &with_scopes(&[TokenScope::Metrics]),
        )
        .await
        .expect("a service account scrapes metrics");
    let token = lab.token_ctx(created.token.expose()).await.principal;
    assert_eq!(lab.code(&token, Action::Read, METRICS_OBJECT), "ok");
    assert_eq!(
        lab.code(&token, Action::Read, AUDIT_OBJECT),
        "auth.forbidden"
    );
}

#[tokio::test]
async fn a_tightened_lifetime_cap_ends_a_scoped_token_that_would_outlive_it() {
    let lab = Lab::new().await;
    let ines = lab.user("ines", Some(PIN_DANA), &[]).await;
    lab.grant(ines.id, RoleName::Viewer, prefix(P1, true), false)
        .await;
    let ctx = lab.sign_in("ines", PIN_DANA).await;
    let created = lab
        .env
        .service
        .create_token_with(&ctx, &scoped(RoleName::Viewer, prefix(P2, true)))
        .await
        .expect("a token with the Home default life");
    let issued = created.info.created_at;
    assert_eq!(
        created.info.expires_at,
        issued.checked_add(Duration::from_secs(365 * 86_400)),
        "TGL-05 Home: a year"
    );
    lab.env
        .service
        .update_security_settings(
            &lab.admin().await,
            &SettingsPatch {
                token_max_lifetime: Some(TokenMaxLifetime::Days(7)),
                ..SettingsPatch::default()
            },
            None,
        )
        .await
        .expect("a week at most");

    let bearer = Credentials::Bearer(created.token.expose().to_owned());
    lab.env.clock.advance(Duration::from_secs(6 * 86_400));
    let still = lab
        .env
        .service
        .authenticate_credentials(&bearer, lab.env.now())
        .await
        .expect("day six is within the new cap");
    assert_eq!(
        still.expires_at,
        issued.checked_add(Duration::from_secs(7 * 86_400)),
        "the end moved up to the cap"
    );
    lab.env.clock.advance(Duration::from_secs(2 * 86_400));
    let result = lab
        .env
        .service
        .authenticate_credentials(&bearer, lab.env.now())
        .await;
    assert_eq!(
        result.expect_err("past the new cap"),
        AuthError::SessionExpired
    );
}

// ---------------------------------------------------------------------------------------
// The MFA policy per role
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn role_policies_default_to_what_the_profile_already_requires() {
    for profile in Profile::ALL {
        let (env, _session) = TestEnv::installed(profile).await;
        let views = env
            .service
            .role_policies(&env.public_ctx())
            .await
            .expect("the policies");
        let settings = profile.defaults();
        assert_eq!(views.len(), RoleName::ALL.len());
        for view in views {
            let want = default_policy(view.role, &settings);
            assert_eq!(view.profile_default, want, "{profile:?} {}", view.role);
            assert_eq!(view.mfa, want, "{profile:?} {}", view.role);
            assert_eq!(view.stored, None);
            assert_eq!(
                view.mfa.strength(),
                required_strength(&[view.role], &settings, Action::Read, false),
                "{profile:?} {}: TGL-02 and TGL-03",
                view.role
            );
        }
    }
}

#[tokio::test]
async fn a_passkey_policy_on_operator_forces_step_up_for_that_role_only() {
    let lab = Lab::new().await;
    let olga = lab.user("olga", Some(PIN_DANA), &[]).await;
    let vera = lab.user("vera", None, &[]).await;
    lab.grant(olga.id, RoleName::Operator, prefix(P1, true), false)
        .await;
    lab.grant(vera.id, RoleName::Viewer, prefix(P1, true), false)
        .await;
    // Olga holds the operator role through a scoped grant only.
    let olga_ctx = lab.sign_in("olga", PIN_DANA).await;
    let before = lab
        .env
        .service
        .current_session(&olga_ctx)
        .await
        .expect("the session");
    assert!(!before.flags.mfa_enrollment_required);
    assert_eq!(lab.code(&olga_ctx.principal, Action::Update, HOST_P2), "ok");

    let set = lab
        .env
        .service
        .set_role_policy(
            &lab.admin().await,
            RoleName::Operator,
            &RolePolicyUpdate {
                mfa: RoleMfa::Passkey,
            },
        )
        .await
        .expect("the policy is stored");
    assert_eq!(set.mfa, RoleMfa::Passkey);
    assert_eq!(set.profile_default, RoleMfa::Optional);
    assert_eq!(set.stored, Some(RoleMfa::Passkey));

    let step_up = Some(DenyReason::StepUpRequired {
        required: AuthStrength::Passkey,
    });
    for action in [Action::Read, Action::Update] {
        assert_eq!(
            lab.refusal(&olga_ctx.principal, action, HOST_P2),
            step_up,
            "{action:?}: a PIN session no longer serves the operator"
        );
        assert_eq!(
            lab.refusal(
                &person(olga.id, AuthStrength::PasswordTotp),
                action,
                HOST_P2
            ),
            step_up,
            "{action:?}: a second factor is not a passkey"
        );
        assert_eq!(
            lab.refusal(&person(olga.id, AuthStrength::Passkey), action, HOST_P2),
            None
        );
    }
    let viewer = person(vera.id, AuthStrength::Pin);
    assert_eq!(lab.code(&viewer, Action::Read, HOST_P2), "ok");
    // The session of the operator is told what it lacks.
    let after = lab
        .env
        .service
        .current_session(&olga_ctx)
        .await
        .expect("the session");
    assert_eq!(after.required_strength, AuthStrength::Passkey);
    assert!(after.flags.mfa_enrollment_required);
    // Changing policies is a settings update, which a scoped operator does not hold.
    let result = lab
        .env
        .service
        .set_role_policy(
            &olga_ctx,
            RoleName::Viewer,
            &RolePolicyUpdate {
                mfa: RoleMfa::Passkey,
            },
        )
        .await;
    assert_eq!(denied_reason(result), DenyReason::MissingPermission);
}

#[tokio::test]
async fn clearing_a_role_policy_restores_the_default() {
    let lab = Lab::new().await;
    let olga = lab.user("olga", None, &[]).await;
    lab.grant(olga.id, RoleName::Operator, prefix(P1, true), false)
        .await;
    let password = person(olga.id, AuthStrength::Password);
    let admin = lab.admin().await;
    lab.env
        .service
        .set_role_policy(
            &admin,
            RoleName::Operator,
            &RolePolicyUpdate {
                mfa: RoleMfa::TotpOrStronger,
            },
        )
        .await
        .expect("stored");
    assert_eq!(
        lab.refusal(&password, Action::Read, HOST_P2),
        Some(DenyReason::StepUpRequired {
            required: AuthStrength::PasswordTotp
        })
    );

    let cleared = lab
        .env
        .service
        .clear_role_policy(&admin, RoleName::Operator)
        .await
        .expect("cleared");
    assert_eq!((cleared.mfa, cleared.stored), (RoleMfa::Optional, None));
    assert_eq!(lab.code(&password, Action::Read, HOST_P2), "ok");
    // Clearing a policy that is not stored changes and records nothing.
    lab.env
        .service
        .clear_role_policy(&admin, RoleName::Operator)
        .await
        .expect("idempotent");
    assert_eq!(lab.audit("auth.role_policy.update").await.len(), 2);
}

#[tokio::test]
async fn a_weaker_role_policy_never_lowers_the_profile_requirement() {
    let lab = Lab::new().await;
    lab.env
        .service
        .update_security_settings(
            &lab.env.public_ctx(),
            &SettingsPatch {
                profile: Some(Profile::Standard),
                ..SettingsPatch::default()
            },
            None,
        )
        .await
        .expect("the Standard profile");
    let ctx = lab.env.public_ctx();
    let admin_policy = lab
        .env
        .service
        .set_role_policy(
            &ctx,
            RoleName::Admin,
            &RolePolicyUpdate {
                mfa: RoleMfa::Optional,
            },
        )
        .await
        .expect("stored");
    assert_eq!(admin_policy.stored, Some(RoleMfa::Optional));
    assert_eq!(admin_policy.profile_default, RoleMfa::TotpOrStronger);
    assert_eq!(admin_policy.mfa, RoleMfa::TotpOrStronger, "TGL-02 holds");
    assert_eq!(
        lab.refusal(
            &person(lab.admin_id, AuthStrength::Password),
            Action::Read,
            HOST_P2
        ),
        Some(DenyReason::StepUpRequired {
            required: AuthStrength::PasswordTotp
        })
    );

    // A stricter policy than the profile's does apply.
    let viewer = lab
        .env
        .service
        .set_role_policy(
            &ctx,
            RoleName::Viewer,
            &RolePolicyUpdate {
                mfa: RoleMfa::Passkey,
            },
        )
        .await
        .expect("stored");
    assert_eq!(
        (viewer.profile_default, viewer.mfa),
        (RoleMfa::Optional, RoleMfa::Passkey)
    );
}

// ---------------------------------------------------------------------------------------
// The unlock watch
// ---------------------------------------------------------------------------------------

/// Fails logins for `name` on `service` until the account carries a persisted lock.
async fn lock_account(lab: &Lab, service: &AuthService, id: UserId, name: &str) {
    for _ in 0..40 {
        let result = service
            .login_password(
                &lab.env.public_ctx(),
                None,
                &PasswordLogin {
                    user_name: name.to_owned(),
                    password: SecretString::new("0000 not the password"),
                    provider: None,
                },
            )
            .await;
        match result {
            Err(AuthError::InvalidCredentials) => {}
            Err(AuthError::Throttled { retry_after }) => {
                lab.env
                    .clock
                    .advance(Duration::from_secs(retry_after.unwrap_or(60)));
            }
            other => panic!("unexpected {other:?}"),
        }
        let info = service
            .get_user(&lab.env.public_ctx(), id)
            .await
            .expect("the user");
        if info.lock.is_some() {
            return;
        }
    }
    panic!("the account was not locked after forty failures");
}

async fn lock_until_unlock(lab: &Lab) {
    lab.env
        .service
        .update_security_settings(
            &lab.admin().await,
            &SettingsPatch {
                lockout: Some(LockoutMode::LockUntilUnlock),
                ..SettingsPatch::default()
            },
            None,
        )
        .await
        .expect("an administrator unlocks");
}

async fn login_result(
    lab: &Lab,
    service: &AuthService,
    name: &str,
    pin: &str,
) -> Result<(), AuthError> {
    service
        .login_password(
            &lab.env.public_ctx(),
            None,
            &PasswordLogin {
                user_name: name.to_owned(),
                password: SecretString::new(pin),
                provider: None,
            },
        )
        .await
        .map(|_| ())
}

#[tokio::test]
async fn unlocking_a_locked_user_lets_the_next_correct_login_succeed() {
    let lab = Lab::new().await;
    lock_until_unlock(&lab).await;
    let dana = lab.user("dana", Some(PIN_DANA), &[RoleName::Viewer]).await;
    lock_account(&lab, &lab.env.service, dana.id, "dana").await;
    assert!(
        matches!(
            login_result(&lab, &lab.env.service, "dana", PIN_DANA).await,
            Err(AuthError::Throttled { .. })
        ),
        "the right PIN does not help while the account is locked"
    );

    lab.env
        .service
        .unlock_user(&lab.admin().await, dana.id)
        .await
        .expect("the unlock");
    login_result(&lab, &lab.env.service, "dana", PIN_DANA)
        .await
        .expect("the next correct login succeeds");
}

#[tokio::test]
async fn an_unlock_on_one_service_clears_the_throttle_of_another_over_the_same_store() {
    let lab = Lab::new().await;
    lock_until_unlock(&lab).await;
    let dana = lab.user("dana", Some(PIN_DANA), &[RoleName::Viewer]).await;
    // A second controller: its own service, throttle and watch over the same store.
    let other = AuthService::new(
        lab.env.store.clone(),
        lab.env.vault.clone(),
        AuthConfig::default(),
    )
    .await
    .expect("a second service");
    tokio::time::sleep(Duration::from_millis(100)).await;

    lock_account(&lab, &other, dana.id, "dana").await;
    assert!(
        matches!(
            login_result(&lab, &other, "dana", PIN_DANA).await,
            Err(AuthError::Throttled { .. })
        ),
        "the second service holds the throttle"
    );

    // The administrator unlocks on the first service; the second one sees the write.
    lab.env
        .service
        .unlock_user(&lab.admin().await, dana.id)
        .await
        .expect("the unlock");
    let mut outcome = login_result(&lab, &other, "dana", PIN_DANA).await;
    for _ in 0..100 {
        if outcome.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        outcome = login_result(&lab, &other, "dana", PIN_DANA).await;
    }
    outcome.expect("the second service cleared its throttle after the unlock");
}

// ---------------------------------------------------------------------------------------
// What a token reads of its owner, and the strength it was issued with
// ---------------------------------------------------------------------------------------

/// A scoped token reads its owner's sessions, tokens and passkeys only when one of its
/// grants reads users: the owner's account is not inside every token's reach. A personal
/// token acts as its owner and reads them.
#[tokio::test]
async fn a_scoped_token_reads_its_owners_account_only_with_a_grant_that_reads_users() {
    let lab = Lab::new().await;
    lab.user("mona", Some(ADMIN_PASSWORD), &[RoleName::Admin])
        .await;
    let ctx = lab.sign_in("mona", ADMIN_PASSWORD).await;
    let metrics = lab
        .env
        .service
        .create_token_with(&ctx, &with_scopes(&[TokenScope::Metrics]))
        .await
        .expect("a metrics token");
    let narrow = lab.token_ctx(metrics.token.expose()).await;
    let forbidden = |result: Result<usize, AuthError>| {
        matches!(
            result,
            Err(AuthError::Denied(Denied {
                reason: DenyReason::MissingPermission,
                ..
            }))
        )
    };
    let service = &lab.env.service;
    assert!(forbidden(
        service.list_sessions(&narrow).await.map(|list| list.len())
    ));
    assert!(forbidden(
        service.list_tokens(&narrow).await.map(|list| list.len())
    ));
    assert!(forbidden(
        service
            .list_credentials(&narrow)
            .await
            .map(|list| list.len())
    ));

    let wide = service
        .create_token_with(
            &ctx,
            &TokenRequest {
                name: "admin".to_owned(),
                expires_in_days: None,
                grants: Some(vec![TokenGrant {
                    role: RoleName::Admin,
                    scope: None,
                }]),
                scopes: Vec::new(),
                ..Default::default()
            },
        )
        .await
        .expect("an admin token");
    let wide = lab.token_ctx(wide.token.expose()).await;
    service.list_sessions(&wide).await.expect("sessions");
    service.list_tokens(&wide).await.expect("tokens");
    service.list_credentials(&wide).await.expect("credentials");

    let personal = service
        .create_token(
            &ctx,
            &TokenCreate {
                name: "personal".to_owned(),
                expires_in_days: None,
            },
        )
        .await
        .expect("a personal token");
    let personal = lab.token_ctx(personal.token.expose()).await;
    service.list_sessions(&personal).await.expect("sessions");
    service.list_tokens(&personal).await.expect("tokens");
    service
        .list_credentials(&personal)
        .await
        .expect("credentials");
}

/// A token keeps the strength of the sign-in that created it. When its owner's requirement
/// rises above that strength (a profile, a setting or a role policy), the token stops
/// acting until a stronger sign-in creates a new one (IAM-06, IAM-10).
#[tokio::test]
async fn a_token_issued_below_a_raised_requirement_stops_acting() {
    let lab = Lab::new().await;
    lab.user("ines", Some(PIN_DANA), &[RoleName::Viewer]).await;
    let ctx = lab.sign_in("ines", PIN_DANA).await;
    let service = &lab.env.service;
    let personal = service
        .create_token(
            &ctx,
            &TokenCreate {
                name: "personal".to_owned(),
                expires_in_days: None,
            },
        )
        .await
        .expect("a personal token");
    let scoped = service
        .create_token_with(
            &ctx,
            &TokenRequest {
                name: "scoped".to_owned(),
                expires_in_days: None,
                grants: Some(vec![TokenGrant {
                    role: RoleName::Viewer,
                    scope: None,
                }]),
                scopes: Vec::new(),
                ..Default::default()
            },
        )
        .await
        .expect("a scoped token");
    let tokens = [
        lab.token_ctx(personal.token.expose()).await.principal,
        lab.token_ctx(scoped.token.expose()).await.principal,
    ];
    for token in &tokens {
        assert_eq!(
            lab.code(token, Action::Read, anywhere(ObjectKind::Prefix)),
            "ok"
        );
    }

    let admin = lab.admin().await;
    service
        .set_role_policy(
            &admin,
            RoleName::Viewer,
            &RolePolicyUpdate {
                mfa: RoleMfa::TotpOrStronger,
            },
        )
        .await
        .expect("a stricter policy");
    for token in &tokens {
        assert_eq!(
            lab.refusal(token, Action::Read, anywhere(ObjectKind::Prefix)),
            Some(DenyReason::StepUpRequired {
                required: AuthStrength::PasswordTotp
            })
        );
    }

    service
        .clear_role_policy(&admin, RoleName::Viewer)
        .await
        .expect("the policy is lifted");
    for token in &tokens {
        assert_eq!(
            lab.code(token, Action::Read, anywhere(ObjectKind::Prefix)),
            "ok"
        );
    }
}

/// A token for a service account is issued with the creator's sign-in, which must meet the
/// account's requirement as well as the creator's own, so that the token acts at once.
#[tokio::test]
async fn a_service_account_token_needs_a_sign_in_that_meets_the_accounts_requirement() {
    let lab = Lab::new().await;
    let account = service_account(&lab, "svc-ops", &[RoleName::Operator]).await;
    let admin = lab.admin().await;
    lab.env
        .service
        .set_role_policy(
            &admin,
            RoleName::Operator,
            &RolePolicyUpdate {
                mfa: RoleMfa::TotpOrStronger,
            },
        )
        .await
        .expect("a stricter policy for operators");
    let request = TokenRequest {
        name: "svc".to_owned(),
        expires_in_days: None,
        grants: Some(vec![TokenGrant {
            role: RoleName::Operator,
            scope: None,
        }]),
        scopes: Vec::new(),
        ..Default::default()
    };
    assert_eq!(
        lab.env
            .service
            .create_account_token(&admin, account.id, &request)
            .await
            .expect_err("a PIN session"),
        AuthError::StepUpRequired {
            required: AuthStrength::PasswordTotp.as_str()
        }
    );
}

/// A scoped token reads its owner's grants, and the people a grant can name, only with a
/// grant that reads users, as for the owner's sessions and tokens.
#[tokio::test]
async fn a_scoped_token_reads_grants_and_subjects_only_with_a_grant_that_reads_users() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[RoleName::Viewer]).await;
    let erin = lab.user("erin", None, &[]).await;
    lab.grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let ctx = lab.sign_in("dana", PIN_DANA).await;
    lab.try_grant(&ctx, erin.id, RoleName::Viewer, prefix(P2, true), false)
        .await
        .expect("a delegation");
    let narrow = lab
        .env
        .service
        .create_token_with(
            &ctx,
            &TokenRequest {
                name: "narrow".to_owned(),
                expires_in_days: None,
                grants: Some(vec![TokenGrant {
                    role: RoleName::Viewer,
                    scope: None,
                }]),
                scopes: Vec::new(),
                ..Default::default()
            },
        )
        .await
        .expect("a token");
    let narrow = lab.token_ctx(narrow.token.expose()).await;
    let denied = |error: AuthError| {
        matches!(
            error,
            AuthError::Denied(Denied {
                reason: DenyReason::MissingPermission,
                ..
            })
        )
    };
    assert!(denied(
        lab.env
            .service
            .list_grants(&narrow, None)
            .await
            .expect_err("grants")
    ));
    assert!(denied(
        lab.env
            .service
            .grant_subjects(&narrow)
            .await
            .expect_err("subjects")
    ));
    // The session itself reads them.
    assert_eq!(
        lab.env
            .service
            .list_grants(&ctx, None)
            .await
            .expect("grants")
            .len(),
        2
    );
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "the life of one mirror's credentials"
)]
async fn a_mirror_token_pushes_its_own_mirror_and_nothing_else() {
    let lab = &Lab::new().await;
    let admin = lab.admin().await;
    let mirror = tenko_core::MirrorId::generate();
    let own = tenko_core::migrate::mirror_object(mirror);
    let view = || async {
        lab.env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("a view")
    };
    let stage = || {
        let admin = admin.clone();
        async move {
            let view = view().await;
            let mut batch = WriteBatch::for_request(&admin);
            let terms = MirrorTokenTerms {
                expires_in_days: Some(30),
                source_prefixes: Vec::new(),
            };
            let staged = lab
                .env
                .service
                .stage_mirror_account(&admin, view.as_ref(), &mut batch, mirror, "dhcp1", &terms)
                .await;
            (staged, batch)
        }
    };
    let (credentials, batch) = stage().await;
    let credentials = credentials.expect("staged");
    lab.env.store.propose(batch).await.expect("committed");
    let pusher = lab
        .token_ctx(credentials.token.token.expose())
        .await
        .principal;
    assert_eq!(lab.code(&pusher, Action::Execute, own), "ok");
    // The authenticator itself says whose push the token is for, so the API holds the token to
    // it without any other service.
    let bearer = Credentials::Bearer(credentials.token.token.expose().to_owned());
    let authenticated =
        tenko_core::Authenticator::authenticate(&lab.env.service, &bearer, None, lab.env.now())
            .await
            .expect("authenticated");
    assert_eq!(authenticated.flags.mirror, Some(mirror));
    assert_eq!(lab.env.service.token_mirror(&pusher), Some(mirror));
    for (action, object) in [
        (Action::Read, own),
        (Action::Update, own),
        (Action::Delete, own),
        (
            Action::Execute,
            tenko_core::migrate::mirror_object(tenko_core::MirrorId::generate()),
        ),
        (Action::Read, METRICS_OBJECT),
        (Action::Read, anywhere(ObjectKind::Prefix)),
        (Action::Read, anywhere(ObjectKind::Mirror)),
    ] {
        assert_eq!(
            lab.code(&pusher, action, object),
            "auth.forbidden",
            "{action:?} {object}"
        );
    }
    let info = &credentials.token.info;
    assert_eq!(
        (info.scopes.as_slice(), info.grants.len()),
        ([TokenScope::Mirror(mirror)].as_slice(), 0)
    );

    // The account is named by the mirror's id, so a second account for it is refused.
    let (taken, _) = stage().await;
    assert!(matches!(taken, Err(AuthError::UserNameTaken)), "{taken:?}");

    // A new token stops the old one at its commit; bound to a prefix, it is accepted from
    // there only, as every source-bound token (IAM-21).
    let mut batch = WriteBatch::for_request(&admin);
    let renewed = lab
        .env
        .service
        .stage_mirror_token(
            &admin,
            view().await.as_ref(),
            &mut batch,
            credentials.account,
            mirror,
            credentials.token.info.id,
            &MirrorTokenTerms {
                expires_in_days: None,
                source_prefixes: vec!["192.0.2.0/24".to_owned()],
            },
        )
        .await
        .expect("staged");
    lab.env.store.propose(batch).await.expect("committed");
    let old = Credentials::Bearer(credentials.token.token.expose().to_owned());
    let stopped = lab
        .env
        .ctx_for(&old)
        .await
        .expect_err("the old token stopped");
    assert_eq!(stopped.code(), "auth.unauthenticated");
    let bound = Credentials::Bearer(renewed.token.expose().to_owned());
    for (source, accepted) in [("192.0.2.10", true), ("198.51.100.10", false)] {
        let outcome = tenko_core::Authenticator::authenticate(
            &lab.env.service,
            &bound,
            source.parse().ok(),
            lab.env.now(),
        )
        .await;
        assert_eq!(
            outcome.err().map(|failure| failure.to_string()),
            (!accepted).then(|| "the credentials were not accepted".to_owned()),
            "{source}: refused like an unknown token"
        );
    }

    // The removal takes the account and its token.
    let mut batch = WriteBatch::for_request(&admin);
    lab.env
        .service
        .stage_mirror_account_removal(
            &admin,
            view().await.as_ref(),
            &mut batch,
            credentials.account,
        )
        .expect("staged");
    lab.env.store.propose(batch).await.expect("committed");
    let gone = tenko_core::Authenticator::authenticate(
        &lab.env.service,
        &bound,
        "192.0.2.10".parse().ok(),
        lab.env.now(),
    )
    .await;
    assert_eq!(
        gone.err().map(|failure| failure.to_string()).as_deref(),
        Some("the credentials were not accepted"),
        "the token went with its account"
    );
}

// ---------------------------------------------------------------------------------------
// Complete revocation of delegated grants
// ---------------------------------------------------------------------------------------

/// A grant row as a test writes it straight into the store: a viewer over P2 and its
/// subtree, issued under `parent`.
fn grant_row(subject: UserId, parent: Option<GrantId>) -> GrantRecord {
    GrantRecord {
        id: GrantId::generate(),
        subject,
        role: RoleName::Viewer,
        scope: prefix(P2, true),
        delegable: false,
        granted_by: None,
        granted_at: Timestamp::UNIX_EPOCH,
        parent,
    }
}

/// Writes `rows` straight into the store, each under the key of its pair, in batches of
/// 1,000 rows (they fit a batch of 256 KiB).
async fn put_rows<S: Store>(lab: &Lab<S>, rows: &[(GrantId, GrantRecord)]) {
    put_rows_by(lab, rows, 1_000).await;
}

/// Writes `rows` as [`put_rows`] does, in batches of `chunk` rows.
async fn put_rows_by<S: Store>(lab: &Lab<S>, rows: &[(GrantId, GrantRecord)], chunk: usize) {
    for chunk in rows.chunks(chunk) {
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), lab.env.now());
        for (key, row) in chunk {
            batch.put_typed(&GRANTS, key, row).expect("encode");
        }
        lab.env.store.propose(batch).await.expect("the rows commit");
    }
}

/// Writes `rows` straight into the store, each under its own id.
async fn put_grants<S: Store>(lab: &Lab<S>, rows: &[GrantRecord]) {
    let keyed: Vec<_> = rows.iter().map(|row| (row.id, row.clone())).collect();
    put_rows(lab, &keyed).await;
}

/// The keys of the grant rows in the store.
async fn stored_keys<S: Store>(lab: &Lab<S>) -> BTreeSet<GrantId> {
    let view = lab
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("a view");
    view.scan(GRANTS.name(), KeyRange::all(), usize::MAX, false)
        .expect("the grants")
        .into_iter()
        .map(|(key, _)| GRANTS.decode_key(&key).expect("a grant key"))
        .collect()
}

/// Chooses a batch that deletes the row of `grant`.
fn deletes_grant(grant: GrantId) -> impl Fn(&WriteBatch) -> bool + Send + Sync + 'static {
    let wanted = GRANTS.key(&grant);
    move |batch| {
        batch.mutations.iter().any(|mutation| {
            matches!(mutation, Mutation::Delete { table, key } if table == GRANTS.name() && *key == wanted)
        })
    }
}

/// Chooses a batch that writes the account record of `user`.
fn writes_user(user: UserId) -> impl Fn(&WriteBatch) -> bool + Send + Sync + 'static {
    let wanted = USERS.key(&user);
    move |batch| {
        batch.mutations.iter().any(|mutation| {
            matches!(mutation, Mutation::Put { table, key, .. } if table == USERS.name() && *key == wanted)
        })
    }
}

/// Chooses a batch that writes a grant issued under `parent`.
fn creates_under(parent: GrantId) -> impl Fn(&WriteBatch) -> bool + Send + Sync + 'static {
    creates_grant(move |row| row.parent == Some(parent))
}

/// Chooses a batch that writes a grant that `wanted` picks.
fn creates_grant(
    wanted: impl Fn(&GrantRecord) -> bool + Send + Sync + 'static,
) -> impl Fn(&WriteBatch) -> bool + Send + Sync + 'static {
    move |batch| {
        batch.mutations.iter().any(|mutation| match mutation {
            Mutation::Put { table, value, .. } if table == GRANTS.name() => {
                GRANTS.decode(value).is_ok_and(|row| wanted(&row))
            }
            _ => false,
        })
    }
}

impl<S: Store + 'static> Lab<S> {
    async fn list(&self, ctx: &RequestCtx, subject: Option<UserId>) -> BTreeSet<GrantId> {
        grant_ids(
            &self
                .env
                .service
                .list_grants(ctx, subject)
                .await
                .expect("the list"),
        )
    }

    async fn disable(&self, id: UserId, disabled: bool) -> Result<(), AuthError> {
        self.env
            .service
            .update_user(
                &self.admin().await,
                id,
                &UserUpdate {
                    disabled: Some(disabled),
                    ..UserUpdate::default()
                },
                None,
            )
            .await
            .map(drop)
    }

    /// A scoped token of the signed-in `ctx` for an operator over P2 and its subtree, as
    /// the principal it acts as.
    async fn operator_token(&self, ctx: &RequestCtx) -> Principal {
        let created = self
            .env
            .service
            .create_token_with(ctx, &scoped(RoleName::Operator, prefix(P2, true)))
            .await
            .expect("a scoped token");
        self.token_ctx(created.token.expose()).await.principal
    }

    /// Asserts that neither the session `who` nor its scoped `token` may act on a host in
    /// P2, and that no list shows `grant`.
    async fn assert_ended(
        &self,
        label: &str,
        who: &RequestCtx,
        token: Option<&Principal>,
        grant: GrantId,
    ) {
        assert_eq!(
            self.code(&who.principal, Action::Update, HOST_P2),
            "auth.forbidden",
            "{label}: the holder's session acts on the ended grant"
        );
        if let Some(token) = token {
            for action in [Action::Update, Action::Read] {
                assert_eq!(
                    self.code(token, action, HOST_P2),
                    "auth.forbidden",
                    "{label}: the holder's scoped token acts on the ended grant ({action:?})"
                );
            }
        }
        assert!(
            !self.list(&self.admin().await, None).await.contains(&grant),
            "{label}: the administrator's list shows the ended grant"
        );
        assert!(
            !self.list(who, None).await.contains(&grant),
            "{label}: the holder's list shows the ended grant"
        );
    }
}

/// A removal of the top grant of a chain.
#[derive(Clone, Copy, Debug)]
enum Removal {
    Revoke,
    Disable,
    Delete,
}

/// An administrator's delegable grant `top` to dana, `depth` levels of delegable grants
/// (depth 2: dana gives erin an operator's delegable grant over P2), and gus, who receives
/// the raced delegation from the holder of the last level. Beside it hal's living chain:
/// hal holds a delegable grant over P3 and gave ivy a viewer's grant under it.
struct Chain {
    lab: Lab<GatedStore>,
    dana: UserInfo,
    top: GrantView,
    giver: RequestCtx,
    parent: GrantId,
    gus: UserId,
    gus_ctx: RequestCtx,
    bystander: (GrantId, GrantId, UserId),
}

impl Chain {
    async fn new(depth: usize) -> Self {
        let lab = Lab::gated().await;
        let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
        let erin = lab.user("erin", Some(PIN_ERIN), &[]).await;
        let gus = lab.user("gus", Some(PIN_GUS), &[]).await;
        let hal = lab.user("hal", Some(PIN_FINN), &[]).await;
        let ivy = lab.user("ivy", None, &[]).await;
        let top = lab
            .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
            .await;
        let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
        let (giver, parent) = if depth == 1 {
            (dana_ctx, top.id)
        } else {
            let middle = lab
                .try_grant(
                    &dana_ctx,
                    erin.id,
                    RoleName::Operator,
                    prefix(P2, true),
                    true,
                )
                .await
                .expect("level two");
            (lab.sign_in("erin", PIN_ERIN).await, middle.id)
        };
        let held = lab
            .grant(hal.id, RoleName::Operator, prefix(P3, true), true)
            .await;
        let hal_ctx = lab.sign_in("hal", PIN_FINN).await;
        let issued = lab
            .try_grant(&hal_ctx, ivy.id, RoleName::Viewer, prefix(P3, true), false)
            .await
            .expect("hal's delegation");
        let gus_ctx = lab.sign_in("gus", PIN_GUS).await;
        Chain {
            lab,
            dana,
            top,
            giver,
            parent,
            gus: gus.id,
            gus_ctx,
            bystander: (held.id, issued.id, ivy.id),
        }
    }

    fn store(&self) -> &GatedStore {
        &self.lab.env.store
    }

    /// The raced delegation: an operator's grant over P2 and its subtree to gus.
    async fn delegate(&self) -> Result<GrantView, AuthError> {
        self.lab
            .try_grant(
                &self.giver,
                self.gus,
                RoleName::Operator,
                prefix(P2, true),
                false,
            )
            .await
    }

    async fn remove(&self, removal: Removal) -> Result<(), AuthError> {
        let service = &self.lab.env.service;
        let admin = self.lab.admin().await;
        match removal {
            Removal::Revoke => service.revoke_grant(&admin, self.top.id).await.map(drop),
            Removal::Disable => self.lab.disable(self.dana.id, true).await,
            Removal::Delete => service.delete_user(&admin, self.dana.id).await,
        }
    }

    /// Asserts that hal's chain, which no removal touched, is listed and in force.
    async fn assert_bystander_untouched(&self, label: &str) {
        let (held, issued, ivy) = self.bystander;
        let listed = self.lab.list(&self.lab.admin().await, None).await;
        assert!(
            listed.contains(&held) && listed.contains(&issued),
            "{label}: a living chain lost a grant"
        );
        assert_eq!(
            self.lab
                .code(&person(ivy, AuthStrength::Pin), Action::Read, HOST_P3),
            "ok",
            "{label}: a living chain stopped acting"
        );
    }
}

/// A removal reads; a delegation under the removed chain commits; the removal
/// commits. At the removal's revision the delegation is not in force for the session and
/// the scoped token of its holder, and no list shows it.
async fn removal_then_raced_delegation(depth: usize, removal: Removal) {
    let label = format!("{removal:?} at depth {depth}");
    let chain = Chain::new(depth).await;
    // A disable deletes no grant row in its write: the write that disables is held.
    match removal {
        Removal::Disable => chain.store().hold(writes_user(chain.dana.id)),
        Removal::Revoke | Removal::Delete => chain.store().hold(deletes_grant(chain.top.id)),
    }
    let (removed, raced) = tokio::join!(chain.remove(removal), async {
        chain.store().held().await;
        let raced = chain
            .delegate()
            .await
            .expect("the delegation commits while the removal waits");
        let token = chain.lab.operator_token(&chain.gus_ctx).await;
        chain.store().release();
        (raced, token)
    });
    removed.unwrap_or_else(|error| panic!("{label}: the removal commits: {error:?}"));
    let (raced, token) = raced;
    chain
        .lab
        .assert_ended(&label, &chain.gus_ctx, Some(&token), raced.id)
        .await;
    chain.assert_bystander_untouched(&label).await;
}

/// In the reverse order: a delegation reads; the removal commits; the delegation's
/// commit is refused as a conflict.
async fn raced_delegation_then_removal(depth: usize, removal: Removal) {
    let label = format!("{removal:?} at depth {depth}");
    let chain = Chain::new(depth).await;
    chain.store().hold(creates_under(chain.parent));
    let (created, removed) = tokio::join!(chain.delegate(), async {
        chain.store().held().await;
        let removed = chain.remove(removal).await;
        chain.store().release();
        removed
    });
    removed.unwrap_or_else(|error| panic!("{label}: the removal commits: {error:?}"));
    assert_eq!(code_of(created), "auth.conflict", "{label}");
    assert_eq!(
        chain
            .lab
            .list(&chain.lab.admin().await, Some(chain.gus))
            .await,
        BTreeSet::new(),
        "{label}: nothing was given to gus"
    );
    assert_eq!(
        chain
            .lab
            .code(&chain.gus_ctx.principal, Action::Update, HOST_P2),
        "auth.forbidden",
        "{label}"
    );
    chain.assert_bystander_untouched(&label).await;
}

#[tokio::test]
async fn a_delegation_committed_while_its_chain_is_revoked_is_not_in_force() {
    for depth in [1, 2] {
        removal_then_raced_delegation(depth, Removal::Revoke).await;
    }
}

#[tokio::test]
async fn a_delegation_read_before_its_chain_is_revoked_is_refused_as_a_conflict() {
    for depth in [1, 2] {
        raced_delegation_then_removal(depth, Removal::Revoke).await;
    }
}

#[tokio::test]
async fn a_delegation_committed_while_its_giver_chain_is_disabled_or_deleted_is_not_in_force() {
    for removal in [Removal::Disable, Removal::Delete] {
        for depth in [1, 2] {
            removal_then_raced_delegation(depth, removal).await;
        }
    }
}

#[tokio::test]
async fn a_delegation_read_before_its_giver_chain_is_disabled_or_deleted_is_a_conflict() {
    for removal in [Removal::Disable, Removal::Delete] {
        for depth in [1, 2] {
            raced_delegation_then_removal(depth, removal).await;
        }
    }
}

/// The same for the deletion of a mirror's account. The account signs in nowhere, so a grant
/// under its own is written straight into the store, between the removal's read and its
/// commit, as a delegation that committed there. The reverse order has no delegation to
/// refuse: nothing can give under the account's grant through the service.
#[tokio::test]
async fn a_grant_committed_under_a_mirror_account_while_it_is_deleted_is_not_in_force() {
    for depth in [1, 2] {
        let label = format!("mirror deletion at depth {depth}");
        let lab = Lab::new().await;
        let admin = lab.admin().await;
        let gus = lab.user("gus", Some(PIN_GUS), &[]).await;
        let erin = lab.user("erin", None, &[]).await;
        let mirror = tenko_core::MirrorId::generate();
        let view = lab
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("a view");
        let mut batch = WriteBatch::for_request(&admin);
        let credentials = lab
            .env
            .service
            .stage_mirror_account(
                &admin,
                view.as_ref(),
                &mut batch,
                mirror,
                "dhcp1",
                &MirrorTokenTerms {
                    expires_in_days: Some(30),
                    source_prefixes: Vec::new(),
                },
            )
            .await
            .expect("staged");
        lab.env.store.propose(batch).await.expect("committed");
        let held = lab
            .grant(
                credentials.account,
                RoleName::Operator,
                prefix(P1, true),
                true,
            )
            .await;

        let view = lab
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("the removal's view");
        let mut removal = WriteBatch::for_request(&admin);
        lab.env
            .service
            .stage_mirror_account_removal(&admin, view.as_ref(), &mut removal, credentials.account)
            .expect("staged");

        let mut parent = held.id;
        if depth == 2 {
            let middle = GrantRecord {
                role: RoleName::Operator,
                delegable: true,
                granted_by: Some(credentials.account),
                ..grant_row(erin.id, Some(parent))
            };
            parent = middle.id;
            put_grants(&lab, &[middle]).await;
        }
        let raced = GrantRecord {
            role: RoleName::Operator,
            granted_by: Some(credentials.account),
            ..grant_row(gus.id, Some(parent))
        };
        put_grants(&lab, std::slice::from_ref(&raced)).await;
        let gus_ctx = lab.sign_in("gus", PIN_GUS).await;
        let token = lab.operator_token(&gus_ctx).await;
        lab.env
            .store
            .propose(removal)
            .await
            .expect("the removal commits");
        lab.assert_ended(&label, &gus_ctx, Some(&token), raced.id)
            .await;
    }
}

/// Two equal delegations from two givers in the same moment may both commit; each is
/// listed, each is revoked by its own id, and a revoke of one leaves the other.
#[tokio::test]
async fn two_equal_delegations_at_once_are_each_listed_and_revoked_by_their_own_id() {
    let lab = Lab::gated().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let hal = lab.user("hal", Some(PIN_FINN), &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    lab.grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    lab.grant(hal.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let hal_ctx = lab.sign_in("hal", PIN_FINN).await;
    let armed = &lab.env.store.armed;
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let (a, b) = tokio::join!(
        lab.try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Viewer,
            prefix(P2, true),
            false
        ),
        lab.try_grant(&hal_ctx, erin.id, RoleName::Viewer, prefix(P2, true), false)
    );
    armed.store(false, std::sync::atomic::Ordering::SeqCst);
    lab.env.store.assert_raced();
    let mut committed = Vec::new();
    for (giver, result) in [(&dana_ctx, a), (&hal_ctx, b)] {
        match result {
            Ok(view) => committed.push((giver, view)),
            Err(error) => assert!(
                matches!(error.code(), "auth.grant.duplicate" | "auth.conflict"),
                "the equal delegation that lost is refused as such: {error:?}"
            ),
        }
    }
    assert!(!committed.is_empty(), "one of the two commits");
    let admin = lab.admin().await;
    let listed = lab.list(&admin, Some(erin.id)).await;
    for (_, view) in &committed {
        assert!(listed.contains(&view.id), "{} is listed", view.id);
    }
    let reader = person(erin.id, AuthStrength::Pin);
    for (index, (giver, view)) in committed.iter().enumerate() {
        let revoked = lab
            .env
            .service
            .revoke_grant(giver, view.id)
            .await
            .expect("each giver revokes its own by its id");
        assert_eq!(revoked.revoked, [view.id]);
        let others: BTreeSet<_> = committed[index + 1..]
            .iter()
            .map(|(_, view)| view.id)
            .collect();
        assert_eq!(
            lab.list(&admin, Some(erin.id)).await,
            others,
            "a revoke of one leaves the other"
        );
        assert_eq!(
            lab.code(&reader, Action::Read, HOST_P2),
            if others.is_empty() {
                "auth.forbidden"
            } else {
                "ok"
            }
        );
    }
}

/// A delegable grant that is not in force gives nothing to pass on.
#[tokio::test]
async fn a_giver_whose_only_delegable_grant_is_not_in_force_exceeds_its_own() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let hal = lab.user("hal", Some(PIN_FINN), &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    let delegable = |subject: UserId, parent: GrantId| GrantRecord {
        role: RoleName::Operator,
        scope: prefix(P1, true),
        delegable: true,
        ..grant_row(subject, Some(parent))
    };
    // Dana's parent is absent; hal's parent is there, but its own parent is absent.
    let dead_above = delegable(erin.id, GrantId::generate());
    let rows = [
        delegable(dana.id, GrantId::generate()),
        dead_above.clone(),
        delegable(hal.id, dead_above.id),
    ];
    put_grants(&lab, &rows).await;
    for (name, pin) in [("dana", PIN_DANA), ("hal", PIN_FINN)] {
        let ctx = lab.sign_in(name, pin).await;
        let result = lab
            .try_grant(&ctx, erin.id, RoleName::Viewer, prefix(P2, true), false)
            .await;
        assert_eq!(
            result.expect_err(&format!("{name}'s delegable grant is not in force")),
            AuthError::GrantExceedsOwn
        );
    }
}

/// Grants that pad the grant table: viewers of P3 for `filler`, with no parent.
async fn pad_grants<S: Store>(lab: &Lab<S>, filler: UserId, rows: usize) {
    let padding: Vec<_> = (0..rows)
        .map(|_| GrantRecord {
            scope: prefix(P3, true),
            ..grant_row(filler, None)
        })
        .map(|row| (row.id, row))
        .collect();
    // Few large batches: the index applies each batch once.
    put_rows_by(lab, &padding, 25_000).await;
}

/// Past 100,000 rows a removal still finds the newest rows and leaves no descendant in
/// force. The 100,000 older rows are written straight into the store, and so are the
/// descendants, so that only the removals go through the service's reads.
#[tokio::test]
async fn past_a_hundred_thousand_rows_a_removal_finds_the_newest_and_leaves_no_descendant() {
    let lab = Lab::new().await;
    let filler = lab.user("filler", None, &[]).await;
    pad_grants(&lab, filler.id, 100_000).await;
    let erin = lab.user("erin", None, &[]).await;
    let newest = lab
        .grant(erin.id, RoleName::Viewer, ScopeRule::Vrf(V2), false)
        .await;
    let revoked = lab
        .env
        .service
        .revoke_grant(&lab.admin().await, newest.id)
        .await
        .expect("the newest row is found");
    assert_eq!(revoked.revoked, [newest.id]);

    for removal in [Removal::Revoke, Removal::Disable, Removal::Delete] {
        let name = format!("{removal:?}").to_lowercase();
        let holder = lab.user(&format!("{name}-holder"), None, &[]).await;
        let receiver = lab.user(&format!("{name}-receiver"), None, &[]).await;
        let top = lab
            .grant(holder.id, RoleName::Operator, prefix(P1, true), true)
            .await;
        let middle = GrantRecord {
            delegable: true,
            ..grant_row(holder.id, Some(top.id))
        };
        let bottom = grant_row(receiver.id, Some(middle.id));
        put_grants(&lab, &[middle, bottom]).await;
        let reader = person(receiver.id, AuthStrength::Pin);
        assert_eq!(lab.code(&reader, Action::Read, HOST_P2), "ok", "{name}");
        let admin = lab.admin().await;
        match removal {
            Removal::Revoke => lab.env.service.revoke_grant(&admin, top.id).await.map(drop),
            Removal::Disable => lab.disable(holder.id, true).await,
            Removal::Delete => lab.env.service.delete_user(&admin, holder.id).await,
        }
        .unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_eq!(
            lab.code(&reader, Action::Read, HOST_P2),
            "auth.forbidden",
            "{name}: a descendant is in force"
        );
    }
}

/// A store whose batches hold at most 256 KiB, so that a removal meets its share of the
/// batch with a few thousand rows; gated, so that a test can order two requests.
async fn small_batch_lab() -> Lab<GatedStore> {
    let mem = Arc::new(MemStore::new(MemStoreConfig {
        coalescer: CoalescerConfig {
            max_batch_bytes: 256 * 1024,
            ..CoalescerConfig::default()
        },
        ..MemStoreConfig::default()
    }));
    Lab::over(Arc::new(GatedStore::new(mem.clone())), mem).await
}

/// C10b: R to dana, P under R to erin, and more rows under R than the revoke's share of
/// the batch, all older than P, so that the revoke of R leaves P in the store. Erin's
/// delegation under P reads before that revoke and commits after it: 409, never 201.
#[tokio::test]
async fn a_delegation_under_a_grant_a_revoke_left_in_the_store_is_a_conflict() {
    let lab = small_batch_lab().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", Some(PIN_ERIN), &[]).await;
    let gus = lab.user("gus", None, &[]).await;
    let filler = lab.user("filler", None, &[]).await;
    let top = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let padding: Vec<_> = (0..5_000)
        .map(|_| grant_row(filler.id, Some(top.id)))
        .collect();
    put_grants(&lab, &padding).await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let parent = lab
        .try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Operator,
            prefix(P2, true),
            true,
        )
        .await
        .expect("P under R");
    let erin_ctx = lab.sign_in("erin", PIN_ERIN).await;

    lab.env.store.hold(creates_under(parent.id));
    let (created, revoked) = tokio::join!(
        lab.try_grant(&erin_ctx, gus.id, RoleName::Viewer, prefix(P2, true), false),
        async {
            lab.env.store.held().await;
            let revoked = lab
                .env
                .service
                .revoke_grant(&lab.admin().await, top.id)
                .await;
            lab.env.store.release();
            revoked
        }
    );
    revoked.expect("the revoke of R commits");
    assert!(
        stored_keys(&lab).await.contains(&parent.id),
        "the revoke left P in the store: the case of C10b"
    );
    assert_eq!(code_of(created), "auth.conflict");
    assert_eq!(
        lab.list(&lab.admin().await, Some(gus.id)).await,
        BTreeSet::new()
    );
}

/// A revoke whose descendants pass its share of the batch succeeds; at its
/// revision none of them is in force; the answer and the audit record name every grant it
/// ended; later removals delete the rows it left. 5,000 descendants in a store whose
/// batches hold 256 KiB.
#[tokio::test]
async fn a_revoke_with_more_descendants_than_its_share_of_the_batch_ends_them_all() {
    let lab = small_batch_lab().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", Some(PIN_ERIN), &[]).await;
    let gus = lab.user("gus", None, &[]).await;
    let top = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let descendants: Vec<_> = (0..5_000)
        .map(|_| GrantRecord {
            role: RoleName::Operator,
            granted_by: Some(dana.id),
            ..grant_row(erin.id, Some(top.id))
        })
        .collect();
    put_grants(&lab, &descendants).await;
    let erin_ctx = lab.sign_in("erin", PIN_ERIN).await;
    let token = lab.operator_token(&erin_ctx).await;
    assert_eq!(lab.code(&token, Action::Update, HOST_P2), "ok");

    let revoked = lab
        .env
        .service
        .revoke_grant(&lab.admin().await, top.id)
        .await
        .expect("the revoke succeeds");
    let ended: BTreeSet<_> = descendants
        .iter()
        .map(|row| row.id)
        .chain([top.id])
        .collect();
    assert_eq!(revoked.revoked.first(), Some(&top.id));
    assert_eq!(
        revoked.revoked.iter().copied().collect::<BTreeSet<_>>(),
        ended,
        "the answer names every grant the revoke ended, deleted or not"
    );
    let audit = lab.audit("auth.grant.revoke").await;
    let named = &audit
        .last()
        .expect("the revoke's record")
        .draft
        .details
        .context["revoked"];
    assert!(
        ended.iter().all(|id| named.contains(&id.to_string())),
        "the audit record names every grant the revoke ended"
    );
    for descendant in descendants.iter().step_by(499) {
        lab.assert_ended("the large revoke", &erin_ctx, Some(&token), descendant.id)
            .await;
    }

    // Later removals (revokes of unrelated grants) delete what the revoke left.
    let rest = |keys: &BTreeSet<GrantId>| ended.intersection(keys).count();
    let mut left = rest(&stored_keys(&lab).await);
    let mut removals = 0;
    while left > 0 {
        removals += 1;
        assert!(removals <= 20, "{left} rows left after 20 removals");
        let other = lab
            .grant(gus.id, RoleName::Viewer, ScopeRule::Vrf(V2), false)
            .await;
        lab.env
            .service
            .revoke_grant(&lab.admin().await, other.id)
            .await
            .expect("a later removal");
        let now = rest(&stored_keys(&lab).await);
        assert!(
            now < left,
            "a later removal deleted none of the {left} rows left"
        );
        left = now;
    }
}

/// An account that holds 10,001 grants from others, with one delegation under the
/// newest: after a disable or a delete none of them is in force.
#[tokio::test]
async fn an_account_with_ten_thousand_and_one_grants_ends_them_all_when_disabled_or_deleted() {
    for removal in [Removal::Disable, Removal::Delete] {
        let label = format!("{removal:?}");
        let lab = Lab::new().await;
        let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
        let erin = lab.user("erin", Some(PIN_ERIN), &[]).await;
        let mut held: Vec<_> = (0..10_001)
            .map(|_| GrantRecord {
                role: RoleName::Operator,
                scope: prefix(P1, true),
                granted_by: Some(lab.admin_id),
                ..grant_row(dana.id, None)
            })
            .collect();
        held.last_mut().expect("the newest").delegable = true;
        put_grants(&lab, &held).await;
        let newest = held.last().expect("the newest").id;
        let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
        let issued = lab
            .try_grant(
                &dana_ctx,
                erin.id,
                RoleName::Operator,
                prefix(P2, true),
                false,
            )
            .await
            .expect("a delegation under the newest");
        assert_eq!(issued.parent, Some(newest));
        let erin_ctx = lab.sign_in("erin", PIN_ERIN).await;
        let token = lab.operator_token(&erin_ctx).await;

        match removal {
            Removal::Disable => lab.disable(dana.id, true).await,
            _ => {
                lab.env
                    .service
                    .delete_user(&lab.admin().await, dana.id)
                    .await
            }
        }
        .unwrap_or_else(|error| panic!("{label}: {error:?}"));
        lab.assert_ended(&label, &erin_ctx, Some(&token), issued.id)
            .await;
        if matches!(removal, Removal::Disable) {
            // Enabled again, dana holds none of them.
            lab.disable(dana.id, false).await.expect("enabled again");
            assert_eq!(
                lab.code(&person(dana.id, AuthStrength::Pin), Action::Read, HOST_P2),
                "auth.forbidden",
                "a grant of the disabled account stayed in force"
            );
        }
        let listed = lab.list(&lab.admin().await, None).await;
        assert!(
            held.iter().all(|row| !listed.contains(&row.id)),
            "{label}: a grant of the account is listed"
        );
    }
}

/// A grant write whose store answers `Timeout` after it committed is an error to the
/// caller; the state is the one of a success, and a second revoke finds nothing.
#[tokio::test]
async fn a_grant_write_answered_with_a_timeout_is_an_error_and_its_state_that_of_a_success() {
    let lab = Lab::gated().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", Some(PIN_ERIN), &[]).await;
    let admin = lab.admin().await;

    let dana_id = dana.id;
    lab.env
        .store
        .time_out_after_commit(creates_grant(move |row| {
            row.subject == dana_id && row.parent.is_none()
        }));
    let created = lab
        .try_grant(&admin, dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    assert_eq!(
        created.expect_err("a create answered with a timeout succeeded"),
        AuthError::Store(StoreError::Timeout)
    );
    let listed = lab
        .env
        .service
        .list_grants(&admin, Some(dana.id))
        .await
        .expect("the list");
    let top = listed.first().expect("the create landed").id;
    assert_eq!(
        lab.code(&person(dana.id, AuthStrength::Pin), Action::Update, HOST_P2),
        "ok"
    );

    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let issued = lab
        .try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Operator,
            prefix(P2, true),
            false,
        )
        .await
        .expect("a delegation");
    let erin_ctx = lab.sign_in("erin", PIN_ERIN).await;
    let token = lab.operator_token(&erin_ctx).await;
    lab.env.store.time_out_after_commit(deletes_grant(top));
    let revoked = lab.env.service.revoke_grant(&admin, top).await;
    assert_eq!(
        revoked.expect_err("a revoke answered with a timeout succeeded"),
        AuthError::Store(StoreError::Timeout)
    );
    lab.assert_ended("the timed-out revoke", &erin_ctx, Some(&token), issued.id)
        .await;
    assert!(!lab.list(&admin, None).await.contains(&top));
    assert_eq!(
        lab.env
            .service
            .revoke_grant(&admin, top)
            .await
            .expect_err("revoked already"),
        AuthError::NotFound { kind: "grant" }
    );
}

/// The answer of a revoke names every grant it ended; its audit record names them,
/// and names apart each row of the third kind it deleted, with the ancestor that row lacks.
#[tokio::test]
async fn a_revoke_names_what_it_ended_and_apart_the_dead_rows_it_deleted() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    let gus = lab.user("gus", None, &[]).await;
    let top = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let issued = lab
        .try_grant(
            &dana_ctx,
            erin.id,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
        .await
        .expect("a delegation");
    let absent = GrantId::generate();
    let dead = grant_row(gus.id, Some(absent));
    put_grants(&lab, std::slice::from_ref(&dead)).await;

    let revoked = lab
        .env
        .service
        .revoke_grant(&lab.admin().await, top.id)
        .await
        .expect("the revoke");
    assert_eq!(revoked.revoked.first(), Some(&top.id));
    let answered: BTreeSet<_> = revoked.revoked.iter().copied().collect();
    assert!(answered.is_superset(&BTreeSet::from([top.id, issued.id])));
    assert!(
        !stored_keys(&lab).await.contains(&dead.id),
        "the revoke deletes the row without its parent"
    );
    let audit = lab.audit("auth.grant.revoke").await;
    let context = &audit
        .last()
        .expect("the revoke's record")
        .draft
        .details
        .context;
    for id in [top.id, issued.id] {
        assert!(
            context["revoked"].contains(&id.to_string()),
            "{id} is named"
        );
    }
    let apart = context
        .iter()
        .filter(|(key, _)| key.as_str() != "revoked")
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        apart.contains(&dead.id.to_string()),
        "the dead row is named apart from the revoked ones: {context:?}"
    );
    assert!(
        apart.contains(&absent.to_string()),
        "the dead row is named with its absent ancestor: {context:?}"
    );
}

/// A grant an administrator gave has no parent and stays when that administrator is
/// disabled or loses the role; a living chain survives the removals of others, rows
/// without a parent and their deletion.
#[tokio::test]
async fn an_honest_grant_stays_through_its_givers_disable_and_role_loss_and_others_removals() {
    let lab = Lab::new().await;
    let boris = lab.env.add_admin("boris", ADMIN_PASSWORD).await;
    let boris_ctx = lab.sign_in("boris", ADMIN_PASSWORD).await;
    let erin = lab.user("erin", None, &[]).await;
    let given = lab
        .try_grant(
            &boris_ctx,
            erin.id,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
        .await
        .expect("boris gives");
    assert_eq!(given.parent, None);
    let dana = lab.user("dana", Some(PIN_DANA), &[]).await;
    let finn = lab.user("finn", None, &[]).await;
    let living = lab
        .grant(dana.id, RoleName::Operator, prefix(P3, true), true)
        .await;
    let dana_ctx = lab.sign_in("dana", PIN_DANA).await;
    let below = lab
        .try_grant(
            &dana_ctx,
            finn.id,
            RoleName::Viewer,
            prefix(P3, true),
            false,
        )
        .await
        .expect("dana gives");
    let admin = lab.admin().await;
    let check = |label: &'static str| {
        let lab = &lab;
        let admin = admin.clone();
        async move {
            let listed = lab.list(&admin, None).await;
            for id in [given.id, living.id, below.id] {
                assert!(listed.contains(&id), "{label}: {id} is gone");
            }
            assert_eq!(
                lab.code(&person(erin.id, AuthStrength::Pin), Action::Read, HOST_P2),
                "ok",
                "{label}"
            );
            assert_eq!(
                lab.code(&person(finn.id, AuthStrength::Pin), Action::Read, HOST_P3),
                "ok",
                "{label}"
            );
        }
    };

    lab.disable(boris, true).await.expect("disabled");
    check("the giver disabled").await;
    lab.disable(boris, false).await.expect("enabled");
    lab.env
        .service
        .set_user_roles(&admin, boris, &[RoleName::Viewer], None)
        .await
        .expect("the role is taken");
    check("the giver lost the role").await;

    let hal = lab.user("hal", Some(PIN_FINN), &[]).await;
    let ivy = lab.user("ivy", None, &[]).await;
    let other = lab
        .grant(hal.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let hal_ctx = lab.sign_in("hal", PIN_FINN).await;
    lab.try_grant(&hal_ctx, ivy.id, RoleName::Viewer, prefix(P2, true), false)
        .await
        .expect("hal gives");
    put_grants(&lab, &[grant_row(ivy.id, Some(GrantId::generate()))]).await;
    lab.env
        .service
        .revoke_grant(&admin, other.id)
        .await
        .expect("another chain revoked");
    check("another chain revoked").await;
    lab.disable(hal.id, true).await.expect("hal disabled");
    lab.env
        .service
        .delete_user(&admin, hal.id)
        .await
        .expect("hal deleted");
    check("another holder disabled and deleted").await;
}

/// A store that already holds a row whose parent is absent: after the start the row
/// and its descendants are not in force and in no list, and the next removal deletes them.
#[tokio::test]
async fn rows_under_an_absent_parent_are_not_in_force_after_the_start_and_go_with_a_removal() {
    let lab = Lab::new().await;
    let erin = lab.user("erin", None, &[]).await;
    let gus = lab.user("gus", None, &[]).await;
    let orphan = grant_row(erin.id, Some(GrantId::generate()));
    let below = grant_row(gus.id, Some(orphan.id));
    put_grants(&lab, &[orphan.clone(), below.clone()]).await;

    // The start: a new service over the same store builds its index from the rows.
    let service = AuthService::new(
        lab.env.store.clone(),
        lab.env.vault.clone(),
        AuthConfig::default(),
    )
    .await
    .expect("the service starts");
    service.set_anchor_resolver(Arc::new(FixedAnchors::new()));
    let started = Lab {
        env: TestEnv {
            store: lab.env.store.clone(),
            vault: lab.env.vault.clone(),
            clock: lab.env.clock.clone(),
            service,
        },
        admin_session: lab.admin_session,
        admin_id: lab.admin_id,
    };
    let admin = started.admin().await;
    for (row, who) in [(&orphan, erin.id), (&below, gus.id)] {
        assert_eq!(
            started.code(&person(who, AuthStrength::Pin), Action::Read, HOST_P2),
            "auth.forbidden",
            "{} is in force after the start",
            row.id
        );
        assert!(!started.list(&admin, None).await.contains(&row.id));
    }
    let next = started
        .grant(erin.id, RoleName::Viewer, ScopeRule::Vrf(V2), false)
        .await;
    started
        .env
        .service
        .revoke_grant(&admin, next.id)
        .await
        .expect("the next removal");
    let keys = stored_keys(&started).await;
    assert!(
        !keys.contains(&orphan.id) && !keys.contains(&below.id),
        "the next removal deletes the rows under an absent parent"
    );
}

/// A row stored under a key that is not its record's id is not in force, is no parent
/// by its record's id, and a removal deletes it by its key.
#[tokio::test]
async fn a_row_under_a_key_that_is_not_its_id_is_not_in_force_and_goes_by_its_key() {
    let lab = Lab::new().await;
    let erin = lab.user("erin", None, &[]).await;
    let gus = lab.user("gus", None, &[]).await;
    let misplaced = grant_row(erin.id, None);
    let key = GrantId::generate();
    let below = grant_row(gus.id, Some(misplaced.id));
    put_rows(&lab, &[(key, misplaced.clone()), (below.id, below.clone())]).await;
    let admin = lab.admin().await;
    let listed = lab.list(&admin, None).await;
    for (id, who) in [(misplaced.id, erin.id), (below.id, gus.id)] {
        assert_eq!(
            lab.code(&person(who, AuthStrength::Pin), Action::Read, HOST_P2),
            "auth.forbidden",
            "{id} is in force"
        );
        assert!(!listed.contains(&id), "{id} is listed");
    }
    let next = lab
        .grant(erin.id, RoleName::Viewer, ScopeRule::Vrf(V2), false)
        .await;
    lab.env
        .service
        .revoke_grant(&admin, next.id)
        .await
        .expect("a removal");
    assert!(
        !stored_keys(&lab).await.contains(&key),
        "the removal deletes the row by its key"
    );
}

/// A row that cannot be decoded refuses a removal, as today, and nothing is deleted.
#[tokio::test]
async fn a_row_that_cannot_be_decoded_refuses_a_removal_and_nothing_is_deleted() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", None, &[]).await;
    let top = lab
        .grant(dana.id, RoleName::Operator, prefix(P1, true), true)
        .await;
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), lab.env.now());
    batch.put(
        GRANTS.name().clone(),
        GRANTS.key(&GrantId::generate()),
        bytes::Bytes::from_static(b"\xff\x00not a grant"),
    );
    lab.env.store.propose(batch).await.expect("the row commits");
    let before = stored_keys(&lab).await;
    let admin = lab.admin().await;
    let refused = |result: Result<(), AuthError>| {
        let error = result.expect_err("refused");
        assert!(
            matches!(error, AuthError::Store(StoreError::Codec(_))),
            "{error:?}"
        );
    };
    refused(lab.env.service.revoke_grant(&admin, top.id).await.map(drop));
    refused(lab.disable(dana.id, true).await);
    assert_eq!(
        stored_keys(&lab).await,
        before,
        "a refused removal deleted a row"
    );
}

/// Prints the time of one full read of the grants by the service and of one index apply,
/// and the size of the rows read and of the index, at 10,000 and 100,000 rows. Run with
/// `cargo nextest run -p tenko-auth --all-features --run-ignored only -E
/// 'test(measure_grant_reads)' --no-capture`.
#[tokio::test]
#[ignore = "a measurement that prints times and sizes; runner: crates/tenko-auth/tests/service_access.rs"]
async fn measure_grant_reads() {
    for rows in [10_000, 100_000] {
        let lab = Lab::new().await;
        let filler = lab.user("filler", None, &[]).await;
        pad_grants(&lab, filler.id, rows).await;
        let admin = lab.admin().await;

        // A revoke of an unknown grant reads the grants and answers `NotFound`.
        let start = Instant::now();
        let missing = lab
            .env
            .service
            .revoke_grant(&admin, GrantId::generate())
            .await;
        let read = start.elapsed();
        assert_eq!(
            missing.expect_err("unknown"),
            AuthError::NotFound { kind: "grant" }
        );
        let view = lab
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("a view");
        let read_bytes: usize = view
            .scan(GRANTS.name(), KeyRange::all(), usize::MAX, false)
            .expect("the grants")
            .iter()
            .map(|(key, versioned)| key.len() + versioned.value.len())
            .sum();

        // One row through the store: the service's index applies it.
        let start = Instant::now();
        put_grants(&lab, &[grant_row(filler.id, None)]).await;
        let apply = start.elapsed();

        // A second index over the same rows: its build and its size.
        let index = Arc::new(AuthIndex::new());
        let start = Instant::now();
        lab.env
            .store
            .register_index(index.clone())
            .expect("the index builds");
        let build = start.elapsed();
        let memory = index.image().memory_bytes();
        println!(
            "grants {rows}: full read {read:?} ({read_bytes} bytes of rows), one apply \
             {apply:?}, index build {build:?}, index image {memory} bytes"
        );
    }
}

// ---------------------------------------------------------------------------------------
// A grant is in force only while its holder is an enabled account
// ---------------------------------------------------------------------------------------

/// A holder whose account record cannot be read fails the request: no removal takes the
/// unread account for one that is gone, so none deletes its grants.
#[tokio::test]
async fn a_holder_whose_record_cannot_be_read_fails_a_removal_that_deletes_nothing() {
    let lab = Lab::new().await;
    let dana = lab.user("dana", None, &[]).await;
    let erin = lab.user("erin", None, &[]).await;
    let held = lab
        .grant(dana.id, RoleName::Viewer, prefix(P2, true), false)
        .await;
    let other = lab
        .grant(erin.id, RoleName::Viewer, prefix(P3, true), false)
        .await;
    let mut garbage = WriteBatch::new(Principal::system(SystemComponent::Auth), lab.env.now());
    garbage.put(
        USERS.name().clone(),
        USERS.key(&dana.id),
        bytes::Bytes::from_static(b"\xff not a record"),
    );
    lab.env.store.propose(garbage).await.expect("the row");
    let before = stored_keys(&lab).await;
    assert!(before.contains(&held.id));

    let admin = lab.admin().await;
    let revoked = lab.env.service.revoke_grant(&admin, other.id).await;
    assert!(
        matches!(revoked, Err(AuthError::Store(StoreError::Codec(_)))),
        "{revoked:?}"
    );
    let listed = lab.env.service.list_grants(&admin, None).await;
    assert!(
        matches!(listed, Err(AuthError::Store(StoreError::Codec(_)))),
        "{listed:?}"
    );
    assert_eq!(stored_keys(&lab).await, before, "nothing deleted");
}

/// A grant whose holder has no account record is in force nowhere, nor is a grant under it;
/// the next removal deletes both and names them with their cause.
#[tokio::test]
async fn a_grant_of_a_holder_with_no_record_is_in_force_nowhere_and_goes_with_a_removal() {
    let lab = Lab::new().await;
    let erin = lab.user("erin", None, &[]).await;
    let gone = UserId::generate();
    let top = GrantRecord {
        delegable: true,
        ..grant_row(gone, None)
    };
    let under = grant_row(erin.id, Some(top.id));
    put_grants(&lab, &[top.clone(), under.clone()]).await;
    let admin = lab.admin().await;
    assert_eq!(lab.list(&admin, None).await, BTreeSet::new());
    assert_eq!(
        lab.code(&person(erin.id, AuthStrength::Pin), Action::Read, HOST_P2),
        "auth.forbidden"
    );

    let other = lab
        .grant(erin.id, RoleName::Viewer, prefix(P3, true), false)
        .await;
    lab.env
        .service
        .revoke_grant(&admin, other.id)
        .await
        .expect("a revoke");
    assert_eq!(stored_keys(&lab).await, BTreeSet::new());
    let record = lab.audit("auth.grant.revoke").await;
    let dead = &record.last().expect("the record").draft.details.context["dead_rows"];
    for row in [top.id, under.id] {
        assert!(dead.contains(&format!("{row}:holder:{gone}")), "{dead}");
    }
}

/// A grant to a disabled account is refused like one to the break-glass account, and
/// nothing is written; a create that read the subject enabled and commits after its disable
/// is a conflict.
#[tokio::test]
async fn a_grant_to_a_disabled_account_is_refused_also_when_the_disable_commits_first() {
    let lab = Lab::gated().await;
    let dana = lab.user("dana", None, &[]).await;
    lab.disable(dana.id, true).await.expect("disable");
    let before = stored_keys(&lab).await;
    let refused = lab
        .try_grant(
            &lab.admin().await,
            dana.id,
            RoleName::Viewer,
            prefix(P2, true),
            false,
        )
        .await
        .expect_err("a disabled subject");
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
    assert_eq!(stored_keys(&lab).await, before, "nothing written");

    let erin = lab.user("erin", None, &[]).await;
    lab.env
        .store
        .hold(creates_grant(move |row| row.subject == erin.id));
    let admin = lab.admin().await;
    let (created, disabled) = tokio::join!(
        lab.try_grant(&admin, erin.id, RoleName::Viewer, prefix(P2, true), false),
        async {
            lab.env.store.held().await;
            let disabled = lab.disable(erin.id, true).await;
            lab.env.store.release();
            disabled
        }
    );
    disabled.expect("the disable commits first");
    assert_eq!(code_of(created), "auth.conflict");
    assert_eq!(stored_keys(&lab).await, before, "nothing written");
}

/// An account enabled, and given a grant, between the hourly sweep's read and its page keeps
/// every grant: the page expects the account's record as the sweep read it, and is refused.
/// The enable here writes the record without the deletes an enable makes first (as a restore
/// writes it), so the row the sweep read as not in force is in force when its page arrives.
#[tokio::test]
async fn an_account_enabled_between_the_hourly_sweeps_read_and_its_page_keeps_its_grants() {
    let lab = Lab::gated().await;
    let dana = lab.user("dana", None, &[]).await;
    lab.disable(dana.id, true).await.expect("disable");
    lab.env
        .service
        .resume_account_ends(lab.env.now())
        .await
        .expect("the hourly sweep finishes the disable");
    // A grant an older release gave the account while it was disabled.
    let old = grant_row(dana.id, None);
    put_grants(&lab, std::slice::from_ref(&old)).await;
    lab.env.store.hold(deletes_grant(old.id));
    let (swept, given) = tokio::join!(lab.env.service.resume_account_ends(lab.env.now()), async {
        lab.env.store.held().await;
        let view = lab
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("a view");
        let (mut record, _) = view
            .get_typed(&USERS, &dana.id)
            .expect("the read")
            .expect("the account");
        record.disabled = false;
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), lab.env.now());
        batch.put_typed(&USERS, &dana.id, &record).expect("encode");
        lab.env.store.propose(batch).await.expect("the enable");
        let given = lab
            .grant(dana.id, RoleName::Viewer, prefix(P3, true), false)
            .await;
        lab.env.store.release();
        given
    });
    swept.expect("the hourly sweep logs the refused page and goes on");
    let both = BTreeSet::from([old.id, given.id]);
    assert_eq!(stored_keys(&lab).await, both, "nothing deleted");
    assert_eq!(lab.list(&lab.admin().await, Some(dana.id)).await, both);
    assert_eq!(
        lab.code(&person(dana.id, AuthStrength::Pin), Action::Read, HOST_P2),
        "ok",
        "the grant the sweep read is in force"
    );
}
