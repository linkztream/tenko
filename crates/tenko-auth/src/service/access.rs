//! Scoped access: grants and their delegation (IAM-01), service accounts and their scoped
//! tokens (IAM-10), and the MFA policy per role (IAM-06). `docs/access.md` describes the
//! behavior; ADR 0015 the decisions.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    time::Duration,
};

use tenko_core::{
    Action, Anchors, ApiTokenId, AuthStrength, ObjectKind, ObjectRef, Principal, RequestCtx,
    Revision, ScopeRule, SystemComponent, Timestamp, UserId, audit::AuditDraft,
};
use tenko_store::{KeyRange, ReadView, ReadViewExt, WriteBatch};

use super::{
    AuthService, LIST_LIMIT, actions,
    admin::{display_name, valid_roles, valid_user_name},
    types::{
        AccountTokens, CreatedToken, GrantCreate, GrantView, GrantsRevoked, RolePolicyUpdate,
        RolePolicyView, SecretString, ServiceAccountCreate, SubjectSummary, TokenInfo,
        TokenRequest, UnboundTokens, UserInfo,
    },
};
use crate::{
    error::AuthError,
    grants::{
        Standing, describe, grantable_role, grantable_rule, rule_exists, rule_object, rule_within,
        standing,
    },
    model::{
        GRANTS, GrantId, GrantRecord, ROLE_POLICIES, RolePolicy, SCOPED_TOKENS, ScopedTokenRecord,
        TokenGrant, TokenScope, USER_NAMES, USER_SCOPED_TOKENS, USERS, UserKind, UserRecord,
    },
    roles::{RoleName, default_policy, satisfies},
};

/// The holder or owner summary of a user record.
fn subject_summary(user: &UserRecord) -> SubjectSummary {
    SubjectSummary {
        id: user.id,
        name: user.name.clone(),
        display_name: user.display_name.clone(),
        kind: user.kind,
    }
}

/// The listing of a scoped token.
pub(super) fn scoped_token_info(record: &ScopedTokenRecord) -> TokenInfo {
    TokenInfo {
        id: record.id,
        name: record.name.clone(),
        prefix: record.prefix.clone(),
        created_at: record.created_at,
        expires_at: record.expires_at,
        last_used_at: record.last_used_at,
        scoped: true,
        grants: record.grants.clone(),
        scopes: record.scopes.clone(),
        renewable: record.renewal.is_some(),
        renewed_at: record
            .renewal
            .as_ref()
            .filter(|renewal| renewal.family != record.id)
            .map(|_| record.created_at),
        source_prefixes: record.source_prefixes.clone(),
        revoked: record.renewal.as_ref().and_then(|renewal| renewal.revoked),
        lineage: record.lineage,
    }
}

/// Whether `settings` require a token of `owner` with `scopes` to be bound to a certificate
/// lineage (TGL-47, ADR 0035 decision 10): every token of a service account while the
/// requirement is on, except mirror tokens (ADR 0033): the exporter runs as a scheduled
/// script on a domain controller, which has no enrollment path for a client certificate, so
/// the binding does not apply to it; the mirror's source prefixes (IAM-21) are the control in
/// its place. The one place of the rule: the creation of a token, the removal when the
/// requirement is turned on and every presentation of a token ask it.
pub(super) fn binding_required(
    owner: &UserRecord,
    scopes: &[TokenScope],
    settings: &crate::settings::SecuritySettings,
) -> bool {
    settings.integrations().require_binding
        && owner.is_service()
        && !scopes.iter().any(|scope| scope.mirror().is_some())
}

/// Stages the removal of every scoped token that `settings` require to be bound
/// ([`binding_required`]) and is not, with its family, when TGL-47 starts to require
/// binding, and one `auth.token.revoke` audit record per token; returns what it staged by
/// account. A dry run calls it on a batch it throws away, so the count it shows is the count
/// a change removes. Loosening the requirement again brings none of them back. A token that
/// escapes the scan (created on a controller that had not seen the change yet) is refused at
/// its next use all the same.
///
/// # Errors
///
/// A store or codec error.
pub(super) fn stage_unbound_removal(
    view: &dyn ReadView,
    batch: &mut WriteBatch,
    ctx: &RequestCtx,
    settings: &crate::settings::SecuritySettings,
) -> Result<UnboundTokens, AuthError> {
    let mut families = BTreeSet::new();
    let mut accounts: BTreeMap<UserId, AccountTokens> = BTreeMap::new();
    for (key, record, _) in view.scan_typed(&SCOPED_TOKENS, KeyRange::all(), usize::MAX, false)? {
        // A family's retired members go with its live one; a family counts once.
        if record.lineage.is_some()
            || record.retired()
            || record
                .renewal
                .as_ref()
                .is_some_and(|renewal| !families.insert(renewal.family))
        {
            continue;
        }
        let Some((owner, _)) = view
            .get_typed(&USERS, &record.owner)?
            .filter(|(user, _)| binding_required(user, &record.scopes, settings))
        else {
            continue;
        };
        AuthService::stage_token_removal(view, batch, record.owner, record.id, key)?;
        batch.audit(
            AuthService::audit(
                actions::TOKEN_REVOKE,
                vec![ObjectRef::from(record.owner), ObjectRef::from(record.id)],
                ctx,
            )
            .with_context(
                "reason",
                "TGL-47 requires certificate-bound service-account tokens",
            ),
        );
        accounts
            .entry(record.owner)
            .or_insert_with(|| AccountTokens {
                account: owner.id,
                name: owner.name.clone(),
                tokens: 0,
            })
            .tokens += 1;
    }
    let accounts: Vec<AccountTokens> = accounts.into_values().collect();
    Ok(UnboundTokens {
        count: accounts.iter().map(|account| account.tokens).sum(),
        accounts,
    })
}

/// The lineage a new scoped token of `owner` binds to (ADR 0035, IAM-23): one of the
/// service account's own lineages with a certificate in use or waiting to be, else none;
/// a service-account token without one is refused where TGL-47 requires binding.
fn token_lineage(
    view: &dyn ReadView,
    owner: &UserRecord,
    request: &TokenRequest,
    scopes: &[TokenScope],
    settings: &crate::settings::SecuritySettings,
) -> Result<Option<uuid::Uuid>, AuthError> {
    use crate::client_cert::model::{CLIENT_CERTS, CertState};
    let Some(lineage) = request.lineage else {
        if binding_required(owner, scopes, settings) {
            return Err(AuthError::invalid(
                "lineage",
                "this profile binds every service-account token to a certificate of the account (TGL-47)",
            ));
        }
        return Ok(None);
    };
    let active = owner.is_service()
        && view
            .scan_typed(&CLIENT_CERTS, KeyRange::all(), usize::MAX, false)?
            .into_iter()
            .any(|(_, cert, _)| {
                cert.lineage == lineage
                    && cert.account == owner.id
                    && matches!(cert.state, CertState::Current | CertState::Pending)
            });
    if !active {
        return Err(AuthError::invalid(
            "lineage",
            "no certificate of this service account in use has this lineage",
        ));
    }
    Ok(Some(lineage))
}

/// One complete read of the grant table, every row judged by [`standing`]: the service
/// decides with the rows in force, as the index does, and a removal deletes the rest.
struct GrantRead {
    /// The rows (key, record), in key order.
    rows: Vec<(GrantId, GrantRecord)>,
    /// The revision of each row.
    revisions: Vec<Revision>,
    /// The standing of each row.
    standing: Vec<Standing>,
    /// The row stored under a key.
    by_key: HashMap<GrantId, usize>,
}

impl GrantRead {
    /// Reads every grant row through `view`, to the end, and the record of each holder by
    /// a point read in the same view. A read or decode error fails the read: a removal
    /// deletes what it judges not in force, so a holder is never taken for absent.
    fn of(view: &dyn ReadView) -> Result<Self, AuthError> {
        let mut rows = Vec::new();
        let mut revisions = Vec::new();
        for (key, record, revision) in
            view.scan_typed(&GRANTS, KeyRange::all(), usize::MAX, false)?
        {
            rows.push((key, record));
            revisions.push(revision);
        }
        let mut enabled = HashSet::new();
        let mut read = HashSet::new();
        for (_, record) in &rows {
            if read.insert(record.subject)
                && view
                    .get_typed(&USERS, &record.subject)?
                    .is_some_and(|(user, _)| !user.disabled)
            {
                enabled.insert(record.subject);
            }
        }
        Ok(Self::judged(rows, revisions, &enabled))
    }

    fn judged(
        rows: Vec<(GrantId, GrantRecord)>,
        revisions: Vec<Revision>,
        enabled: &HashSet<UserId>,
    ) -> Self {
        let (standing, by_key) = standing(&rows, |id| enabled.contains(&id));
        Self {
            rows,
            revisions,
            standing,
            by_key,
        }
    }

    fn record(&self, at: usize) -> &GrantRecord {
        &self.rows[at].1
    }

    fn key(&self, at: usize) -> GrantId {
        self.rows[at].0
    }

    fn is_in_force(&self, at: usize) -> bool {
        self.standing[at] == Standing::InForce
    }

    /// The rows in force, by index.
    fn in_force(&self) -> impl Iterator<Item = (usize, &GrantRecord)> {
        (0..self.rows.len())
            .filter(|at| self.is_in_force(*at))
            .map(|at| (at, self.record(at)))
    }

    /// The row in force with the id `id`.
    fn find(&self, id: GrantId) -> Option<usize> {
        self.by_key
            .get(&id)
            .copied()
            .filter(|at| self.is_in_force(*at))
    }

    /// Every row in force issued under one of `roots`, directly or through delegated grants,
    /// in issue order, without the roots. The child map is built once.
    fn descendants(&self, roots: &[usize]) -> Vec<usize> {
        let mut children: HashMap<GrantId, Vec<usize>> = HashMap::new();
        for (at, grant) in self.in_force() {
            if let Some(parent) = grant.parent {
                children.entry(parent).or_default().push(at);
            }
        }
        let mut seen: BTreeSet<usize> = roots.iter().copied().collect();
        let mut out = Vec::new();
        let mut queue: Vec<usize> = roots.to_vec();
        while let Some(next) = queue.pop() {
            for child in children.get(&self.key(next)).into_iter().flatten() {
                if seen.insert(*child) {
                    out.push(*child);
                    queue.push(*child);
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// The row in force at `at` and every ancestor of it: all in force, so the walk ends.
    fn chain(&self, at: usize) -> Vec<usize> {
        let mut out = vec![at];
        let mut next = self.record(at).parent;
        while let Some(parent) = next {
            let Some(&up) = self.by_key.get(&parent) else {
                break;
            };
            out.push(up);
            next = self.record(up).parent;
        }
        out
    }

    /// The rows not in force, in key order.
    fn dead(&self) -> Vec<usize> {
        (0..self.rows.len())
            .filter(|at| !self.is_in_force(*at))
            .collect()
    }
}

/// Which removal an audit record is of: the keys its context uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// A revoke: the ended grants under `revoked`.
    Revoke,
    /// A disable, delete or mirror deletion of an account: the complete count under
    /// `grants_revoked`, the ended grants under `revoked_grants`.
    Account,
}

/// Most bytes of names in one removal's record: an exported line stays under the offline
/// verifier's 4 MiB.
const MAX_NAME_BYTES: usize = 1024 * 1024;

/// What the CBOR of the record adds around the names: the keys and the string headers.
const RECORD_SLACK: usize = 128;

/// The audit context of a removal, the one place that builds it: `draft` with the `named`
/// ended grants, the count `ended` when not every ended grant is named (`ended_count`,
/// `unnamed_count`), the count of the subjects it does not name (`unnamed_subjects`), and
/// apart from them (`dead_rows`) each row not in force that it deleted, as `key:cause`, the
/// cause being the first absent ancestor, `cycle`, `misplaced` or `holder:<account>`.
fn removal_record(
    draft: AuditDraft,
    form: Form,
    named: &[GrantId],
    ended: usize,
    unnamed_subjects: usize,
    dead: &[(GrantId, Standing)],
) -> AuditDraft {
    let joined = || {
        named
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut draft = match form {
        Form::Revoke => draft.with_context("revoked", joined()),
        Form::Account if ended == 0 => draft,
        Form::Account => draft
            .with_context("grants_revoked", ended.to_string())
            .with_context("revoked_grants", joined()),
    };
    if named.len() < ended {
        draft = draft
            .with_context("ended_count", ended.to_string())
            .with_context("unnamed_count", (ended - named.len()).to_string());
    }
    if unnamed_subjects > 0 {
        draft = draft.with_context("unnamed_subjects", unnamed_subjects.to_string());
    }
    if !dead.is_empty() {
        draft = draft.with_context(
            "dead_rows",
            dead.iter()
                .map(|(key, cause)| dead_name(*key, *cause))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    draft
}

/// `key:cause` of a row not in force.
fn dead_name(key: GrantId, cause: Standing) -> String {
    match cause {
        Standing::Absent(ancestor) => format!("{key}:{ancestor}"),
        Standing::Cycle => format!("{key}:cycle"),
        Standing::Holder(holder) => format!("{key}:holder:{holder}"),
        Standing::Misplaced | Standing::InForce => format!("{key}:misplaced"),
    }
}

/// The bytes a grant's name and its separator add to a record.
fn name_bytes(id: GrantId) -> usize {
    id.to_string().len() + 1
}

/// The bytes one subject adds to a record's objects: an id of fixed length.
fn subject_bytes() -> Result<usize, AuthError> {
    let any = ObjectRef::from(UserId::from_uuid(uuid::Uuid::nil()));
    Ok(tenko_core::codec::to_cbor(&any)?.len())
}

/// The subjects a revoke's record names as objects: those of its top rows (in its draft)
/// and of the rows it names; it counts the others (`unnamed`). An account's removal names
/// none: its record's object is the account.
struct Subjects {
    named: BTreeSet<UserId>,
    /// The subjects named after the draft, in the order they were named.
    fresh: Vec<UserId>,
    unnamed: usize,
    /// The bytes one subject adds to the record.
    bytes: usize,
}

impl Subjects {
    fn of(read: &GrantRead, form: Form, tops: &[usize], rest: &[usize]) -> Result<Self, AuthError> {
        let subject = |at: &usize| read.record(*at).subject;
        let mut out = Self {
            named: BTreeSet::new(),
            fresh: Vec::new(),
            unnamed: 0,
            bytes: subject_bytes()?,
        };
        if form == Form::Revoke {
            out.named.extend(tops.iter().map(subject));
            let every: BTreeSet<UserId> = tops.iter().chain(rest).map(subject).collect();
            out.unnamed = every.len() - out.named.len();
        }
        Ok(out)
    }

    /// The bytes naming `subject` adds to the batch.
    fn cost(&self, subject: UserId) -> usize {
        if self.unnamed > 0 && !self.named.contains(&subject) {
            self.bytes
        } else {
            0
        }
    }

    fn name(&mut self, subject: UserId) {
        if self.unnamed > 0 && self.named.insert(subject) {
            self.fresh.push(subject);
            self.unnamed -= 1;
        }
    }
}

/// The bytes one delete of the row stored under `key` adds to a batch.
fn delete_bytes(key: &GrantId) -> usize {
    GRANTS.name().as_str().len() + GRANTS.key(key).len()
}

/// Composes a removal into `batch` from three lists of rows of `read`, measured with
/// `payload_size()` against `limit` (the store's `max_batch_bytes`, B), in this order:
/// (a) what `batch` holds already, the deletes of every top row and the record with its
/// counts: past B the removal is refused with `BatchTooLarge`; (b) the names of every ended
/// row when they fit in 1 MiB and what (a) leaves, else the top rows' first and then only
/// the rows (c) deletes; (c) the deletes of `descendants`, then of `dead` rows, within
/// min(B/2, what is left), none without its name when not every ended row is named. A row
/// left out is not in force (its chain lost a top row) and goes with a later removal,
/// which names it. Deletes go by key. A revoke's record names, as objects, the subjects of
/// its top row (in `draft`) and of the rows it names, each charged to the 1 MiB of names
/// and to the batch where it is named; it counts the others. Returns the ended rows, top rows first.
fn compose_removal(
    read: &GrantRead,
    batch: &mut WriteBatch,
    limit: usize,
    lists: [&[usize]; 3],
    mut draft: AuditDraft,
    form: Form,
) -> Result<Vec<GrantId>, AuthError> {
    let [tops, descendants, dead] = lists;
    let ended: Vec<GrantId> = tops
        .iter()
        .chain(descendants)
        .map(|at| read.key(*at))
        .collect();
    let subject = |at: &usize| read.record(*at).subject;
    let mut subjects = Subjects::of(read, form, tops, descendants)?;
    let fixed = batch.mutations.len();
    for at in tops {
        batch.delete_typed(&GRANTS, &read.key(*at));
    }
    // (a), with the counts of a record that names nothing.
    batch.audit.push(removal_record(
        draft.clone(),
        form,
        &[],
        ended.len(),
        subjects.unnamed,
        &[],
    ));
    let base = batch.payload_size() + RECORD_SLACK;
    batch.audit.pop();
    if base > limit {
        batch.mutations.truncate(fixed);
        return Err(AuthError::Store(tenko_store::StoreError::BatchTooLarge {
            size: base,
            limit,
        }));
    }
    let mut left = limit - base;
    // (b): a subject the names add costs from the names' bound and the batch.
    let mut name_room = MAX_NAME_BYTES.min(left);
    let every: usize = ended.iter().map(|id| name_bytes(*id)).sum();
    let all_subjects = subjects.unnamed * subjects.bytes;
    let all_named = every + all_subjects <= name_room;
    let mut named: Vec<GrantId> = Vec::new();
    if all_named {
        named.clone_from(&ended);
        name_room -= every + all_subjects;
        left -= every + all_subjects;
        for at in descendants {
            subjects.name(subject(at));
        }
    } else {
        for id in &ended[..tops.len()] {
            let cost = name_bytes(*id);
            if cost > name_room {
                break;
            }
            name_room -= cost;
            left -= cost;
            named.push(*id);
        }
    }
    // (c): a name costs from both the names' bound and the batch.
    let mut room = (limit / 2).min(left);
    let mut take = |delete: usize, name: usize, names: &mut usize| {
        if delete + name > room || name > *names {
            return false;
        }
        room -= delete + name;
        *names -= name;
        true
    };
    for at in descendants {
        let key = read.key(*at);
        let name = if all_named { 0 } else { name_bytes(key) };
        let name = name + subjects.cost(subject(at));
        if !take(delete_bytes(&key), name, &mut name_room) {
            break;
        }
        batch.delete_typed(&GRANTS, &key);
        if !all_named {
            named.push(key);
        }
        subjects.name(subject(at));
    }
    let mut deleted = Vec::new();
    for at in dead {
        let key = read.key(*at);
        let cause = read.standing[*at];
        let name = dead_name(key, cause).len() + 1;
        if !take(delete_bytes(&key), name, &mut name_room) {
            break;
        }
        batch.delete_typed(&GRANTS, &key);
        deleted.push((key, cause));
    }
    let fresh = subjects.fresh.into_iter().map(ObjectRef::from);
    draft.objects.extend(fresh);
    batch.audit.push(removal_record(
        draft,
        form,
        &named,
        ended.len(),
        subjects.unnamed,
        &deleted,
    ));
    Ok(ended)
}

impl AuthService {
    /// The rows not in force that a removal deletes with it: none below the disk's margin,
    /// where the store lets a batch through only with a record of at most 1 KiB. They are not
    /// in force either way and go with a removal once there is room.
    fn dead_rows(&self, read: &GrantRead) -> Vec<usize> {
        if *self.store.pressure().borrow() == tenko_store::Pressure::Normal {
            read.dead()
        } else {
            Vec::new()
        }
    }

    /// The anchors of the object a rule names, through `view`.
    fn rule_anchors(&self, view: &dyn ReadView, rule: &ScopeRule) -> Option<Anchors> {
        self.scope.anchors_in(view, &rule_object(rule))
    }

    /// Checks that a rule can be granted and names an existing VRF, site or prefix.
    fn validate_rule(&self, view: &dyn ReadView, rule: &ScopeRule) -> Result<(), AuthError> {
        if !grantable_rule(rule) {
            return Err(AuthError::GrantInvalidScope(
                "a grant covers a VRF, a site or a prefix".into(),
            ));
        }
        if !self.scope.is_wired() {
            return Err(AuthError::ScopeUnavailable);
        }
        let exists = self
            .rule_anchors(view, rule)
            .is_some_and(|anchors| rule_exists(rule, &anchors));
        if exists {
            Ok(())
        } else {
            Err(AuthError::GrantInvalidScope(
                format!("{} does not exist", describe(rule)).into(),
            ))
        }
    }

    /// Whether `inner` lies inside `outer`, with anchors read through `view`.
    fn within(&self, view: &dyn ReadView, inner: &ScopeRule, outer: &ScopeRule) -> bool {
        rule_within(inner, outer, &|object: &ObjectRef| {
            self.scope.anchors_in(view, object)
        })
    }

    fn grant_view(view: &dyn ReadView, grant: &GrantRecord) -> Result<GrantView, AuthError> {
        let subject = view.get_typed(&USERS, &grant.subject)?.map_or_else(
            || SubjectSummary {
                id: grant.subject,
                name: String::new(),
                display_name: String::new(),
                kind: UserKind::Person,
            },
            |(user, _)| subject_summary(&user),
        );
        Ok(GrantView {
            id: grant.id,
            subject,
            role: grant.role,
            scope: grant.scope.clone(),
            delegable: grant.delegable,
            granted_by: grant.granted_by,
            granted_at: grant.granted_at,
            parent: grant.parent,
        })
    }

    /// Whether the caller administers users (and so every grant).
    fn administers_users(&self, ctx: &RequestCtx) -> bool {
        self.authorized(
            ctx,
            Action::Administer,
            ObjectRef::singleton(ObjectKind::User),
        )
        .is_ok()
    }

    /// The interactive caller of a delegation: a session that meets its account's
    /// requirement. Tokens never create or revoke grants.
    fn delegating_user(&self, ctx: &RequestCtx) -> Result<UserId, AuthError> {
        let (id, _, strength) = Self::session_principal(ctx).map_err(|_| {
            AuthError::Denied(tenko_core::Denied {
                action: Action::Administer,
                object: ObjectRef::singleton(ObjectKind::User),
                reason: tenko_core::DenyReason::MissingPermission,
            })
        })?;
        let required = self.index.image().required_strength(id, Action::Update);
        if satisfies(strength, required) {
            Ok(id)
        } else {
            Err(AuthError::StepUpRequired {
                required: required.as_str(),
            })
        }
    }

    /// `GET /access/grants`: every grant for an administrator, or the caller's own grants
    /// and the grants issued under them; `subject` narrows the list to one holder.
    ///
    /// # Errors
    ///
    /// [`AuthError::Unauthenticated`] without a user, or a store error.
    pub async fn list_grants(
        &self,
        ctx: &RequestCtx,
        subject: Option<UserId>,
    ) -> Result<Vec<GrantView>, AuthError> {
        // A scoped token reads its owner's grants only with a grant that reads users.
        let caller = self.own_account(ctx).await?;
        let view = self.view().await?;
        let read = GrantRead::of(view.as_ref())?;
        let everything = self
            .authorized(ctx, Action::Read, ObjectRef::singleton(ObjectKind::User))
            .is_ok();
        let visible: Vec<usize> = if everything {
            read.in_force().map(|(at, _)| at).collect()
        } else {
            let own: Vec<usize> = read
                .in_force()
                .filter(|(_, grant)| grant.subject == caller)
                .map(|(at, _)| at)
                .collect();
            let below = read.descendants(&own);
            own.into_iter().chain(below).collect()
        };
        let mut out = Vec::new();
        for grant in visible.into_iter().map(|at| read.record(at)) {
            if subject.is_none_or(|subject| grant.subject == subject) {
                out.push(Self::grant_view(view.as_ref(), grant)?);
            }
        }
        out.sort_by(|a, b| {
            a.subject
                .name
                .to_lowercase()
                .cmp(&b.subject.name.to_lowercase())
                .then(a.granted_at.cmp(&b.granted_at))
                .then(a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// `POST /access/grants` (IAM-01): an administrator grants any scope; the holder of a
    /// delegable grant grants a role no higher over a scope inside it, and the new grant
    /// ends with that one.
    ///
    /// # Errors
    ///
    /// [`AuthError::GrantInvalidRole`], [`AuthError::GrantInvalidScope`],
    /// [`AuthError::GrantDuplicate`], [`AuthError::GrantExceedsOwn`] for a delegation
    /// beyond the caller's grants, [`AuthError::NotFound`] for an unknown subject,
    /// [`AuthError::ScopeUnavailable`] without IPAM.
    pub async fn create_grant(
        &self,
        ctx: &RequestCtx,
        request: &GrantCreate,
    ) -> Result<GrantView, AuthError> {
        let admin = self.administers_users(ctx);
        let caller = if admin {
            ctx.principal.user()
        } else {
            Some(self.delegating_user(ctx)?)
        };
        if !grantable_role(request.role) {
            return Err(AuthError::GrantInvalidRole {
                role: request.role.as_str(),
            });
        }
        let view = self.view().await?;
        let read = GrantRead::of(view.as_ref())?;
        // A caller who may not delegate this role over this scope is refused before anything
        // is said about the subject, the scope or the grants the subject holds.
        let delegating = if admin {
            None
        } else {
            let caller = caller.ok_or(AuthError::Unauthenticated)?;
            if !self.scope.is_wired() {
                return Err(AuthError::ScopeUnavailable);
            }
            let found = read.in_force().find(|(_, grant)| {
                grant.subject == caller
                    && grant.delegable
                    && grant.role.covers(request.role)
                    && self.within(view.as_ref(), &request.scope, &grant.scope)
            });
            let Some((at, _)) = found else {
                self.record_refusal(ctx, actions::GRANT_CREATE, request.subject, &request.scope)
                    .await;
                return Err(AuthError::GrantExceedsOwn);
            };
            Some(at)
        };
        let (subject, subject_revision) = Self::load_user(view.as_ref(), request.subject)?;
        if subject.break_glass {
            return Err(AuthError::invalid(
                "subject",
                "the break-glass account holds the admin role only",
            ));
        }
        if subject.disabled {
            return Err(AuthError::invalid(
                "subject",
                "a disabled account holds no grant",
            ));
        }
        self.validate_rule(view.as_ref(), &request.scope)?;
        if read.in_force().any(|(_, grant)| {
            grant.subject == request.subject
                && grant.role == request.role
                && grant.scope == request.scope
        }) {
            return Err(AuthError::GrantDuplicate);
        }
        let parent = delegating.map(|at| read.key(at));
        let record = GrantRecord {
            id: GrantId::generate(),
            subject: request.subject,
            role: request.role,
            scope: request.scope.clone(),
            delegable: request.delegable,
            granted_by: caller,
            granted_at: ctx.now,
            parent,
        };
        let mut batch = WriteBatch::for_request(ctx);
        if let Some(at) = delegating {
            // A concurrent removal of the delegating grant or any ancestor of it makes this
            // batch fail.
            for up in read.chain(at) {
                batch.expect_typed(&GRANTS, &read.key(up), Some(read.revisions[up]));
            }
        }
        // A disable of the subject that commits first makes this batch fail.
        batch.expect_typed(&USERS, &request.subject, Some(subject_revision));
        batch.expect_typed(&GRANTS, &record.id, None);
        batch.put_typed(&GRANTS, &record.id, &record)?;
        let mut draft = Self::audit(
            actions::GRANT_CREATE,
            vec![ObjectRef::from(request.subject)],
            ctx,
        )
        .with_context("grant", record.id.to_string())
        .with_context("role", record.role.as_str())
        .with_context("scope", describe(&record.scope))
        .with_context("delegable", record.delegable.to_string());
        if let Some(parent) = parent {
            draft = draft.with_context("parent", parent.to_string());
        }
        batch.audit(draft);
        self.commit(batch).await?;
        Self::grant_view(view.as_ref(), &record)
    }

    /// Records a refused grant change in the audit log (NEVER-02).
    async fn record_refusal(
        &self,
        ctx: &RequestCtx,
        action: tenko_core::audit::AuditAction,
        subject: UserId,
        scope: &ScopeRule,
    ) {
        let mut batch = WriteBatch::new(ctx.principal.clone(), ctx.now);
        batch.request = Some(ctx.request);
        batch.audit(
            AuditDraft::failed(
                action,
                vec![ObjectRef::from(subject)],
                &AuthError::GrantExceedsOwn,
            )
            .with_source_ip(ctx.source_ip)
            .with_context("scope", describe(scope)),
        );
        // Like any refused action: below the store's margin it is logged, not stored.
        if let Err(error) = self.store.propose(batch).await {
            tracing::warn!(%error, "could not record a refused action");
        }
    }

    /// `DELETE /access/grants/{id}`: ends a grant in force and every grant issued under it
    /// at its commit. An administrator revokes any grant; a holder revokes its own grants
    /// and the grants issued under them.
    ///
    /// # Errors
    ///
    /// [`AuthError::NotFound`] for a grant the caller does not see.
    pub async fn revoke_grant(
        &self,
        ctx: &RequestCtx,
        id: GrantId,
    ) -> Result<GrantsRevoked, AuthError> {
        let admin = self.administers_users(ctx);
        let caller = if admin {
            ctx.principal.user()
        } else {
            Some(self.delegating_user(ctx)?)
        };
        let view = self.view().await?;
        let read = GrantRead::of(view.as_ref())?;
        let target = read.find(id).ok_or(AuthError::NotFound { kind: "grant" })?;
        if !admin {
            let caller = caller.ok_or(AuthError::Unauthenticated)?;
            let own: Vec<usize> = read
                .in_force()
                .filter(|(_, grant)| grant.subject == caller)
                .map(|(at, _)| at)
                .collect();
            if !own.contains(&target) && !read.descendants(&own).contains(&target) {
                return Err(AuthError::NotFound { kind: "grant" });
            }
        }
        let tops = [target];
        let descendants = read.descendants(&tops);
        let dead = self.dead_rows(&read);
        let draft = Self::audit(
            actions::GRANT_REVOKE,
            vec![ObjectRef::from(read.record(target).subject)],
            ctx,
        )
        .with_context("grant", id.to_string())
        .with_context("scope", describe(&read.record(target).scope));
        let mut batch = WriteBatch::for_request(ctx);
        let revoked = compose_removal(
            &read,
            &mut batch,
            self.store.max_batch_bytes(),
            [&tops, &descendants, &dead],
            draft,
            Form::Revoke,
        )?;
        self.commit(batch).await?;
        Ok(GrantsRevoked { revoked })
    }

    /// `GET /access/subjects`: the people and service accounts a grant can name, for an
    /// administrator or the holder of a delegable grant.
    ///
    /// # Errors
    ///
    /// [`AuthError::Denied`] for anybody else.
    pub async fn grant_subjects(&self, ctx: &RequestCtx) -> Result<Vec<SubjectSummary>, AuthError> {
        // A scoped token lists the people only with a grant that reads users, whatever
        // its owner may delegate.
        if self.is_scoped_token(&ctx.principal) {
            self.authorize(ctx, Action::Read, ObjectRef::singleton(ObjectKind::User))
                .await?;
        }
        let reads_users = self
            .authorized(ctx, Action::Read, ObjectRef::singleton(ObjectKind::User))
            .is_ok();
        if !reads_users {
            let caller = ctx.principal.user().ok_or(AuthError::Unauthenticated)?;
            let delegates = self
                .index
                .image()
                .grants_of(caller)
                .iter()
                .any(|grant| grant.delegable);
            if !delegates {
                self.authorize(ctx, Action::Read, ObjectRef::singleton(ObjectKind::User))
                    .await?;
            }
        }
        let view = self.view().await?;
        let mut out: Vec<SubjectSummary> = view
            .scan_typed(&USERS, KeyRange::all(), LIST_LIMIT, false)?
            .into_iter()
            .filter(|(_, user, _)| !user.break_glass && !user.disabled)
            .map(|(_, user, _)| subject_summary(&user))
            .collect();
        out.sort_by_key(|subject| subject.name.to_lowercase());
        Ok(out)
    }

    /// `GET /access/service-accounts` (IAM-10).
    ///
    /// # Errors
    ///
    /// [`AuthError::Denied`] without the read permission on users.
    pub async fn list_service_accounts(
        &self,
        ctx: &RequestCtx,
    ) -> Result<Vec<UserInfo>, AuthError> {
        Ok(self
            .list_users(ctx)
            .await?
            .into_iter()
            .filter(|user| user.kind == UserKind::Service)
            .collect())
    }

    /// `POST /access/service-accounts` (IAM-10): an account without password, passkey or
    /// session, owned by the administrator who creates it. It acts through scoped tokens.
    ///
    /// # Errors
    ///
    /// [`AuthError::Denied`], [`AuthError::UserNameTaken`], [`AuthError::Invalid`].
    pub async fn create_service_account(
        &self,
        ctx: &RequestCtx,
        request: &ServiceAccountCreate,
    ) -> Result<UserInfo, AuthError> {
        self.authorize(
            ctx,
            Action::Administer,
            ObjectRef::singleton(ObjectKind::User),
        )
        .await?;
        let name = valid_user_name(&request.name)?;
        let display = display_name(request.display_name.as_deref(), &name)?;
        let roles = valid_roles(&request.roles);
        let view = self.view().await?;
        let key = UserRecord::name_key(&name);
        if view.get_typed(&USER_NAMES, &key)?.is_some() {
            return Err(AuthError::UserNameTaken);
        }
        let account = UserRecord {
            kind: UserKind::Service,
            owner: ctx.principal.user(),
            ..UserRecord::new(name, display, roles, ctx.now)
        };
        let mut batch = WriteBatch::for_request(ctx);
        batch.expect_typed(&USER_NAMES, &key, None);
        batch.put_typed(&USER_NAMES, &key, &account.id)?;
        batch.put_typed(&USERS, &account.id, &account)?;
        batch.audit(
            Self::audit(
                actions::SERVICE_ACCOUNT_CREATE,
                vec![ObjectRef::from(account.id)],
                ctx,
            )
            .with_context("name", account.name.clone())
            .with_context(
                "roles",
                account
                    .roles
                    .iter()
                    .map(|role| role.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        );
        match self.commit(batch).await {
            Err(AuthError::Conflict) => return Err(AuthError::UserNameTaken),
            other => other?,
        };
        self.get_user(ctx, account.id).await
    }

    /// The service account `id`, after the administrator check.
    async fn service_account(
        &self,
        ctx: &RequestCtx,
        id: UserId,
    ) -> Result<(UserRecord, std::sync::Arc<dyn ReadView>), AuthError> {
        self.authorize(ctx, Action::Administer, ObjectRef::from(id))
            .await?;
        let view = self.view().await?;
        let user = view
            .get_typed(&USERS, &id)?
            .map(|(user, _)| user)
            .filter(UserRecord::is_service)
            .ok_or(AuthError::NotFound {
                kind: "service_account",
            })?;
        Ok((user, view))
    }

    /// `GET /access/service-accounts/{id}/tokens`.
    ///
    /// # Errors
    ///
    /// [`AuthError::Denied`] or [`AuthError::NotFound`].
    pub async fn list_account_tokens(
        &self,
        ctx: &RequestCtx,
        id: UserId,
    ) -> Result<Vec<TokenInfo>, AuthError> {
        let (_, view) = self.service_account(ctx, id).await?;
        Self::scoped_tokens_of(view.as_ref(), id)
    }

    /// The scoped tokens of an owner.
    pub(super) fn scoped_tokens_of(
        view: &dyn ReadView,
        owner: UserId,
    ) -> Result<Vec<TokenInfo>, AuthError> {
        let mut tokens = Vec::new();
        for (_, hash, _) in view.scan_typed(
            &USER_SCOPED_TOKENS,
            KeyRange::prefix(tenko_core::codec::encode_key(&(owner,))),
            LIST_LIMIT,
            false,
        )? {
            // A superseded token is kept for reuse detection only; a revoked family shows.
            if let Some((record, _)) = view.get_typed(&SCOPED_TOKENS, &hash)?
                && (!record.retired()
                    || record.renewal.as_ref().is_some_and(|r| r.revoked.is_some()))
            {
                tokens.push(scoped_token_info(&record));
            }
        }
        Ok(tokens)
    }

    /// `POST /access/service-accounts/{id}/tokens` (IAM-10): a scoped token of the service
    /// account, shown once. Its grants must lie inside the account's roles and grants.
    ///
    /// # Errors
    ///
    /// As [`AuthService::create_token_with`], and [`AuthError::NotFound`] for an account that is
    /// not a service account.
    pub async fn create_account_token(
        &self,
        ctx: &RequestCtx,
        id: UserId,
        request: &TokenRequest,
    ) -> Result<CreatedToken, AuthError> {
        let (account, view) = self.service_account(ctx, id).await?;
        let (creator, _, strength) = Self::session_principal(ctx)?;
        // The token outlives the session that mints it (IAM-10).
        self.require_fresh_session(ctx).await?;
        self.issue_scoped_token(ctx, view.as_ref(), &account, creator, strength, request)
            .await
    }

    /// `DELETE /access/service-accounts/{id}/tokens/{token}`: the token, with every other
    /// token of its family (IAM-20); removing a revoked family acknowledges its warning.
    ///
    /// # Errors
    ///
    /// [`AuthError::Denied`] or [`AuthError::NotFound`].
    pub async fn revoke_account_token(
        &self,
        ctx: &RequestCtx,
        id: UserId,
        token: ApiTokenId,
    ) -> Result<(), AuthError> {
        self.service_account(ctx, id).await?;
        if self.remove_scoped_token(ctx, id, token).await? {
            Ok(())
        } else {
            Err(AuthError::NotFound { kind: "token" })
        }
    }

    /// Checks the grants and scopes of a scoped token against its owner: every global
    /// grant needs a global role of the owner that covers it, every scoped grant a global
    /// role or a grant of the owner that covers its role over a scope that contains it; the
    /// special scopes need an owner who reads the system, or a service account.
    pub(super) fn validate_token_grants(
        &self,
        view: &dyn ReadView,
        owner: &UserRecord,
        request: &TokenRequest,
    ) -> Result<(Vec<TokenGrant>, Vec<TokenScope>), AuthError> {
        let mut grants: Vec<TokenGrant> = Vec::new();
        for grant in request.grants.iter().flatten() {
            let global = owner.roles.iter().any(|held| held.covers(grant.role));
            match &grant.scope {
                None => {
                    if !global {
                        return Err(AuthError::GrantExceedsOwn);
                    }
                }
                Some(rule) => {
                    if !grantable_role(grant.role) {
                        return Err(AuthError::GrantInvalidRole {
                            role: grant.role.as_str(),
                        });
                    }
                    self.validate_rule(view, rule)?;
                    let inside = global
                        || self.index.image().grants_of(owner.id).iter().any(|held| {
                            held.role.covers(grant.role) && self.within(view, rule, &held.scope)
                        });
                    if !inside {
                        return Err(AuthError::GrantExceedsOwn);
                    }
                }
            }
            if !grants.contains(grant) {
                grants.push(grant.clone());
            }
        }
        let mut scopes: Vec<TokenScope> = request.scopes.clone();
        scopes.sort();
        scopes.dedup();
        // WP14.0: the mirror scope is minted when a mirror is created, by the mirror
        // service for its own service account; no request asks for it.
        if scopes.iter().any(|scope| scope.mirror().is_some()) {
            return Err(AuthError::invalid(
                "scopes",
                "a mirror scope is minted when the mirror is created, not requested",
            ));
        }
        if !scopes.is_empty()
            && !owner.is_service()
            && !owner
                .roles
                .iter()
                .any(|role| role.allows(Action::Read, ObjectKind::System))
        {
            return Err(AuthError::GrantExceedsOwn);
        }
        if grants.is_empty() && scopes.is_empty() {
            return Err(AuthError::invalid(
                "grants",
                "a scoped token needs at least one grant or scope",
            ));
        }
        Ok((grants, scopes))
    }

    /// Creates a scoped token for `owner` (IAM-10): checked against TGL-05, the session's
    /// strength and the owner's grants; shown once. The session must meet the creator's
    /// requirement and the owner's, which the token is held to at every use.
    pub(super) async fn issue_scoped_token(
        &self,
        ctx: &RequestCtx,
        view: &dyn ReadView,
        owner: &UserRecord,
        creator: UserId,
        strength: AuthStrength,
        request: &TokenRequest,
    ) -> Result<CreatedToken, AuthError> {
        let mut batch = WriteBatch::for_request(ctx);
        let created = self.stage_scoped_token(
            ctx, view, &mut batch, owner, creator, strength, request, None,
        )?;
        self.commit(batch).await?;
        Ok(created)
    }

    /// Stages the scoped token of [`AuthService::issue_scoped_token`] into `batch`. With
    /// `minted`, the token carries that scope and no grant instead of what `request` asks
    /// for: the mirror service mints its token this way (ADR 0033), never a request.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one token, each checked here"
    )]
    pub(super) fn stage_scoped_token(
        &self,
        ctx: &RequestCtx,
        view: &dyn ReadView,
        batch: &mut WriteBatch,
        owner: &UserRecord,
        creator: UserId,
        strength: AuthStrength,
        request: &TokenRequest,
        minted: Option<TokenScope>,
    ) -> Result<CreatedToken, AuthError> {
        let image = self.index.image();
        let required = image
            .required_strength(creator, Action::Read)
            .max(image.required_strength(owner.id, Action::Read));
        if !satisfies(strength, required) {
            return Err(AuthError::StepUpRequired {
                required: required.as_str(),
            });
        }
        let name = request.name.trim();
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err(AuthError::invalid(
                "name",
                "visible characters are required",
            ));
        }
        let name: String = name.chars().take(64).collect();
        let (grants, scopes) = match minted {
            Some(scope) => (Vec::new(), vec![scope]),
            None => self.validate_token_grants(view, owner, request)?,
        };
        super::renewal::check_token_room(view, owner.id)?;
        let settings = self.settings();
        let expires_at = token_expiry(&settings, request.expires_in_days, ctx.now)?;
        let id = ApiTokenId::generate();
        let lifetime = expires_at.map(|end| end.saturating_since(ctx.now));
        let (renewal, source_prefixes) =
            super::renewal::creation_terms(owner, request, &settings, id, lifetime)?;
        let lineage = token_lineage(view, owner, request, &scopes, &settings)?;
        let mut record = ScopedTokenRecord {
            id,
            owner: owner.id,
            name,
            created_at: ctx.now,
            created_by: creator,
            expires_at,
            last_used_at: None,
            issued_with: strength,
            prefix: String::new(),
            grants,
            scopes,
            generation: owner.tokens_generation,
            renewal: renewal.as_ref().map(|(renewal, _)| renewal.clone()),
            source_prefixes,
            expiry_noticed_at: None,
            lineage,
        };
        let token = crate::secret::new_token_of(record.form())?;
        record.prefix = token.expose().chars().take(12).collect();
        let hash = token.hash();
        batch.put_typed(&SCOPED_TOKENS, &hash, &record)?;
        batch.put_typed(&USER_SCOPED_TOKENS, &(owner.id, record.id), &hash)?;
        let mut draft = Self::audit(
            actions::TOKEN_CREATE,
            vec![ObjectRef::from(owner.id), ObjectRef::from(record.id)],
            ctx,
        )
        .with_context("name", record.name.clone())
        .with_context("scoped", "true")
        .with_context(
            "grants",
            record
                .grants
                .iter()
                .map(|grant| match &grant.scope {
                    Some(rule) => format!("{}@{}", grant.role, describe(rule)),
                    None => grant.role.as_str().to_owned(),
                })
                .collect::<Vec<_>>()
                .join(","),
        )
        .with_context(
            "scopes",
            record
                .scopes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
        if let Some(expires_at) = expires_at {
            draft = draft.with_context("expires_at", expires_at.to_rfc3339());
        }
        if record.renewal.is_some() {
            draft = draft.with_context("renewable", "true");
        }
        if let Some(prefixes) = super::renewal::joined(&record.source_prefixes) {
            draft = draft.with_context("source_prefixes", prefixes);
        }
        if let Some(lineage) = record.lineage {
            draft = draft.with_context("lineage", lineage.to_string());
        }
        batch.audit(draft);
        Ok(CreatedToken {
            token: SecretString::new(token.expose()),
            renewal_secret: renewal.map(|(_, secret)| SecretString::new(secret.expose())),
            info: scoped_token_info(&record),
        })
    }

    /// `GET /access/role-policies` (IAM-06): the MFA requirement of every role.
    ///
    /// # Errors
    ///
    /// [`AuthError::Denied`] without the read permission on settings.
    pub async fn role_policies(&self, ctx: &RequestCtx) -> Result<Vec<RolePolicyView>, AuthError> {
        self.authorize(
            ctx,
            Action::Read,
            ObjectRef::singleton(ObjectKind::Settings),
        )
        .await?;
        let image = self.index.image();
        Ok(RoleName::ALL
            .into_iter()
            .map(|role| policy_view(role, image.settings(), image.policy(role)))
            .collect())
    }

    /// `PUT /access/role-policies/{role}`: stores the MFA requirement of a role; the
    /// requirement in force is the stricter of it and the profile's.
    ///
    /// # Errors
    ///
    /// [`AuthError::Denied`] without the update permission on settings,
    /// [`AuthError::StepUpRequired`] for a session that did not authenticate within the last
    /// five minutes: the policies decide the step-ups of every role.
    pub async fn set_role_policy(
        &self,
        ctx: &RequestCtx,
        role: RoleName,
        request: &RolePolicyUpdate,
    ) -> Result<RolePolicyView, AuthError> {
        self.authorize(
            ctx,
            Action::Update,
            ObjectRef::singleton(ObjectKind::Settings),
        )
        .await?;
        self.require_fresh_person(ctx).await?;
        let view = self.view().await?;
        let key = role.as_str().to_owned();
        let old = view
            .get_typed(&ROLE_POLICIES, &key)?
            .map(|(policy, _)| policy.mfa);
        if old != Some(request.mfa) {
            let mut batch = WriteBatch::for_request(ctx);
            batch.put_typed(
                &ROLE_POLICIES,
                &key,
                &RolePolicy {
                    role,
                    mfa: request.mfa,
                    updated_at: ctx.now,
                    updated_by: ctx.principal.user(),
                },
            )?;
            batch.audit(
                Self::audit(
                    actions::ROLE_POLICY_UPDATE,
                    vec![ObjectRef::singleton(ObjectKind::Settings)],
                    ctx,
                )
                .with_change(tenko_core::audit::FieldChange {
                    object: None,
                    field: format!("mfa.{role}"),
                    old: old.map(|mfa| mfa.as_str().to_owned()),
                    new: Some(request.mfa.as_str().to_owned()),
                }),
            );
            self.commit(batch).await?;
        }
        let image = self.index.image();
        Ok(policy_view(role, image.settings(), Some(request.mfa)))
    }

    /// `DELETE /access/role-policies/{role}`: the role follows the profile again.
    ///
    /// # Errors
    ///
    /// [`AuthError::Denied`] without the update permission on settings,
    /// [`AuthError::StepUpRequired`] for a session that did not authenticate within the last
    /// five minutes.
    pub async fn clear_role_policy(
        &self,
        ctx: &RequestCtx,
        role: RoleName,
    ) -> Result<RolePolicyView, AuthError> {
        self.authorize(
            ctx,
            Action::Update,
            ObjectRef::singleton(ObjectKind::Settings),
        )
        .await?;
        self.require_fresh_person(ctx).await?;
        let view = self.view().await?;
        let key = role.as_str().to_owned();
        if let Some((old, _)) = view.get_typed(&ROLE_POLICIES, &key)? {
            let mut batch = WriteBatch::for_request(ctx);
            batch.delete_typed(&ROLE_POLICIES, &key);
            batch.audit(
                Self::audit(
                    actions::ROLE_POLICY_UPDATE,
                    vec![ObjectRef::singleton(ObjectKind::Settings)],
                    ctx,
                )
                .with_change(tenko_core::audit::FieldChange {
                    object: None,
                    field: format!("mfa.{role}"),
                    old: Some(old.mfa.as_str().to_owned()),
                    new: None,
                }),
            );
            self.commit(batch).await?;
        }
        let image = self.index.image();
        Ok(policy_view(role, image.settings(), None))
    }

    /// Composes into `batch` the removal of every grant a user holds and of the grants
    /// issued under them (the account is deleted or disabled), with `draft` as its audit
    /// record ([`compose_removal`]).
    ///
    /// # Errors
    ///
    /// A store or codec error, or `BatchTooLarge` when the account's top rows alone pass
    /// the store's batch limit.
    pub(super) fn stage_grant_removal(
        &self,
        view: &dyn ReadView,
        batch: &mut WriteBatch,
        id: UserId,
        draft: AuditDraft,
    ) -> Result<(), AuthError> {
        let read = GrantRead::of(view)?;
        let tops: Vec<usize> = read
            .in_force()
            .filter(|(_, grant)| grant.subject == id)
            .map(|(at, _)| at)
            .collect();
        let descendants = read.descendants(&tops);
        let dead = self.dead_rows(&read);
        compose_removal(
            &read,
            batch,
            self.store.max_batch_bytes(),
            [&tops, &descendants, &dead],
            draft,
            Form::Account,
        )?;
        Ok(())
    }

    /// Adds the record of the disable of `id` to `batch`: `draft` with the count of the grant
    /// rows the disable ends (its own in force and those under them), and no names. It
    /// deletes nothing: the rule ends them at the commit, and the sweep of the account's end
    /// deletes them ([`AuthService::sweep_grants`]).
    ///
    /// # Errors
    ///
    /// A store error.
    pub(super) fn stage_disable_record(
        view: &dyn ReadView,
        batch: &mut WriteBatch,
        id: UserId,
        draft: AuditDraft,
    ) -> Result<(), AuthError> {
        let read = GrantRead::of(view)?;
        let tops: Vec<usize> = read
            .in_force()
            .filter(|(_, grant)| grant.subject == id)
            .map(|(at, _)| at)
            .collect();
        let ended = tops.len() + read.descendants(&tops).len();
        batch.audit(removal_record(draft, Form::Account, &[], ended, 0, &[]));
        Ok(())
    }

    /// Deletes the grant rows that `id` being disabled or gone ends, at revision `from` or
    /// later ([`AuthService::sweep_rows`] with one read). Answers `false` when rows may be
    /// left: below the disk's margin it deletes nothing.
    ///
    /// # Errors
    ///
    /// A store error; the pages that committed deleted only rows not in force.
    pub(super) async fn sweep_grants(
        &self,
        id: UserId,
        from: Revision,
        now: Timestamp,
    ) -> Result<bool, AuthError> {
        let view = self
            .store
            .read(tenko_store::ReadConsistency::AtLeast(from))
            .await?;
        let read = GrantRead::of(view.as_ref())?;
        let dead = (0..read.rows.len())
            .rev()
            .filter(|at| read.standing[*at] == Standing::Holder(id))
            .collect();
        self.sweep_rows(view.as_ref(), &read, id, dead, now).await
    }

    /// Deletes `dead`, the rows of `read` that `id` being disabled or gone ends, children
    /// first (a child's key, UUIDv7, sorts after its parent's), in pages of
    /// [`compose_removal`], each conditional on the account's record as `view` holds it and
    /// named in its record (`dead_rows`). Answers `false` when rows may be left: below the
    /// disk's margin it deletes nothing.
    async fn sweep_rows(
        &self,
        view: &dyn ReadView,
        read: &GrantRead,
        id: UserId,
        mut dead: Vec<usize>,
        now: Timestamp,
    ) -> Result<bool, AuthError> {
        let holder = view.get_typed(&USERS, &id)?;
        if holder.as_ref().is_some_and(|(user, _)| !user.disabled) {
            return Ok(true);
        }
        let expected = holder.map(|(_, revision)| revision);
        while !dead.is_empty() {
            if *self.store.pressure().borrow() != tenko_store::Pressure::Normal {
                return Ok(false);
            }
            let mut batch = WriteBatch::new(Principal::system(SystemComponent::Auth), now);
            batch.expect_typed(&USERS, &id, expected);
            let draft = AuditDraft::success(actions::GRANT_REVOKE, vec![ObjectRef::from(id)]);
            let limit = self.store.max_batch_bytes();
            compose_removal(
                read,
                &mut batch,
                limit,
                [&[], &[], &dead],
                draft,
                Form::Account,
            )?;
            if batch.mutations.is_empty() {
                return Ok(false);
            }
            // The page deletes a prefix of `dead`: the rest goes with the next.
            dead.drain(..batch.mutations.len());
            self.commit(batch).await?;
        }
        Ok(true)
    }

    /// Runs [`AuthService::sweep_rows`] for every holder whose rows are not in force for
    /// that cause (the hourly sweep): also for a holder no record of an end names, as an
    /// account an older release gave a grant to while it was disabled, or one deleted while
    /// the disk was short of room. One read of the grants for every holder; a holder that
    /// fails is logged.
    ///
    /// # Errors
    ///
    /// A store error reading the grants.
    pub(super) async fn sweep_holders(&self, now: Timestamp) -> Result<(), AuthError> {
        let view = self.store.read(tenko_store::ReadConsistency::Local).await?;
        let read = GrantRead::of(view.as_ref())?;
        let mut holders: BTreeMap<UserId, Vec<usize>> = BTreeMap::new();
        for at in (0..read.rows.len()).rev() {
            if let Standing::Holder(id) = read.standing[at] {
                holders.entry(id).or_default().push(at);
            }
        }
        for (id, dead) in holders {
            if let Err(error) = self.sweep_rows(view.as_ref(), &read, id, dead, now).await {
                tracing::warn!(%error, user = %id, "the grant rows of a disabled or deleted account could not be removed");
            }
        }
        Ok(())
    }

    /// The scoped token `id` of `owner` with its hash, if there is one.
    pub(super) fn scoped_token_hash(
        view: &dyn ReadView,
        owner: UserId,
        id: ApiTokenId,
    ) -> Result<Option<Vec<u8>>, AuthError> {
        Ok(view
            .get_typed(&USER_SCOPED_TOKENS, &(owner, id))?
            .map(|(hash, _)| hash))
    }

    /// Whether `principal` is a scoped token.
    pub fn is_scoped_token(&self, principal: &Principal) -> bool {
        matches!(principal, Principal::Token { id, .. }
            if matches!(self.index.image().token(*id), Some(crate::authz::TokenAuthz::Scoped { .. })))
    }
}

/// The policy view of one role.
fn policy_view(
    role: RoleName,
    settings: &crate::settings::SecuritySettings,
    stored: Option<crate::model::RoleMfa>,
) -> RolePolicyView {
    let profile_default = default_policy(role, settings);
    RolePolicyView {
        role,
        mfa: stored.map_or(profile_default, |stored| stored.max(profile_default)),
        profile_default,
        stored,
    }
}

/// The expiry of a new token under TGL-05. Refused while the clock guard holds issuing: a
/// token made on a clock that is ahead would outlive its grant by as much once it is set right.
pub(super) fn token_expiry(
    settings: &crate::settings::SecuritySettings,
    requested: Option<u32>,
    now: Timestamp,
) -> Result<Option<Timestamp>, AuthError> {
    if tenko_core::clock::plausible_now().is_err() {
        return Err(AuthError::Unavailable(
            "this controller's clock is held: an administrator confirms the clock first",
        ));
    }
    let days = match (settings.token_max_days, requested) {
        (_, Some(0)) => {
            return Err(AuthError::invalid("expires_in_days", "at least one day"));
        }
        (Some(max), Some(days)) if days > max => {
            return Err(AuthError::TokenLifetime {
                max_days: u64::from(max),
            });
        }
        (Some(max), None) => Some(max),
        (_, requested) => requested,
    };
    days.map(|days| {
        now.checked_add(Duration::from_secs(u64::from(days) * 86_400))
            .ok_or_else(|| AuthError::invalid("expires_in_days", "too far in the future"))
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use tenko_core::{PrefixId, SiteId};

    use super::*;
    use crate::{model::RoleMfa, settings::Profile};

    #[test]
    fn binding_is_required_of_service_tokens_except_mirror_tokens() {
        let now = Timestamp::now();
        let mut service = UserRecord::new("svc".to_owned(), "svc".to_owned(), Vec::new(), now);
        service.kind = UserKind::Service;
        let person = UserRecord::new("ann".to_owned(), "Ann".to_owned(), Vec::new(), now);
        let hardened = Profile::Hardened.defaults();
        let home = Profile::Home.defaults();
        let metrics = [TokenScope::Metrics];
        let mirror = [TokenScope::Mirror(tenko_core::MirrorId::generate())];
        assert!(binding_required(&service, &metrics, &hardened));
        assert!(binding_required(&service, &[], &hardened));
        assert!(!binding_required(&service, &metrics, &home), "not required");
        assert!(
            !binding_required(&person, &metrics, &hardened),
            "a person's token"
        );
        assert!(
            !binding_required(&service, &mirror, &hardened),
            "a mirror pusher cannot present a certificate yet"
        );
    }

    fn grant(id: u128, parent: Option<u128>) -> GrantRecord {
        GrantRecord {
            id: GrantId::from_uuid(uuid::Uuid::from_u128(id)),
            subject: UserId::generate(),
            role: RoleName::Viewer,
            scope: ScopeRule::Site {
                id: SiteId::generate(),
                subtree: true,
            },
            delegable: true,
            granted_by: None,
            granted_at: Timestamp::UNIX_EPOCH,
            parent: parent.map(|parent| GrantId::from_uuid(uuid::Uuid::from_u128(parent))),
        }
    }

    #[test]
    fn revocation_cascades_through_every_delegation_level() {
        let all = vec![
            grant(1, None),
            grant(2, Some(1)),
            grant(3, Some(2)),
            grant(4, Some(1)),
            grant(5, None),
        ];
        let revisions = vec![Revision(1); all.len()];
        let enabled = all.iter().map(|grant| grant.subject).collect();
        let read = GrantRead::judged(
            all.into_iter().map(|grant| (grant.id, grant)).collect(),
            revisions,
            &enabled,
        );
        let id = |n: u128| GrantId::from_uuid(uuid::Uuid::from_u128(n));
        let descendants = |root: u128| -> Vec<GrantId> {
            let at = read.find(id(root)).expect("in force");
            read.descendants(&[at])
                .into_iter()
                .map(|at| read.key(at))
                .collect()
        };
        assert_eq!(descendants(1), vec![id(2), id(3), id(4)]);
        assert_eq!(descendants(2), vec![id(3)]);
        assert_eq!(descendants(5), Vec::<GrantId>::new());
    }

    #[test]
    fn a_policy_never_lowers_the_profile() {
        let hardened = Profile::Hardened.defaults();
        let view = policy_view(RoleName::Admin, &hardened, Some(RoleMfa::Optional));
        assert_eq!(view.profile_default, RoleMfa::Passkey);
        assert_eq!(view.mfa, RoleMfa::Passkey);
        let home = Profile::Home.defaults();
        let view = policy_view(RoleName::Viewer, &home, Some(RoleMfa::Passkey));
        assert_eq!(
            (view.mfa, view.profile_default),
            (RoleMfa::Passkey, RoleMfa::Optional)
        );
        assert_eq!(policy_view(RoleName::Viewer, &home, None).stored, None);
        let _ = PrefixId::generate();
    }

    #[test]
    fn token_lifetimes_follow_tgl_05() {
        let now = Timestamp::UNIX_EPOCH;
        let standard = Profile::Standard.defaults();
        assert!(token_expiry(&standard, Some(0), now).is_err());
        assert!(matches!(
            token_expiry(&standard, Some(91), now),
            Err(AuthError::TokenLifetime { max_days: 90 })
        ));
        assert_eq!(
            token_expiry(&standard, None, now).expect("expiry"),
            now.checked_add(Duration::from_secs(90 * 86_400))
        );
        let lab = Profile::Lab.defaults();
        assert_eq!(token_expiry(&lab, None, now).expect("expiry"), None);
    }

    /// A read of `rows`, each stored under its own id.
    fn read_of(rows: Vec<GrantRecord>) -> GrantRead {
        let revisions = vec![Revision(1); rows.len()];
        let enabled = rows.iter().map(|grant| grant.subject).collect();
        GrantRead::judged(
            rows.into_iter().map(|grant| (grant.id, grant)).collect(),
            revisions,
            &enabled,
        )
    }

    fn gid(n: u128) -> GrantId {
        GrantId::from_uuid(uuid::Uuid::from_u128(n))
    }

    fn empty_batch() -> WriteBatch {
        WriteBatch::new(
            Principal::system(tenko_core::SystemComponent::Auth),
            Timestamp::UNIX_EPOCH,
        )
    }

    fn draft() -> AuditDraft {
        AuditDraft::success(actions::GRANT_REVOKE, Vec::new())
    }

    /// The grant keys a batch deletes.
    fn deleted(batch: &WriteBatch) -> BTreeSet<GrantId> {
        batch
            .mutations
            .iter()
            .filter_map(|mutation| match mutation {
                tenko_store::Mutation::Delete { table, key } if table == GRANTS.name() => {
                    Some(GRANTS.decode_key(key).expect("a grant key"))
                }
                _ => None,
            })
            .collect()
    }

    fn context(batch: &WriteBatch) -> &BTreeMap<String, String> {
        &batch.audit.last().expect("the record").details.context
    }

    /// Part (a) of a removal of `tops` as the composing function measures it, with
    /// `subjects` subjects it does not name yet.
    fn part_a(
        read: &GrantRead,
        tops: &[usize],
        ended: usize,
        subjects: usize,
        form: Form,
    ) -> usize {
        let mut batch = empty_batch();
        for at in tops {
            batch.delete_typed(&GRANTS, &read.key(*at));
        }
        batch
            .audit
            .push(removal_record(draft(), form, &[], ended, subjects, &[]));
        batch.payload_size() + RECORD_SLACK
    }

    /// Top row 1, descendants 2 and 3, and row 10 under the absent 99.
    fn chain() -> (GrantRead, [Vec<usize>; 3]) {
        let read = read_of(vec![
            grant(1, None),
            grant(2, Some(1)),
            grant(3, Some(2)),
            grant(10, Some(99)),
        ]);
        let tops = vec![read.find(gid(1)).expect("in force")];
        let descendants = read.descendants(&tops);
        let dead = read.dead();
        (read, [tops, descendants, dead])
    }

    fn compose(
        read: &GrantRead,
        lists: &[Vec<usize>; 3],
        limit: usize,
        form: Form,
    ) -> (WriteBatch, Result<Vec<GrantId>, AuthError>) {
        let mut batch = empty_batch();
        let result = compose_removal(
            read,
            &mut batch,
            limit,
            [&lists[0], &lists[1], &lists[2]],
            draft(),
            form,
        );
        (batch, result)
    }

    #[test]
    fn a_removal_whose_names_all_fit_names_and_deletes_every_row() {
        let (read, lists) = chain();
        let (batch, ended) = compose(&read, &lists, 16 * 1024 * 1024, Form::Revoke);
        assert_eq!(ended.expect("composed"), [gid(1), gid(2), gid(3)]);
        assert_eq!(deleted(&batch), [1, 2, 3, 10].map(gid).into());
        let context = context(&batch);
        assert_eq!(
            context["revoked"],
            format!("{},{},{}", gid(1), gid(2), gid(3))
        );
        assert_eq!(context["dead_rows"], format!("{}:{}", gid(10), gid(99)));
        assert!(!context.contains_key("unnamed_count"));
    }

    #[test]
    fn a_removal_without_room_for_names_deletes_its_top_rows_and_counts_the_rest() {
        let (read, lists) = chain();
        let limit = part_a(&read, &lists[0], 3, 2, Form::Revoke);
        let (batch, ended) = compose(&read, &lists, limit, Form::Revoke);
        assert_eq!(ended.expect("composed"), [gid(1), gid(2), gid(3)]);
        assert_eq!(deleted(&batch), [gid(1)].into(), "nothing deleted unnamed");
        let context = context(&batch);
        assert_eq!(context["revoked"], "");
        assert_eq!(context["ended_count"], "3");
        assert_eq!(context["unnamed_count"], "3");
        assert!(!context.contains_key("dead_rows"));
        assert!(batch.payload_size() <= limit);
    }

    #[test]
    fn a_removal_with_room_for_the_names_but_no_delete_names_every_ended_row() {
        let (read, lists) = chain();
        let names: usize = [1, 2, 3].map(|n| name_bytes(gid(n))).iter().sum();
        // Each row has a subject of its own: the two below the top are named with them.
        let subjects = 2 * subject_bytes().expect("a size");
        let limit = part_a(&read, &lists[0], 3, 2, Form::Revoke) + names + subjects + 1;
        assert!(delete_bytes(&gid(2)) > 1);
        let (batch, _) = compose(&read, &lists, limit, Form::Revoke);
        assert_eq!(deleted(&batch), [gid(1)].into());
        let context = context(&batch);
        assert_eq!(
            context["revoked"],
            format!("{},{},{}", gid(1), gid(2), gid(3))
        );
        assert!(!context.contains_key("unnamed_count"));
        assert!(batch.payload_size() <= limit);
    }

    #[test]
    fn a_removal_whose_top_rows_alone_pass_the_limit_is_refused_and_stages_nothing() {
        let read = read_of((1..=50).map(|n| grant(n, None)).collect());
        let tops: Vec<usize> = (0..50).collect();
        let lists = [tops, Vec::new(), Vec::new()];
        let limit = part_a(&read, &lists[0], 50, 0, Form::Account) - 1;
        let (batch, ended) = compose(&read, &lists, limit, Form::Account);
        assert!(
            matches!(
                ended,
                Err(AuthError::Store(
                    tenko_store::StoreError::BatchTooLarge { .. }
                ))
            ),
            "{ended:?}"
        );
        assert!(batch.mutations.is_empty() && batch.audit.is_empty());
    }

    #[test]
    fn a_later_removal_with_room_after_its_top_rows_always_deletes_dead_rows() {
        // 40 rows under an absent parent; each round revokes one new top row.
        let mut dead: Vec<GrantRecord> = (100..140).map(|n| grant(n, Some(99))).collect();
        let first = read_of(vec![grant(1, None)]);
        // Room for one dead row's delete and name after (a), and B/2 above it.
        let one =
            delete_bytes(&gid(100)) + dead_name(gid(100), Standing::Absent(gid(99))).len() + 1;
        let limit =
            (part_a(&first, &[0], 1, 0, Form::Revoke) + name_bytes(gid(1)) + one).max(2 * one + 2);
        let mut rounds = 0;
        while !dead.is_empty() {
            rounds += 1;
            assert!(rounds <= 40, "a removal made no progress");
            let top = grant(1, None);
            let mut rows = dead.clone();
            rows.push(top);
            let read = read_of(rows);
            let tops = vec![read.find(gid(1)).expect("in force")];
            let lists = [tops, Vec::new(), read.dead()];
            let (batch, ended) = compose(&read, &lists, limit, Form::Revoke);
            assert_eq!(ended.expect("composed"), [gid(1)]);
            assert!(batch.payload_size() <= limit);
            let gone = deleted(&batch);
            let before = dead.len();
            dead.retain(|row| !gone.contains(&row.id));
            assert!(dead.len() < before, "round {rounds} deleted no dead row");
            for key in gone.iter().filter(|key| **key != gid(1)) {
                assert!(context(&batch)["dead_rows"].contains(&key.to_string()));
            }
        }
    }

    /// The record of a revoke of one top row with `rows` rows under it, each held by a
    /// subject of its own.
    fn revoke_record(rows: u128) -> AuditDraft {
        let read = read_of(
            std::iter::once(grant(1, None))
                .chain((2..rows + 2).map(|n| grant(n, Some(1))))
                .collect(),
        );
        let tops = vec![read.find(gid(1)).expect("in force")];
        let descendants = read.descendants(&tops);
        let mut batch = empty_batch();
        let draft = AuditDraft::success(
            actions::GRANT_REVOKE,
            vec![ObjectRef::from(read.record(tops[0]).subject)],
        )
        .with_source_ip(Some("2001:db8::1".parse().expect("an address")))
        .with_context("grant", gid(1).to_string())
        .with_context("scope", describe(&read.record(tops[0]).scope));
        compose_removal(
            &read,
            &mut batch,
            16 * 1024 * 1024,
            [&tops, &descendants, &[]],
            draft,
            Form::Revoke,
        )
        .expect("composed");
        batch.audit.pop().expect("the record")
    }

    #[test]
    fn a_revoke_names_the_subjects_of_the_rows_it_names_and_counts_the_rest() {
        let all = revoke_record(3);
        assert_eq!(all.objects.len(), 4, "the top row's subject and three more");
        assert!(!all.details.context.contains_key("unnamed_subjects"));
        // 40,000 rows: 1 MiB of names holds about 28,000.
        let some = revoke_record(40_000);
        let named = some.details.context["revoked"].split(',').count();
        assert!(named < 40_001);
        assert_eq!(some.objects.len(), named, "one subject per named row");
        assert_eq!(
            some.details.context["unnamed_subjects"],
            (40_001 - named).to_string()
        );
    }

    /// The largest record a revoke writes, every ended row held by a subject of its own, is
    /// one exported line the offline verifier reads, and its counts still add up to every
    /// ended row and every holder.
    #[test]
    fn the_largest_revoke_record_is_one_line_the_verifier_reads() {
        use crate::audit_export::format::{Event, Origin, json};
        let origin = Origin {
            hostname: "-".to_owned(),
            version: "0".to_owned(),
            sink: "s".to_owned(),
        };
        // Rows whose names and holders all fit 1 MiB, and rows past it.
        for rows in [10_000, 18_000, 28_339, 40_000] {
            let draft = revoke_record(rows);
            let context = &draft.details.context;
            let count = |key: &str| context.get(key).map_or(0, |n| n.parse().expect("a count"));
            let named = context["revoked"].split(',').count();
            let ended = usize::try_from(rows).expect("fits") + 1;
            assert_eq!(named + count("unnamed_count"), ended, "{rows} rows");
            assert_eq!(
                draft.objects.len() + count("unnamed_subjects"),
                ended,
                "{rows} rows"
            );
            let record = tenko_core::audit::AuditRecord {
                seq: tenko_core::AuditSeq(u64::MAX),
                revision: Revision(u64::MAX),
                at: Timestamp::UNIX_EPOCH,
                principal: Principal::User {
                    id: UserId::generate(),
                    session: tenko_core::SessionId::generate(),
                    strength: tenko_core::AuthStrength::HardwareKey,
                    delegation: None,
                },
                request: Some(tenko_core::RequestId::generate()),
                draft,
                prev: tenko_core::audit::Digest::ZERO,
                hash: tenko_core::audit::Digest::ZERO,
            };
            let line = json::render(&origin, &Event::Record(&record))
                .expect("a line")
                .len();
            eprintln!("{rows} rows: {line} bytes, limit {}", json::MAX_LINE);
            assert!(line <= json::MAX_LINE, "{rows} rows: {line} bytes");
        }
    }
}
