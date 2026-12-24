//! Mirrored sources and takeovers (`docs/plans/windows-takeover-plan.md` section 3.2, ADR
//! 0033 and ADR 0034; MIG-01, MIG-04, MIG-08).
//!
//! Area: migrate. Owner: WP14.0 (the contracts); the operations are built by WP14.1 (the
//! mirrors, the push, the losses, the diff) and WP14.2 (the prepare, the takeover and the
//! revert). The mirrors, the push, the losses and the diff run on
//! `tenko_migrate::mirror::MirrorService`, which the server adds as a request extension;
//! without it, and for the operations of WP14.2 until that package builds them, an
//! operation checks the caller's right and answers `501` with `sys.not_implemented`. The
//! routes belong to the DHCP module (OPS-25): a server without it registers none of them.
//!
//! | Endpoint | Right | Purpose |
//! |---|---|---|
//! | `PUT /migrate/mirrors/{id}/snapshot` | the mirror's own token (`mirror:<id>`) | Push a snapshot |
//! | `GET /migrate/mirrors` | `migrate.read` | List mirrors |
//! | `POST /migrate/mirrors` | `migrate.write`, a fresh session; a delegated session one per plan server | Create a mirror, its service account and its token |
//! | `GET /migrate/mirrors/{id}` | `migrate.read`; a delegated session its run's mirrors only | Get a mirror |
//! | `PATCH /migrate/mirrors/{id}` | `migrate.write`, a session; a delegated session pairs its run's two mirrors | Change a mirror |
//! | `DELETE /migrate/mirrors/{id}` | `migrate.write`, a session; a delegated session its run's mirrors of an earlier sitting | Delete a mirror with its account and token |
//! | `POST /migrate/mirrors/{id}/token` | an administrator's session | Replace the token; shown once |
//! | `GET /migrate/mirrors/{id}/snapshot` | `migrate.read` | The latest snapshot as stored |
//! | `GET /migrate/mirrors/{id}/losses` | `migrate.read` | The loss report with the acknowledgments |
//! | `POST /migrate/mirrors/{id}/losses/ack` | `migrate.write`, a session | Acknowledge loss entries |
//! | `GET /migrate/mirrors/{id}/scopes/{cidr}/diff` | `migrate.read` | The diff of a mirrored scope against Tenko's |
//! | `POST /migrate/mirrors/{id}/scopes/{cidr}/prepare` | a takeover run's delegated session, for its plan's scopes | Prepare Tenko's scope, switched off |
//! | `GET /migrate/takeovers` | `migrate.read` | List takeover records |
//! | `GET /migrate/takeovers/{id}` | `migrate.read` | Get a takeover record |
//! | `GET /migrate/takeovers/{id}/leases` | `migrate.read` and `dhcp.read` on the scope; a delegated session its run's takeovers only | The leases of a reverted takeover's scope |
//! | `POST /migrate/takeovers/{id}/revert` | `migrate.write` and `dhcp.write`, a person's session | Revert a committed takeover's window, or restore a takeover whose rollback failed |
//! | `GET /migrate/runs/{id}` | `migrate.read`; a delegated session its own run only | Get a takeover run with its plan and its window's jobs |
//! | `GET /migrate/runs/{id}/skipped` | `migrate.read`; a delegated session its own run only | What the window's adoptions skipped |
//! | `POST /migrate/runs/{id}/takeover` | a takeover run's delegated session, after the window started | Start the window's takeover jobs |
//! | `POST /migrate/runs/{id}/notice` | the same | Send the silencing notice |
//! | `POST /migrate/runs/{id}/silence` | the same | Commit the window once Windows is silent |
//! | `POST /migrate/runs/{id}/close` | `migrate.write`, a fresh session | Close a takeover run |
//! | `DELETE /migrate/runs/{id}/scopes/{cidr}` | `migrate.write`, a session; a delegated session its run's untouched scopes | Remove a run's switched-off scope |
//!
//! `{cidr}` is the scope's network with its length in one path segment, the slash
//! percent-encoded (`192.0.2.0%2F24`).
//!
//! # Authorization
//!
//! The scopes are `migrate.read` (administrators and operators) and `migrate.write`
//! (administrators) of `tenko_core::migrate::MigrateScope`. Creating, changing and deleting
//! a mirror, replacing its token, acknowledging losses and the calls of a takeover window
//! are interactive: a personal token is refused (`tenko_auth::roles::interactive_only`
//! covers the kinds `mirror` and `takeover`), so those operations declare
//! `security(("session" = []))`. The push authorizes `Action::Execute` on the mirror, the
//! one action the mirror's own token reaches; it is the only operation of the API such a
//! token reaches (plan section 2.1, rule 2; `ad.mirror_token` of WP14.4 proves it).

use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc};

use axum::{
    Extension, Json,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tenko_auth::{
    AuthError, AuthService,
    authz::anywhere,
    service::{MirrorTokenTerms, types::SecretString},
};
use tenko_core::{
    Action, Authenticated, Coded as _, CodedError, DelegationId, Denied, DenyReason, JobId,
    MirrorId, NodeId, ObjectKind, PrefixId, RequestCtx, TakeoverId, Timestamp, UserId,
    audit::AuditDraft,
    auth::Delegated,
    dhcp::{
        BindingState,
        audit::LEASE_READ,
        lease::windows_key,
        scope_object,
        tables::{LEASES, SCOPES},
    },
    error::codes,
    ir::{MirrorSnapshot, SourceKindLabel, dhcp::IrBinding},
    migrate::{
        LossAck, Mirror, Snapshot, Takeover, TakeoverCounts, TakeoverState, findings,
        mirror_object,
        plan::{PlanOperation, TakeoverPlan},
        run::{RunRecord, WindowEntry},
        tables::{RUN_PLANS, RUNS, TAKEOVERS},
        takeover_object,
    },
};
use tenko_ipam::tables::PREFIXES;
use tenko_jobs::{JobEngine, JobState, tables::JOBS};
pub use tenko_migrate::mirror::{
    DiffAction, DiffKind, DiffRow, MirrorItem, MirrorLossItem, MirrorLosses, MirrorPatch,
    MirroredScope, ScopeDiff, ScopePrepared, SnapshotAccepted, SnapshotCounts,
};
use tenko_migrate::mirror::{
    MirrorError, MirrorService,
    body::{self, MAX_BODY_BYTES},
    service::{Decoded, NewMirror, blocking},
};
use tenko_migrate::takeover::{
    restore,
    revert::{self, BY_HAND},
    silence::Silence,
    start::{Adoption, Entry, Skipped, Started, adoptions, plan_start, run_view},
};
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt as _, WriteBatch};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{common::Ipam, dhcp::Configs, not_implemented, system::CaRootSource};
use crate::{
    dto::Page,
    extract::Ctx,
    list::{CursorScope, Filters, PageParams, encode_cursor, encode_key_cursor},
    problem::{ApiError, ProblemDetails},
    routes::auth::{ApiJson, OptionalJson},
    state::AppState,
};

// ---------------------------------------------------------------------------------------
// Types

/// `POST /migrate/mirrors`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MirrorCreate {
    /// The name shown, 1 to 64 characters, spaces allowed but not at either end; it is not
    /// unique (the service account is `mirror-<id>`).
    pub name: String,
    /// The kind of source (`windows-dhcp`).
    pub kind: SourceKindLabel,
    /// The expected interval between pushes, in seconds; 60 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u32>,
    /// The token's lifetime in days; the TGL-05 maximum when absent (WT-Q11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_in_days: Option<u32>,
    /// The client addresses or networks the exporter pushes from (at most 64); empty for
    /// anywhere, which the Hardened profile refuses. A push from elsewhere is refused like an
    /// unknown token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_prefixes: Vec<String>,
}

/// `POST /migrate/mirrors/{id}/token`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct MirrorTokenRequest {
    /// The token's lifetime in days; the TGL-05 maximum when absent (WT-Q11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_days: Option<u32>,
    /// The client addresses or networks the new token is accepted from, as on creation; the
    /// old token's list does not carry over.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_prefixes: Vec<String>,
}

/// A mirror with the token the exporter needs, shown once (`POST /migrate/mirrors`,
/// `POST /migrate/mirrors/{id}/token`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MirrorCreated {
    /// The mirror.
    pub mirror: MirrorItem,
    /// The token, for the exporter's `Install-TenkoDhcpMirror.ps1`; never shown again.
    pub token: SecretString,
    /// When the token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_at: Option<Timestamp>,
    /// The SHA-256 fingerprint of this installation's certificate authority root, for the
    /// exporter's pin (plan section 2.1, rule 5); absent when the API does not serve a
    /// certificate of the internal authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_fingerprint: Option<String>,
}

/// `POST /migrate/mirrors/{id}/losses/ack`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LossAckRequest {
    /// The sequence of the loss report the keys were read from (`GET .../losses`); a newer
    /// snapshot refuses the acknowledgment, so that it holds only for what was read.
    pub sequence: u64,
    /// The keys of the entries to acknowledge.
    pub keys: Vec<String>,
}

/// The answer of an acknowledgment.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LossAckResult {
    /// The acknowledgments written.
    pub acks: Vec<LossAck>,
    /// The revision that committed them.
    pub revision: tenko_core::Revision,
}

/// A takeover record (`GET /migrate/takeovers`, `GET /migrate/takeovers/{id}`): the stored
/// row without what only the window and the rollback use. The skipped items are listed by
/// `GET /migrate/runs/{run}/skipped`, the leases of a reverted takeover by
/// `GET .../{id}/leases`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TakeoverItem {
    /// Identifier (the job's id).
    pub id: TakeoverId,
    /// The mirror.
    pub mirror: MirrorId,
    /// The scope.
    #[schema(value_type = String, example = "192.0.2.0/24")]
    pub scope: IpNet,
    /// The sequence of the push the adoption adopted from.
    pub sequence: u64,
    /// Where it stands.
    pub state: TakeoverState,
    /// The counts: the adoption's at the notice, the commit's delta pass's at the commit.
    pub counts: TakeoverCounts,
    /// The takeover run the job belongs to; absent for a person's job outside a run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<DelegationId>,
    /// The job that ran it.
    pub job: JobId,
    /// When the state was reached.
    pub at: Timestamp,
    /// Who started the job.
    pub by: UserId,
}

impl From<Takeover> for TakeoverItem {
    fn from(row: Takeover) -> Self {
        // Every field is named: a new one is decided for this read before it builds.
        let Takeover {
            id,
            mirror,
            scope,
            sequence,
            state,
            counts,
            partner: _,
            job,
            at,
            by,
            run,
            silencing_at: _,
            restore: _,
            committed_at: _,
            final_seq: _,
        } = row;
        Self {
            id,
            mirror,
            scope,
            sequence,
            state,
            counts,
            run,
            job,
            at,
            by,
        }
    }
}

/// The filters of `GET /migrate/takeovers`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TakeoverFilters {
    /// Only the takeovers of this mirror.
    #[serde(default)]
    pub mirror: Option<MirrorId>,
    /// Only the takeovers of this scope.
    #[serde(default)]
    #[param(value_type = Option<String>)]
    pub scope: Option<IpNet>,
}

// ---------------------------------------------------------------------------------------
// Helpers

/// The mirror service, which the server adds as a request extension.
type Mirrors = Option<Extension<Arc<MirrorService>>>;

/// The certificate authority root, which the server adds in its internal-CA mode.
type CaRoot = Option<Extension<Arc<CaRootSource>>>;

/// The service, or the `501` stub answer when the server did not add one.
fn service(mirrors: Mirrors, method: &str, path: &str) -> Result<Arc<MirrorService>, ApiError> {
    mirrors
        .map(|Extension(service)| service)
        .ok_or_else(|| not_implemented(method, path))
}

/// The mirror a path names, after the caller's right on it, and the service.
fn mirror_op(
    app: &AppState,
    mirrors: Mirrors,
    cx: &RequestCtx,
    raw: &str,
    action: Action,
    (method, path): (&str, &str),
) -> Result<(MirrorId, Arc<MirrorService>), ApiError> {
    let id = parse_id::<MirrorId>("id", raw)?;
    app.authorize(&cx.principal, action, &mirror_object(id))?;
    Ok((id, service(mirrors, method, path)?))
}

/// The refusal of a delegated session's body outside its plan (ADR 0038).
fn plan_refused() -> ApiError {
    tenko_auth::AuthError::DelegationRefused { reason: "plan" }.into()
}

/// The sitting of a takeover run's delegated session (ADR 0038), none for a person; a
/// delegated principal whose request carries no sitting of its run is refused.
fn sitting(
    cx: &RequestCtx,
    who: Option<Extension<Authenticated>>,
) -> Result<Option<Delegated>, ApiError> {
    let Some(run) = cx.principal.delegation() else {
        return Ok(None);
    };
    (who.and_then(|Extension(who)| who.flags.delegation))
        .filter(|sitting| sitting.id == run)
        .map(Some)
        .ok_or_else(|| tenko_auth::AuthError::DelegationRefused { reason: "run" }.into())
}

/// An IPAM refusal as a takeover run's session receives it: the code, the status and the
/// title, and no object, since IPAM names a person's too (a prefix, a reservation's address
/// and host name); the log keeps the whole refusal.
fn unnamed(error: MirrorError) -> MirrorError {
    let mut coded = error.to_coded_error();
    if !coded.code.starts_with("ipam.") {
        return error;
    }
    tracing::info!(code = %coded.code, detail = %coded.detail, params = ?coded.params, "IPAM refused a write of a takeover run");
    coded.detail = coded.title.to_string();
    coded.params.clear();
    coded.errors.clear();
    MirrorError::Dhcp(tenko_dhcp::config::ConfigError::from_coded(coded))
}

/// Refuses (403 `plan`) a scope the plan of the open run `run` does not prepare.
async fn run_scope(
    auth: Option<Extension<Arc<AuthService>>>,
    run: DelegationId,
    cidr: IpNet,
) -> Result<(), ApiError> {
    let (_, plan) = auth.ok_or_else(plan_refused)?.run(run).await?;
    if !tenko_auth::delegation::scope_in_plan(&plan, cidr) {
        return Err(plan_refused());
    }
    Ok(())
}

/// A 400 `sys.invalid_request` for a malformed path segment.
fn invalid(field: &str, detail: &str) -> ApiError {
    ApiError::from_coded_error(
        CodedError::new(codes::INVALID_REQUEST, 400, detail)
            .with_title("Invalid request")
            .with_param("field", field),
    )
}

/// An identifier from the path; `field` names the path parameter.
fn parse_id<T: std::str::FromStr>(field: &str, raw: &str) -> Result<T, ApiError> {
    raw.parse()
        .map_err(|_| invalid(field, "the identifier is not a UUID"))
}

/// A scope's network from the path: the network with its length, the slash
/// percent-encoded; axum hands it over decoded.
fn parse_cidr(raw: &str) -> Result<IpNet, ApiError> {
    raw.parse::<IpNet>()
        .ok()
        .filter(|cidr| cidr.trunc() == *cidr)
        .ok_or_else(|| invalid("cidr", "the scope is not a network with its length"))
}

/// A path of a scope under a mirror: the mirror's id and the scope.
fn mirror_and_scope(
    app: &AppState,
    cx: &RequestCtx,
    id: &str,
    cidr: &str,
    action: Action,
    kind: ObjectKind,
) -> Result<(MirrorId, IpNet), ApiError> {
    let id = parse_id::<MirrorId>("id", id)?;
    // The right is checked before the scope is parsed, so a session-only operation refuses
    // a token whatever the path says.
    match kind {
        ObjectKind::Mirror => app.authorize(&cx.principal, action, &mirror_object(id))?,
        _ => app.authorize(&cx.principal, action, &anywhere(kind))?,
    }
    let cidr = parse_cidr(cidr)?;
    Ok((id, cidr))
}

/// The mirror with the fingerprint of the internal authority's root, which the exporter pins.
fn pinned(mut mirror: MirrorItem, ca_root: &CaRoot) -> MirrorItem {
    mirror.ca_fingerprint = ca_root
        .as_ref()
        .and_then(|Extension(source)| source.fingerprint())
        .map(|fingerprint| fingerprint.to_string());
    mirror
}

/// A mirror with its new token, answered `201` with `Cache-Control: no-store` like every
/// answer that carries a token.
fn created(
    (mirror, token): (MirrorItem, tenko_auth::service::types::CreatedToken),
    ca_root: &CaRoot,
) -> Response {
    let mirror = pinned(mirror, ca_root);
    let body = MirrorCreated {
        ca_fingerprint: mirror.ca_fingerprint.clone(),
        mirror,
        token: token.token,
        token_expires_at: token.info.expires_at,
    };
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response()
}

// ---------------------------------------------------------------------------------------
// The push

/// Reads the body whole: the read stops at [`MAX_BODY_BYTES`], with or without a declared
/// length, and the server's deadline for request bodies (`middleware::body_deadline`, 408
/// `sys.body_timeout`) ends a body that arrives too slowly; `Content-Encoding` is absent,
/// `identity` or `gzip` (`true`).
async fn read_body(headers: &HeaderMap, raw: Body) -> Result<(Bytes, bool), MirrorError> {
    let gzip = match headers
        .get(header::CONTENT_ENCODING)
        .map(HeaderValue::as_bytes)
    {
        None | Some(b"identity") => false,
        Some(b"gzip") => true,
        Some(_) => {
            return Err(MirrorError::Request(
                "the body is plain or gzip, nothing else".to_owned(),
            ));
        }
    };
    let bytes = axum::body::to_bytes(raw, MAX_BODY_BYTES)
        .await
        .map_err(|error| {
            if timed_out(&error) {
                MirrorError::BodyTimeout
            } else {
                MirrorError::TooLarge {
                    limit: MAX_BODY_BYTES,
                }
            }
        })?;
    Ok((bytes, gzip))
}

/// Whether a body's read ended on the server's deadline for bodies, which ends it with a
/// `TimedOut` error somewhere in the error's chain.
fn timed_out(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut next = Some(error);
    while let Some(error) = next {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
        {
            return true;
        }
        next = error.source();
    }
    false
}

#[utoipa::path(
    put,
    path = "/migrate/mirrors/{id}/snapshot",
    tag = "migrate",
    operation_id = "push_mirror_snapshot",
    summary = "Push a snapshot of a mirrored source",
    description = "The one operation the mirror's own token (`mirror:<id>`) reaches, and the only one it reaches; no other token and no session pushes. The body is the envelope `MirrorSnapshot` (`format` 1), at most 8 MiB on the wire (`Content-Encoding: gzip` allowed, 32 MiB inflated), at most 102,000 list items, 1,000 scopes, 10,000 reservations and 20,000 leases (a refusal names the count), every text one line without a control character or a format character that hides or reorders text, with a `sequence` above the last one accepted from this token and at most one push per 10 s per mirror (`Retry-After` says when the next one is admitted). A token bound to source prefixes is refused like an unknown token from any other address, and under Hardened so is a mirror token without prefixes. The body is read whole first, within the server's deadline for request bodies (408 `sys.body_timeout`), so that a body that arrives slowly holds no other push; a node then decodes one push at a time; a push that waits 2 s for that is answered 429 as well, and so is a push of a mirror while another push of it is in flight on the node. A push whose token is replaced while its body arrives is refused 401. A push whose configuration (everything but the leases, their loss entries, the sequence and the time) changed answers `changed: true` and writes the snapshot, the mirror and the audit record `migrate.mirror.push` at once while the mirror's reserve lasts: 30 in a row, and one more for every ten minutes since (`changes_left`); past it, or while the node's clock guard holds its clock, the push is held, and the first push after the refill whose configuration still differs is written (`held_change_due` on the controller that holds it); changed leases alone are written at most every ten minutes without an audit record (the mirror's `stored_sequence` and `stored_at` say which push the stored leases are from); otherwise the mirror's freshness is written at most every half of its stale threshold. The first push a token makes binds the mirror to the server its `source.server` names, and a push naming another is refused until the token is replaced. A refused push is audited as `migrate.mirror.refuse` at most once a minute per mirror and nothing of it is stored; a refused sequence names the last accepted one in `params.last`.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    request_body(content = MirrorSnapshot, content_type = "application/json"),
    security(("token" = [])),
    responses(
        (status = 200, description = "The accepted sequence and whether the snapshot changed", body = SnapshotAccepted),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid token: unknown, replaced, used from outside its source prefixes, or a token without prefixes under Hardened", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The token is not this mirror's own, a session was used, or the mirror is disabled (`auth.forbidden`, `migrate.mirror.disabled`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror (`migrate.mirror.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 408, description = "The body did not arrive within the server's deadline for request bodies (`sys.body_timeout`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The sequence is not above the last accepted one: a replay (`migrate.mirror.sequence`, `params.last`), the push names another server than the one the mirror is bound to (`migrate.mirror.source`, `params.bound`, `params.server`), or the row changed under every attempt (`migrate.mirror.conflict`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 413, description = "The body is above the bound (`migrate.mirror.too_large`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "The envelope does not validate; `path` names the first error (`migrate.mirror.invalid`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "A push came faster than the floor or while another push of the mirror is in flight, or another push held the node's decode for 2 s (`migrate.mirror.rate`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn push_mirror_snapshot(
    State(app): State<AppState>,
    mirrors: Mirrors,
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    headers: HeaderMap,
    raw: Body,
) -> Result<Response, ApiError> {
    let (id, service) = mirror_op(
        &app,
        mirrors,
        &cx,
        &id,
        Action::Execute,
        ("PUT", "/migrate/mirrors/{id}/snapshot"),
    )?;
    // Plan section 2.1, rule 2: the push is the mirror's own token's, never another token's
    // or a session's that could execute on the mirror.
    if auth.and_then(|Extension(auth)| auth.token_mirror(&cx.principal)) != Some(id) {
        return Err(Denied {
            action: Action::Execute,
            object: mirror_object(id),
            reason: DenyReason::MissingPermission,
        }
        .into());
    }
    // One push of the mirror in flight on this controller until this one ends, however it
    // ends. The body is read first, under its deadline, so that a slow body holds no other
    // mirror's push; one decode at a time on this node, from the inflate to the write. The
    // decode with its hashes, and the row's encode, run on a blocking thread that owns both
    // until it ends, however the request ends.
    let outcome = async {
        let in_flight = service.admit(id).await?;
        let (bytes, gzip) = read_body(&headers, raw).await?;
        let guards = (in_flight, service.decoding().await?);
        let (decoded, guards) = blocking(guards, move || {
            body::decode(&bytes, gzip).and_then(Decoded::of)
        })
        .await
        .map_err(|error| MirrorError::Request(format!("the body was not decoded: {error}")))?;
        service.push(&cx, id, decoded?, guards).await
    }
    .await;
    let error = match outcome {
        Ok(accepted) => return Ok(Json(accepted).into_response()),
        Err(error) => error,
    };
    if !matches!(error, MirrorError::NotFound(_) | MirrorError::Store(_)) {
        service.refused(&cx, id, &error).await;
    }
    Ok(refusal(error))
}

/// The problem of a refused mirror operation, with `Retry-After` when the refusal says when
/// to come back (429 `migrate.mirror.rate` and `migrate.mirror.busy`).
fn refusal(error: MirrorError) -> Response {
    let retry = match &error {
        MirrorError::Rate { retry_after } | MirrorError::Busy { retry_after } => Some(*retry_after),
        _ => None,
    };
    let mut response = ApiError::from(error).into_response();
    if let Some(seconds) = retry {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
}

/// The answer of a read of a stored snapshot: its body, or the refusal.
fn answered<T: Serialize>(result: Result<T, MirrorError>) -> Response {
    match result {
        Ok(body) => Json(body).into_response(),
        Err(error) => refusal(error),
    }
}

// ---------------------------------------------------------------------------------------
// Mirrors

#[utoipa::path(
    get,
    path = "/migrate/mirrors",
    tag = "migrate",
    operation_id = "list_mirrors",
    summary = "List mirrored sources",
    description = "Scope: `migrate.read`. Mirrors by name, each with its freshness, the counts of its latest snapshot and its open losses (the card of the connectors page); one page holds every mirror.",
    params(PageParams),
    responses(
        (status = 200, description = "A page of mirrors by name", body = Page<MirrorItem>),
        (status = 400, description = "The request is malformed (`sys.invalid_query`, `sys.invalid_cursor`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn list_mirrors(
    State(app): State<AppState>,
    mirrors: Mirrors,
    ca_root: CaRoot,
    Ctx(cx): Ctx,
) -> Result<Response, ApiError> {
    app.authorize(&cx.principal, Action::Read, &anywhere(ObjectKind::Mirror))?;
    let service = service(mirrors, "GET", "/migrate/mirrors")?;
    let items = service
        .list()
        .await?
        .into_iter()
        .map(|item| pinned(item, &ca_root))
        .collect();
    Ok(Json(Page::new(items, None, app.store.status().revision)).into_response())
}

#[utoipa::path(
    post,
    path = "/migrate/mirrors",
    tag = "migrate",
    operation_id = "create_mirror",
    summary = "Create a mirrored source",
    description = "Scope: `migrate.write`, an interactive session that signed in within five minutes. A takeover script's delegated session (ADR 0038) creates one within five minutes of its approval instead, only for a DHCP server of its plan (the mirror named for the server, kind `windows-dhcp`) with the mirror host's address as its one source prefix, and with neither `interval_secs` nor `token_expires_in_days`. Creates the mirror, the service account `mirror-<id>` with no grants, and one scoped token whose only scope is `mirror:<id>`, bound to `source_prefixes` when given, shown once with the fingerprint of the certificate authority root the exporter pins. The token expires within TGL-05 (WT-Q11). A source prefix is at least a /16 (IPv4) or a /48 (IPv6); under Hardened at least one is required. An installation holds at most 32 mirrors. Audited as `migrate.mirror.create`.",
    request_body(content = MirrorCreate, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 201, description = "The mirror and its token", body = MirrorCreated),
        (status = 400, description = "The request is malformed, or the settings are invalid (`migrate.mirror.invalid_settings`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, a token was used, or the sign-in is older than five minutes (`auth.step_up_required`); a takeover script's delegated session (`auth.delegation.refused`, `params.reason`): `condition` past five minutes after its approval, `run` without an open run, `plan` for a mirror outside its plan or a body that names an interval or a token lifetime, `taken` for a server whose mirror of the run exists", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The installation holds 32 mirrors (`migrate.mirror.limit`), or an account of the service account's name exists; `params.name` names it (`migrate.mirror.exists`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn create_mirror(
    State(app): State<AppState>,
    mirrors: Mirrors,
    ca_root: CaRoot,
    auth: Option<Extension<Arc<tenko_auth::AuthService>>>,
    Ctx(cx): Ctx,
    ApiJson(body): ApiJson<MirrorCreate>,
) -> Result<Response, ApiError> {
    app.authorize(&cx.principal, Action::Create, &anywhere(ObjectKind::Mirror))?;
    // Every field is named: a new one is decided for a delegated session before it builds.
    let MirrorCreate {
        name,
        kind,
        interval_secs,
        token_expires_in_days,
        source_prefixes,
    } = body;
    // ADR 0038: a takeover script's delegated session creates only the mirrors of its plan,
    // with the server's interval and token lifetime.
    if cx.principal.delegation().is_some() {
        let plan = auth.ok_or_else(plan_refused)?.delegation_plan(&cx).await?;
        if interval_secs.is_some()
            || token_expires_in_days.is_some()
            || !tenko_auth::delegation::mirror_in_plan(
                &plan,
                &name,
                kind.as_str(),
                &source_prefixes,
            )
        {
            return Err(plan_refused());
        }
    }
    let service = service(mirrors, "POST", "/migrate/mirrors")?;
    let new = NewMirror {
        name,
        kind,
        interval_secs,
        token: MirrorTokenTerms {
            expires_in_days: token_expires_in_days,
            source_prefixes,
        },
    };
    Ok(created(service.create(&cx, new).await?, &ca_root))
}

#[utoipa::path(
    get,
    path = "/migrate/mirrors/{id}",
    tag = "migrate",
    operation_id = "get_mirror",
    summary = "Get a mirrored source",
    description = "Scope: `migrate.read`. The mirror with its freshness; a `mirror:` token does not reach it (a stolen token gives neither data nor reach). A takeover script's delegated session (ADR 0038) reads only a mirror its run created; any other id answers 404, whether or not such a mirror exists.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    responses(
        (status = 200, description = "The mirror", body = MirrorItem),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`; a delegated session whose run is not open (`auth.delegation.refused`, `params.reason` `run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror, or for a delegated session not one its run created (`migrate.mirror.not_found`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn get_mirror(
    State(app): State<AppState>,
    mirrors: Mirrors,
    ca_root: CaRoot,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (id, service) = mirror_op(
        &app,
        mirrors,
        &cx,
        &id,
        Action::Read,
        ("GET", "/migrate/mirrors/{id}"),
    )?;
    Ok(Json(pinned(service.get(id).await?, &ca_root)).into_response())
}

#[utoipa::path(
    patch,
    path = "/migrate/mirrors/{id}",
    tag = "migrate",
    operation_id = "update_mirror",
    summary = "Change a mirrored source",
    description = "Scope: `migrate.write`, an interactive session. The name (the service account keeps its own), whether pushes are accepted, the expected interval, and the partner: the other mirror of a pair of DHCP servers, set on both mirrors at once (`null` takes the pair apart on both). Audited as `migrate.mirror.update`, naming both mirrors when the pair changes. A takeover script's delegated session (ADR 0038) pairs a mirror its run created with the run's other mirror, within five minutes of its approval and in a plan of two DHCP servers, with the body `{\"partner\": <id>}` alone; any other id answers 404, whether or not such a mirror exists.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    request_body(content = MirrorPatch, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 200, description = "The mirror after the change", body = MirrorItem),
        (status = 400, description = "The request is malformed, or the settings are invalid (`migrate.mirror.invalid_settings`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, or a token was used; a takeover script's delegated session (`auth.delegation.refused`, `params.reason`): `condition` past five minutes after its approval, `run` without an open run, `plan` for any other body", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror, or for a delegated session not one its run created (`migrate.mirror.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "A mirror of the new name exists (`migrate.mirror.exists`), the pairing is refused: the mirror itself, a mirror that does not exist, or a mirror already paired with another (`migrate.mirror.partner`, `params.reason`), or the row changed under every attempt (`migrate.mirror.conflict`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn update_mirror(
    State(app): State<AppState>,
    mirrors: Mirrors,
    auth: Option<Extension<Arc<tenko_auth::AuthService>>>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<MirrorPatch>,
) -> Result<Response, ApiError> {
    let (id, service) = mirror_op(
        &app,
        mirrors,
        &cx,
        &id,
        Action::Update,
        ("PATCH", "/migrate/mirrors/{id}"),
    )?;
    // ADR 0038: a delegated session pairs its run's two mirrors, and changes nothing else.
    if let Some(run) = cx.principal.delegation() {
        let (record, plan) = auth.ok_or_else(plan_refused)?.run(run).await?;
        let pair =
            tenko_auth::delegation::run_partner(&plan, &record, id).map(|partner| MirrorPatch {
                partner: Some(Some(partner)),
                ..MirrorPatch::default()
            });
        if pair.as_ref() != Some(&body) {
            return Err(plan_refused());
        }
    }
    Ok(Json(service.update(&cx, id, body).await?).into_response())
}

#[utoipa::path(
    delete,
    path = "/migrate/mirrors/{id}",
    tag = "migrate",
    operation_id = "delete_mirror",
    summary = "Delete a mirrored source",
    description = "Scope: `migrate.write`, an interactive session. Deletes the mirror, its snapshot and its loss acknowledgments, and with them its service account and token; the takeover records stay. Audited as `migrate.mirror.delete`. A takeover script's delegated session (ADR 0038) deletes a mirror its run created in an earlier sitting, within five minutes of its approval; any other id answers 404, whether or not such a mirror exists.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    security(("session" = [])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, or a token was used; a takeover script's delegated session (`auth.delegation.refused`, `params.reason`): `condition` past five minutes after its approval or for a mirror made in this sitting, `run` without an open run", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror, or for a delegated session not one its run created (`migrate.mirror.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "A takeover that needs the mirror is not proven restored (`migrate.mirror.unrestored`, `params.scopes`, `params.takeovers`, `params.count`, `params.reason`: `not_judged`, `evidence` or `stale` with `params.received` and `params.mirror`; delete it with `POST /migrate/mirrors/{id}/delete`), or the rows changed under every attempt (`migrate.mirror.conflict`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn delete_mirror(
    State(app): State<AppState>,
    mirrors: Mirrors,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (id, service) = mirror_op(
        &app,
        mirrors,
        &cx,
        &id,
        Action::Delete,
        ("DELETE", "/migrate/mirrors/{id}"),
    )?;
    service.delete(&cx, id).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /migrate/mirrors/{id}/delete`: why a person deletes a mirror that a takeover still
/// needs.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MirrorDeleteOverride {
    /// Why, for the audit log: 1 to 4,096 bytes after trimming, with no control character and
    /// no character that hides or reorders text.
    pub reason: String,
}

#[utoipa::path(
    post,
    path = "/migrate/mirrors/{id}/delete",
    tag = "migrate",
    operation_id = "delete_mirror_overriding",
    summary = "Delete a mirrored source that a takeover still needs",
    description = "Scope: `migrate.write`, a person's interactive session that signed in within five minutes. Deletes the mirror as `DELETE /migrate/mirrors/{id}` does, also while a takeover that needs it is not proven restored, which the plain delete refuses. Audited as `migrate.mirror.delete` with the context `override` (the reason) and `unrestored` (the takeovers the plain delete would have refused for). A takeover script's delegated session is refused.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    request_body(content = MirrorDeleteOverride, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 400, description = "The request is malformed, or `reason` is missing, empty after trimming, above 4,096 bytes or holds a hidden or control character (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, a token was used, the sign-in is older than five minutes (`auth.step_up_required`), or a takeover script's delegated session (`auth.delegation.refused`, `params.reason` `unlisted`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror (`migrate.mirror.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The row changed under every attempt (`migrate.mirror.conflict`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "No mirror service or authentication service on this node (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn delete_mirror_overriding(
    State(app): State<AppState>,
    mirrors: Mirrors,
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<MirrorDeleteOverride>,
) -> Result<Response, ApiError> {
    const PATH: &str = "/migrate/mirrors/{id}/delete";
    // The body first (G6), and its refusal never repeats the reason.
    let reason = body.reason.trim();
    if reason.is_empty()
        || reason.len() > MAX_OVERRIDE_BYTES
        || tenko_core::text::first_hidden(reason).is_some()
    {
        return Err(MirrorError::Request(format!(
            "`reason` holds 1 to {MAX_OVERRIDE_BYTES} bytes after trimming, with no control character and no character that hides or reorders text"
        ))
        .into());
    }
    let (id, service) = mirror_op(&app, mirrors, &cx, &id, Action::Delete, ("POST", PATH))?;
    super::needs_a_fresh_session(auth, &cx, PATH).await?;
    service.delete_overriding(&cx, id, reason).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The longest override reason, in bytes after trimming: the mechanism's number, as a job
/// task's note (`tenko_jobs::engine::MAX_NOTE_BYTES`).
const MAX_OVERRIDE_BYTES: usize = 4_096;

#[utoipa::path(
    post,
    path = "/migrate/mirrors/{id}/token",
    tag = "migrate",
    operation_id = "replace_mirror_token",
    summary = "Replace the token of a mirrored source",
    description = "An administrator's interactive session that signed in within five minutes (`Action::Administer` on the mirror). Mints a new scoped token with the scope `mirror:<id>` for the mirror's service account and revokes the old one at once; the new token starts a new series of sequences. The new token is shown once. Audited as `migrate.mirror.token`.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    request_body(content = MirrorTokenRequest, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 201, description = "The mirror and its new token", body = MirrorCreated),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal is not an administrator, a token was used, or the sign-in is older than five minutes", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror (`migrate.mirror.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The row changed under every attempt (`migrate.mirror.conflict`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn replace_mirror_token(
    State(app): State<AppState>,
    mirrors: Mirrors,
    ca_root: CaRoot,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<MirrorTokenRequest>,
) -> Result<Response, ApiError> {
    let (id, service) = mirror_op(
        &app,
        mirrors,
        &cx,
        &id,
        Action::Administer,
        ("POST", "/migrate/mirrors/{id}/token"),
    )?;
    Ok(created(
        service
            .replace_token(
                &cx,
                id,
                &MirrorTokenTerms {
                    expires_in_days: body.expires_in_days,
                    source_prefixes: body.source_prefixes,
                },
            )
            .await?,
        &ca_root,
    ))
}

#[utoipa::path(
    get,
    path = "/migrate/mirrors/{id}/snapshot",
    tag = "migrate",
    operation_id = "get_mirror_snapshot",
    summary = "Get the latest snapshot of a mirrored source",
    description = "Scope: `migrate.read`. The envelope as stored at its last change, with its sequence, the hash of its content and the time it was accepted; its `taken_at` is that of the last change. A takeover script's delegated session (ADR 0038) calls it after a person started the run's window, for a mirror its run created only; any other id answers 404, whether or not such a mirror exists.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    responses(
        (status = 200, description = "The snapshot", body = Snapshot),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`; a takeover script's delegated session before the run's window (`auth.delegation.refused`, `params.reason` `condition`) or whose run is not open (`run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror (for a delegated session not one its run created), or no push yet (`migrate.mirror.not_found`, `migrate.mirror.no_snapshot`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Another read of a stored snapshot held the node's one for 2 s (`migrate.mirror.busy`, `Retry-After`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn get_mirror_snapshot(
    State(app): State<AppState>,
    mirrors: Mirrors,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (id, service) = mirror_op(
        &app,
        mirrors,
        &cx,
        &id,
        Action::Read,
        ("GET", "/migrate/mirrors/{id}/snapshot"),
    )?;
    // Serialized while the read is held, so that the next read decodes after it.
    Ok(match service.snapshot(id).await {
        Ok(held) => Json(&*held).into_response(),
        Err(error) => refusal(error),
    })
}

#[utoipa::path(
    get,
    path = "/migrate/mirrors/{id}/losses",
    tag = "migrate",
    operation_id = "list_mirror_losses",
    summary = "The loss report of a mirrored source",
    description = "Scope: `migrate.read`. The entries of the latest snapshot's loss report with its sequence, each with its key, its scope (the scope holding the address its location names; none: every scope) and the acknowledgment that holds for it; an acknowledgment lapses when the entry changes.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    responses(
        (status = 200, description = "The loss report", body = MirrorLosses),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror, or no push yet (`migrate.mirror.not_found`, `migrate.mirror.no_snapshot`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Another read of a stored snapshot held the node's one for 2 s (`migrate.mirror.busy`, `Retry-After`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn list_mirror_losses(
    State(app): State<AppState>,
    mirrors: Mirrors,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (id, service) = mirror_op(
        &app,
        mirrors,
        &cx,
        &id,
        Action::Read,
        ("GET", "/migrate/mirrors/{id}/losses"),
    )?;
    Ok(answered(service.losses(id).await))
}

#[utoipa::path(
    post,
    path = "/migrate/mirrors/{id}/losses/ack",
    tag = "migrate",
    operation_id = "ack_mirror_losses",
    summary = "Acknowledge loss entries of a mirrored source",
    description = "Scope: `migrate.write`, an interactive session. Acknowledges entries of the loss report at `sequence`, the one that was read; a newer snapshot refuses it with 409 `migrate.mirror.snapshot_moved`. An acknowledgment holds while the entry recurs unchanged; the prepare and the takeover refuse a scope with an unacknowledged entry. Audited as `migrate.mirror.losses_ack`.",
    params(("id" = String, Path, description = "Mirror identifier (UUID)")),
    request_body(content = LossAckRequest, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 200, description = "The acknowledgments written", body = LossAckResult),
        (status = 400, description = "The request is malformed, names no key, or a key names no entry of the snapshot (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, or a token was used", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror, or no push yet (`migrate.mirror.not_found`, `migrate.mirror.no_snapshot`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "A newer snapshot came in after the one that was read (`migrate.mirror.snapshot_moved`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Another read of a stored snapshot held the node's one for 2 s (`migrate.mirror.busy`, `Retry-After`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn ack_mirror_losses(
    State(app): State<AppState>,
    mirrors: Mirrors,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<LossAckRequest>,
) -> Result<Response, ApiError> {
    let (id, service) = mirror_op(
        &app,
        mirrors,
        &cx,
        &id,
        Action::Update,
        ("POST", "/migrate/mirrors/{id}/losses/ack"),
    )?;
    Ok(answered(
        service
            .ack(&cx, id, body.sequence, &body.keys)
            .await
            .map(|(acks, revision)| LossAckResult { acks, revision }),
    ))
}

// ---------------------------------------------------------------------------------------
// Scopes

#[utoipa::path(
    get,
    path = "/migrate/mirrors/{id}/scopes/{cidr}/diff",
    tag = "migrate",
    operation_id = "get_mirror_scope_diff",
    summary = "The diff of a mirrored scope against Tenko's scope",
    description = "Scope: `migrate.read`. The pool ranges, the exclusions, the lease time, the options at each level, the reservations (found by their address in the default VRF and by their client identity: `create` for a new reserved host, `update` for the run's own host, `attach` for a person's host, address or interface with every value before in `tenko` and after in `mirror`, `decide` with the case in `reason`), the DDNS settings, the MAC filters (the scope's restriction to the allow list and the source's entries) and the IPAM prefix of the network in the default VRF, each row saying what the prepare would do (plan section 2.5); only differences are rows, and what the prepare cannot write is the operator's decision. For a paired mirror, rows of kind `partner` name every configuration difference of the scope between the mirror's latest snapshot and its partner's (`partner_sequence`), each for the operator to decide.",
    params(
        ("id" = String, Path, description = "Mirror identifier (UUID)"),
        ("cidr" = String, Path, description = "The scope's network with its length, the slash percent-encoded (`192.0.2.0%2F24`)")
    ),
    responses(
        (status = 200, description = "The diff", body = ScopeDiff),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror, no push yet, or the snapshot holds no such scope (`migrate.mirror.not_found`, `migrate.mirror.no_snapshot`, `migrate.mirror.scope_not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Another read of a stored snapshot held the node's one for 2 s (`migrate.mirror.busy`, `Retry-After`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn get_mirror_scope_diff(
    State(app): State<AppState>,
    mirrors: Mirrors,
    Ctx(cx): Ctx,
    Path((id, cidr)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (id, scope) = mirror_and_scope(&app, &cx, &id, &cidr, Action::Read, ObjectKind::Mirror)?;
    let service = service(mirrors, "GET", "/migrate/mirrors/{id}/scopes/{cidr}/diff")?;
    Ok(answered(service.diff(id, scope).await))
}

#[utoipa::path(
    post,
    path = "/migrate/mirrors/{id}/scopes/{cidr}/prepare",
    tag = "migrate",
    operation_id = "prepare_mirror_scope",
    summary = "Prepare Tenko's scope from a mirrored scope",
    description = "Scope: `migrate.write`. A takeover script's delegated session (ADR 0038) prepares a scope its plan names (with the operation `prepare`) from the latest snapshot of a mirror its run created (plan section 2.5): in the default VRF the IPAM network with its one pool range, then in one batch the DHCP scope, disabled and not authoritative, with the snapshot's lease time and DDNS settings (without a forward zone or a TTL) and its exclusions. Nothing is served; then the reservations that touch only the run's own objects (a reserved host per new reservation with its name and description, the run's hosts following the mirror, and their deletion without cascade when the mirror drops them); an `attach` to a person's host, options and filters stay rows of the diff. Refused before any write while a loss entry of the scope is open, a diff row needs a decision, or the snapshot's scope has other than one range, a lease time or DDNS settings Tenko refuses; the reservations are classified again after the scope is written, and a reservation row that needs a decision then refuses with the scope written and no reservation written. While the run's scope is disabled and nobody else changed it, a newer snapshot rebuilds it (removed, then created) in a later sitting than the one that prepared it; an unchanged snapshot writes nothing. An IPAM refusal names no object to the session. Every write is audited as its own kind. A person's request answers 501.",
    params(
        ("id" = String, Path, description = "Mirror identifier (UUID)"),
        ("cidr" = String, Path, description = "The scope's network with its length, the slash percent-encoded (`192.0.2.0%2F24`)")
    ),
    security(("session" = [])),
    responses(
        (status = 200, description = "Tenko's scope of the network, switched off", body = ScopePrepared),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, or a token was used; a takeover script's delegated session (`auth.delegation.refused`, `params.reason`): `run` without an open run, `plan` for a scope its plan does not prepare, `condition` once a person started the run's window or for a rebuild of a scope its own sitting prepared", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such mirror, for a delegated session not one its run created (`migrate.mirror.not_found`), no push yet, or no such scope (`migrate.mirror.no_snapshot`, `migrate.mirror.scope_not_found`); or the prefix of this prepare was removed between its two batches by a later sitting's prepare of the network, which made the scope (`ipam.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The scope is not ready, `detail` saying what to do: open loss entries (`migrate.takeover.losses`, `params.scope`, `params.count`), a diff row, a value of the snapshot or a change by someone else that the prepare does not take (`migrate.takeover.diff`, `params.item`), the run's scope switched on, or another Tenko scope of any VRF switched on at, around or inside the network, which `detail` does not name (`migrate.takeover.scope_enabled`, `params.item`); a prefix or a network not the run's at, around or inside the network (`ipam.prefix.overlap`), a scope not the run's on its prefix (`dhcp.scope.exists`), or a write the IPAM or DHCP rules refuse. A takeover holds the scope: `migrate.takeover.running`, `params.reason` (`job`: an open takeover, revert or restore job; `silencing`; `reverted`) and `params.scope`; nothing is written, or, when a takeover starts during a rebuild, the reservations already deleted stay deleted and the scope stays.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Another read of a stored snapshot held the node's one for 2 s (`migrate.mirror.busy`, `Retry-After`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "A person's request (`sys.not_implemented`): only a takeover run's session prepares", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "IPAM not configured (`ipam.unavailable`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn prepare_mirror_scope(
    State(app): State<AppState>,
    mirrors: Mirrors,
    configs: Configs,
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    who: Option<Extension<Authenticated>>,
    ipam: Result<Ipam, ApiError>,
    Path((id, cidr)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let route = ("POST", "/migrate/mirrors/{id}/scopes/{cidr}/prepare");
    let (id, scope) =
        mirror_and_scope(&app, &cx, &id, &cidr, Action::Create, ObjectKind::Takeover)?;
    let Some(sitting) = sitting(&cx, who)? else {
        return Err(not_implemented(route.0, route.1));
    };
    // ADR 0038: only a scope of the run's plan, before the snapshot is read.
    run_scope(auth, sitting.id, scope).await?;
    let service = service(mirrors, route.0, route.1)?;
    let (Ipam(ipam), config) = (ipam?, configs.get()?);
    let prepared = service
        .prepare(&cx, (&ipam, &config), &sitting, id, scope)
        .await;
    Ok(answered(prepared.map_err(unnamed)))
}

// ---------------------------------------------------------------------------------------
// Takeovers

#[utoipa::path(
    get,
    path = "/migrate/takeovers",
    tag = "migrate",
    operation_id = "list_takeovers",
    summary = "List takeover records",
    description = "Scope: `migrate.read`. The records of plan section 2.7, step 6, newest first (by id, which is the job's). One page reads at most 4,096 records: a page that stops there holds fewer than `limit` items and a `next_cursor`. A takeover script's delegated session is refused (`auth.delegation.refused`, `params.reason` `unlisted`).",
    params(PageParams, TakeoverFilters),
    responses(
        (status = 200, description = "A page of takeovers", body = Page<TakeoverItem>),
        (status = 400, description = "The request is malformed (`sys.invalid_query`, `sys.invalid_cursor`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`, or a takeover script's delegated session (`auth.delegation.refused`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn list_takeovers(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    filters: Filters,
) -> Result<Response, ApiError> {
    app.authorize(&cx.principal, Action::Read, &anywhere(ObjectKind::Takeover))?;
    filters.only(&["mirror", "scope"])?;
    let mirror: Option<MirrorId> = filters.parse("mirror")?;
    let scope = filters.cidr("scope")?;
    let page = filters.page()?;
    let limit = page.limit()?;
    let cursor_scope = filters.scope("migrate.takeovers");
    let before = page.key_cursor(cursor_scope)?;
    let view = page.read(app.store.as_ref()).await?;
    let revision = view.revision();
    let (items, next) = off_thread(move || {
        let keep = |row: &Takeover| {
            mirror.is_none_or(|mirror| row.mirror == mirror)
                && scope.is_none_or(|scope| row.scope == scope)
        };
        Ok(takeover_page(view.as_ref(), keep, before, limit)?)
    })
    .await?;
    let next = next.map(|key| encode_key_cursor(cursor_scope, &key));
    Ok(Json(Page::new(items, next, revision)).into_response())
}

/// The most records one page of `GET /migrate/takeovers` decodes, whatever its filters.
const TAKEOVERS_SCANNED: usize = 4_096;

/// Up to `limit` records that `keep`, newest first, from before the key `before`, and the key
/// to continue before: none when the table is read to its start. Reads at most `limit + 1`
/// records more than it skips, and never more than [`TAKEOVERS_SCANNED`].
fn takeover_page(
    view: &dyn tenko_store::ReadView,
    keep: impl Fn(&Takeover) -> bool,
    before: Option<Bytes>,
    limit: usize,
) -> Result<(Vec<TakeoverItem>, Option<Bytes>), tenko_store::StoreError> {
    let (mut items, mut last, mut scanned) = (Vec::new(), before, 0);
    loop {
        let range = match &last {
            Some(key) => KeyRange::all().before(key.clone()),
            None => KeyRange::all(),
        };
        let step = (limit + 1 - items.len()).min(TAKEOVERS_SCANNED - scanned);
        let rows = view.scan(TAKEOVERS.name(), range, step, true)?;
        let exhausted = rows.len() < step;
        for (key, versioned) in rows {
            scanned += 1;
            let row = TAKEOVERS.decode(&versioned.value)?;
            if keep(&row) {
                if items.len() == limit {
                    return Ok((items, last));
                }
                items.push(TakeoverItem::from(row));
            }
            last = Some(key);
        }
        if exhausted {
            return Ok((items, None));
        }
        if scanned == TAKEOVERS_SCANNED {
            return Ok((items, last));
        }
    }
}

#[utoipa::path(
    get,
    path = "/migrate/takeovers/{id}",
    tag = "migrate",
    operation_id = "get_takeover",
    summary = "Get a takeover record",
    description = "Scope: `migrate.read`. The record, with the fields of the list. A takeover script's delegated session is refused (`auth.delegation.refused`, `params.reason` `unlisted`).",
    params(("id" = String, Path, description = "Takeover identifier (UUID)")),
    responses(
        (status = 200, description = "The takeover", body = TakeoverItem),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`, or a takeover script's delegated session (`auth.delegation.refused`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such takeover (`migrate.takeover.not_found`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn get_takeover(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_id::<TakeoverId>("id", &id)?;
    app.authorize(&cx.principal, Action::Read, &takeover_object(id))?;
    let view = app.store.read(ReadConsistency::Local).await?;
    let (row, _) = view.get_typed(&TAKEOVERS, &id)?.ok_or_else(no_takeover)?;
    Ok(Json(TakeoverItem::from(row)).into_response())
}

/// `POST /migrate/takeovers/{id}/revert`: the person's confirmation.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RevertRequest {
    /// The takeover's run (`GET /migrate/runs/{id}`), typed by the person to confirm the
    /// revert.
    pub confirm: String,
    /// The state of the takeover the person reviewed (`GET /migrate/takeovers/{id}`), which
    /// names what the request starts: `silencing` the restore, `done` the revert.
    pub expect_state: RevertExpect,
}

/// The states of a takeover that `POST /migrate/takeovers/{id}/revert` starts a job for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RevertExpect {
    /// Its rollback failed: the restore job.
    Silencing,
    /// It is committed: the revert job.
    Done,
}

/// What `POST /migrate/takeovers/{id}/revert` answers when it started a job.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RevertAccepted {
    /// The job (`GET /jobs/{id}` shows its progress).
    pub job: JobId,
}

#[utoipa::path(
    post,
    path = "/migrate/takeovers/{id}/revert",
    tag = "migrate",
    operation_id = "revert_takeover",
    summary = "Revert a takeover",
    description = "Scope: `migrate.write` and `dhcp.write` on the takeover's scope, a person's interactive session; a takeover script's delegated session is refused (`auth.delegation.refused`, `params.reason` `unlisted`). The person confirms by typing the takeover's run in `confirm` and sends the takeover's state they reviewed in `expect_state`, which names what the request starts: `silencing` the restore, `done` the revert. When the takeover is in the other state by then, the request is refused with `params.reason` `moved` and starts nothing. For a takeover still `silencing` whose job has ended (its rollback failed), it starts one job of kind `migrate.takeover.restore` for every `silencing` takeover of the same window (the same run and `silencing_at`): the job puts back the lease rows and records the takeover jobs changed and ends each takeover `rolled_back`, and while it runs it holds their scopes and zones as a takeover job does. If the job fails, its error says why and the takeovers stay `silencing`; a new request starts a new job, which goes on from what is left. For a committed (`done`) takeover, it starts one job of kind `migrate.takeover.revert` for every takeover of the same window: the job switches Tenko's scopes of the window off in one write, waits until this node's DHCP server serves without them (at most 120 s), then marks each takeover `reverted`; leases and names stay. While it runs it holds the window's scopes and zones. If it fails or is canceled, the takeovers stay `done` and the scopes off, except that a revert refused at its first step, or canceled before that step wrote, leaves the scopes as they were, and that a scope of the window switched on while the job ran stays on; a new request starts again. A revert is refused while another Tenko scope answers addresses of one of the window's networks, and fails when one, or a scope of the window itself, is switched on before the job marks the takeovers. The revert does not start Windows, and no script does yet: sent before Windows serves every scope of the window, it leaves these scopes without a DHCP server from its first step until Windows answers, also when it fails or is canceled later. What a person does by hand stands in `deploy/windows/takeover/README.md`, section \"Going back by hand\": one path for every state of Tenko and Windows. A refusal's `detail` says what stands in the way and names that section. From `reverted` on, switching these scopes on in Tenko or deleting them is refused (`migrate.takeover.running`, `params.reason` `reverted`); a new window of the same run can take the networks over while that run is open, and this version refuses them to a new run. A window is refused when one of its records has no mirror left (neither its own nor its partner): Tenko no longer knows that record's Windows server. The person needs `dhcp.write` on the scope of every takeover of that window too; without it the request is refused with 403 and names none of the other scopes. A node with the DNS module off answers 501 with `params.reason` `modules`, except for a takeover that is `reverted` or `rolled_back`, which answers 409 there too; its DHCP server does not need that module. With the DHCP module off this path does not exist, like every path of that module: 404 `sys.route_not_found`, while the scopes stay stored as they are and answer again once the module is on.",
    params(("id" = String, Path, description = "Takeover identifier (UUID)")),
    request_body(content = RevertRequest, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 202, description = "The revert or the restore job was started", body = RevertAccepted),
        (status = 400, description = "The request is malformed, `confirm` is not the takeover's run (`sys.invalid_request`, `params.field` `confirm`), or `expect_state` is missing (`params.field` `expect_state`) or not `silencing` or `done`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, or `dhcp.write` on the takeover's scope or on any other scope of its window (the answer names none of them), a token was used, or a takeover script's delegated session (`auth.delegation.refused`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such takeover (`migrate.takeover.not_found`); a takeover of the window whose job record is gone and whose network has no prefix in the default VRF (`dhcp.scope.not_found`, `params.prefix`); the DHCP module is off (`sys.route_not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "A job of the window has not ended, or an open takeover, revert or restore job holds a scope of the window (`migrate.takeover.running`, `params.reason` `job`, `params.job`, `params.scope`); the takeover cannot be reverted (`migrate.takeover.state`, `params.reason`: `reverted` the window is reverted already, `rolled_back` the takeover rolled back, `window` its takeovers are not one committed window, each the newest of its scope, `renumbered` a scope's prefix has another network now, `params.scope`, `no_mirror` a takeover of the window has no mirror left (the finish or a person deleted them), `params.scope`, `moved` the takeover is not in the state `expect_state` names, or changed while the request was read, `params.row_state` the state it is in); another Tenko scope of any VRF at, around or inside a network of the window is switched on, which `detail` does not name; never the window's own scope (`migrate.takeover.scope_enabled`, `params.scope`); nothing is started", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "The DNS module is off on this node, so the job's steps do not run (`sys.not_implemented`, `params.reason` `modules`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
#[allow(
    clippy::result_large_err,
    reason = "the check's error is the CodedError of the API, handed on to problem details as it is"
)]
async fn revert_takeover(
    State(app): State<AppState>,
    (engine, calls): (Option<Extension<JobEngine>>, Calls),
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    body: Result<ApiJson<RevertRequest>, ApiError>,
) -> Result<Response, ApiError> {
    let id = parse_id::<TakeoverId>("id", &id)?;
    app.authorize(&cx.principal, Action::Update, &takeover_object(id))?;
    let view = app.store.read(ReadConsistency::Local).await?;
    let (row, _) = view.get_typed(&TAKEOVERS, &id)?.ok_or_else(no_takeover)?;
    let prefix = row_prefix(view.as_ref(), &row)?;
    app.authorize(&cx.principal, Action::Update, &scope_of_row(prefix))?;
    let ApiJson(body) = body?;
    if row.run.map(|run| run.to_string()) != Some(body.confirm) {
        return Err(invalid("confirm", "`confirm` is not the takeover's run"));
    }
    // The state the person reviewed names the operation: a request decided on another one
    // starts nothing. No request names a takeover rolled back or reverted, so it answers so
    // here, whatever was reviewed and also with the DNS module off.
    let reviewed = match body.expect_state {
        RevertExpect::Silencing => TakeoverState::Silencing,
        RevertExpect::Done => TakeoverState::Done,
    };
    if row.state != reviewed {
        return Err(ApiError::from_coded_error(revert::moved(row.state)));
    }
    let route = ("POST", "/migrate/takeovers/{id}/revert");
    // The steps are registered with the calls: without them the job could not run.
    let (Some(Extension(engine)), Some(_)) = (engine, calls) else {
        let mut off = not_implemented(route.0, route.1).coded_error().clone();
        // The DHCP module is on: without it this route is not registered.
        off.detail = format!(
            "the DNS module is off on this node: a revert needs it, Tenko's DHCP server does \
             not. {BY_HAND}"
        );
        return Err(ApiError::from_coded_error(
            off.with_param("reason", "modules"),
        ));
    };
    // The window's every scope, judged as the `{id}` row's: a refusal names none of them.
    let allowed = |prefix: Option<PrefixId>| {
        let object = prefix.map_or(NO_SCOPE, scope_object);
        app.authorize(&cx.principal, Action::Update, &object)
            .map_err(|denied| {
                let mut denied = denied.coded_error().clone();
                "the takeover's window holds a scope outside your rights"
                    .clone_into(&mut denied.detail);
                denied
            })
    };
    // A `silencing` row is restored; a request decided on one never reverts its window, also
    // when it committed or was restored before the request got the start lock.
    let job = if row.state == TakeoverState::Silencing {
        match restore::submit(&engine, &cx, id, &allowed).await {
            Ok(Some(job)) => Ok(job),
            Ok(None) => Err(revert::changed(app.store.as_ref(), id).await),
            Err(error) => Err(error),
        }
    } else {
        revert::submit(&engine, &cx, id, &allowed).await
    };
    let job = job.map_err(ApiError::from_coded_error)?;
    Ok((StatusCode::ACCEPTED, Json(RevertAccepted { job })).into_response())
}

fn no_takeover() -> ApiError {
    let detail = "no such takeover";
    ApiError::from_coded_error(CodedError::new(
        tenko_core::migrate::codes::TAKEOVER_NOT_FOUND,
        404,
        detail,
    ))
}

/// Tenko's scope of a takeover row: the prefix its job targeted; none without the job's record.
fn row_prefix(
    view: &dyn tenko_store::ReadView,
    row: &Takeover,
) -> Result<Option<PrefixId>, tenko_store::StoreError> {
    Ok((view.get_typed(&JOBS, &row.job)?)
        .and_then(|(job, _)| job.spec.targets.first().copied())
        .filter(|target| target.kind == ObjectKind::Prefix)
        .map(|target| PrefixId::from_uuid(target.id)))
}

/// A scope no grant reaches, for a takeover whose network has no prefix: only a global right
/// covers it.
const NO_SCOPE: tenko_core::ObjectRef =
    tenko_core::ObjectRef::new(ObjectKind::DhcpScope, uuid::Uuid::nil());

/// The object of the scope's right, as a scoped grant reaches it; every scope without a prefix.
fn scope_of_row(prefix: Option<PrefixId>) -> tenko_core::ObjectRef {
    prefix.map_or_else(|| anywhere(ObjectKind::DhcpScope), scope_object)
}

/// Runs a read that covers many rows off the async threads.
async fn off_thread<T: Send + 'static>(
    read: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(read)
        .await
        .map_err(|_| ApiError::from_coded_error(CodedError::internal("the read was interrupted")))?
}

/// One lease of a reverted takeover's scope.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TakeoverLease {
    /// The address.
    #[schema(value_type = String, example = "192.0.2.10")]
    pub addr: Ipv4Addr,
    /// The client as `Get-DhcpServerv4Lease` shows it: the client identifier without its
    /// first octet, else the hardware address, as lowercase hex pairs joined by `-`; null
    /// without either.
    pub client: Option<String>,
    /// When the lease ends.
    pub ends: Timestamp,
}

/// A page of `GET /migrate/takeovers/{id}/leases`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TakeoverLeases {
    /// The leases, in address order.
    pub items: Vec<TakeoverLease>,
    /// The cursor of the next page; null on the last page.
    pub next_cursor: Option<String>,
    /// The leases of the scope on every page.
    pub total: usize,
}

#[utoipa::path(
    get,
    path = "/migrate/takeovers/{id}/leases",
    tag = "migrate",
    operation_id = "list_takeover_leases",
    summary = "List the leases of a reverted takeover",
    description = "Scope: `migrate.read` and `dhcp.read` on the takeover's scope. The active leases Tenko holds in the scope of a reverted takeover, read from the store and not from the DHCP server. Each page is read in one consistent view that shows this takeover as the scope's last one, `reverted`, with Tenko's scope switched off; else nothing is listed. The revert is sent last, when Windows serves every scope of the window, so this list comes too late to give Windows the leases before it is turned on. Until the revert, `GET /dhcp/leases` with the filters `scope` (the scope's `prefix`) and `state` `active` lists them, also while the scope is switched off, on a node that runs its dhcp role. Audited as `dhcp.lease.read` before the page is answered. A takeover script's delegated session reads only a takeover of its own run, after a person started the run's window; any other id answers 404, whether or not such a takeover exists.",
    params(
        ("id" = String, Path, description = "Takeover identifier (UUID)"),
        ("limit" = Option<u32>, Query, description = "Page size, 1 to 1,000 (default 100)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous page's `next_cursor`")
    ),
    responses(
        (status = 200, description = "A page of leases", body = TakeoverLeases),
        (status = 400, description = "The request is malformed (`sys.invalid_request`, `sys.invalid_query`), or the cursor is not of this takeover (`sys.invalid_cursor`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read` or `dhcp.read` on the takeover's scope; a delegated session before the run's window (`auth.delegation.refused`, `params.reason` `condition`) or whose run is not open (`run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such takeover, or for a delegated session not one of its run (`migrate.takeover.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The takeover is not the scope's last one reverted with the scope switched off, or the scope is gone (`migrate.takeover.state`, `params.reason` `not_reverted`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "The store did not answer for the audit record, and nothing is listed (`sys.store.no_quorum`, `sys.store.timeout`, `sys.store.shutting_down`, `sys.store.stopped`): if the request was a change, it may have been made; read it before you try again", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn list_takeover_leases(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    filters: Filters,
) -> Result<Response, ApiError> {
    let id = parse_id::<TakeoverId>("id", &id)?;
    app.authorize(&cx.principal, Action::Read, &takeover_object(id))?;
    // One view for the row, the check and the leases: a scope switched on again answers no page.
    let view = app.store.read(ReadConsistency::Linearizable).await?;
    let (row, _) = view.get_typed(&TAKEOVERS, &id)?.ok_or_else(no_takeover)?;
    let prefix = row_prefix(view.as_ref(), &row)?;
    // It guards a future role or grant with `migrate.read` but not `dhcp.read` on the scope:
    // none exists today, since only a global or unscoped `operator` or `admin` reads a takeover.
    app.authorize(&cx.principal, Action::Read, &scope_of_row(prefix))?;
    filters.only(&[])?;
    let page = filters.page()?;
    let limit = page.limit()?;
    let scope = CursorScope::new("migrate.takeovers.leases").with(&id.to_string());
    let after: Option<Ipv4Addr> = page.cursor(scope)?;
    let leases = off_thread(move || reverted_leases(view.as_ref(), &row, prefix)).await?;
    let total = leases.len();
    let mut items: Vec<_> = (leases.into_iter())
        .filter(|lease| after.is_none_or(|after| lease.addr > after))
        .take(limit + 1)
        .collect();
    let more = items.len() > limit;
    items.truncate(limit);
    let next = (items.last())
        .filter(|_| more)
        .map(|last| encode_cursor(scope, &last.addr));
    let mut draft = AuditDraft::success(LEASE_READ, vec![takeover_object(id)])
        .with_context("read", "takeover")
        .with_context("takeover", id.to_string())
        .with_context("rows", items.len().to_string());
    for (key, value) in [
        ("limit", limit.to_string()),
        ("after", after.map(|at| at.to_string()).unwrap_or_default()),
    ] {
        draft = draft.with_context(format!("filter.{key}"), value);
    }
    let mut batch = WriteBatch::for_request(&cx);
    batch.audit(draft);
    // Stored before the answer: a page whose read is not on record is not given.
    app.store.propose(batch).await?;
    let leases = TakeoverLeases {
        items,
        next_cursor: next,
        total,
    };
    Ok(Json(leases).into_response())
}

/// The `Active` lease rows of `row`'s scope in address order, when `view` shows `row` governing
/// the scope as `Reverted` and Tenko's scope switched off; else 409 `not_reverted`.
fn reverted_leases(
    view: &dyn tenko_store::ReadView,
    row: &Takeover,
    prefix: Option<PrefixId>,
) -> Result<Vec<TakeoverLease>, ApiError> {
    let governing = tenko_dhcp::config::governing_row(view, row.scope)?;
    let reverted = governing.is_some_and(|(governing, _)| {
        governing.id == row.id && governing.state == TakeoverState::Reverted
    });
    let off = match prefix {
        Some(prefix) => {
            (view.get_typed(&SCOPES, &prefix)?).is_some_and(|(scope, _)| !scope.enabled)
        }
        None => false,
    };
    let vrf = match prefix {
        Some(prefix) => (view.get_typed(&PREFIXES, &prefix)?).map(|(prefix, _)| prefix.vrf),
        None => None,
    };
    let (true, true, Some(vrf), IpNet::V4(net)) = (reverted, off, vrf, row.scope) else {
        let detail =
            "the takeover is not the scope's last one reverted with the scope switched off";
        return Err(ApiError::from_coded_error(
            CodedError::new(tenko_core::migrate::codes::TAKEOVER_STATE, 409, detail)
                .with_param("reason", "not_reverted"),
        ));
    };
    let range = KeyRange::between(
        LEASES.key(&(vrf, net.network())),
        LEASES.key(&(vrf, net.broadcast())),
    );
    let rows = view.scan_typed(&LEASES, range, usize::MAX, false)?;
    Ok((rows.into_iter())
        .filter(|(_, lease, _)| lease.state == BindingState::Active)
        .map(|(_, lease, _)| TakeoverLease {
            addr: lease.addr,
            client: windows_key(&lease.client.identity()).map(|key| {
                let pairs: Vec<String> = key.iter().map(|octet| format!("{octet:02x}")).collect();
                pairs.join("-")
            }),
            ends: lease.ends,
        })
        .collect())
}

// ---------------------------------------------------------------------------------------
// Runs

/// `GET /migrate/runs/{id}`: an open takeover run with its plan and its window's jobs.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RunView {
    /// The run.
    #[serde(flatten)]
    pub run: RunRecord,
    /// The plan as its first sitting's approval fixed it.
    pub plan: TakeoverPlan,
    /// One entry per takeover job of the window, in the window's order (at most one per plan
    /// scope); empty before the start.
    pub takeover: Vec<Entry>,
    /// What the window's adoptions skipped; null before a window job's adoption (step index 2)
    /// is done.
    pub skipped: Option<Skipped>,
}

/// What the silencing notice answers: the window's stored values.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NoticeAccepted {
    /// When the notice was accepted, by Tenko's clock.
    pub silencing_at: Timestamp,
    /// The window's one deadline: past it every job of the window rolls back.
    pub deadline: Timestamp,
    /// `deadline` minus `silencing_at`, in seconds.
    pub budget_secs: u64,
    /// Per window mirror, the interface bindings a rollback restores.
    #[schema(value_type = BTreeMap<String, Vec<IrBinding>>)]
    pub restore: BTreeMap<MirrorId, Vec<IrBinding>>,
}

/// `POST /migrate/runs/{id}/silence`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SilenceRequest {
    /// The person's word on the window, kept as `note` in the commit's audit record
    /// `migrate.takeover.silence`: at most 4,096 bytes, without a control character or a
    /// character that hides or reorders text.
    #[serde(default)]
    pub note: Option<String>,
}

/// What the silence call answers: each takeover record of the window after it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WindowSilenced {
    /// The records, in the window's order.
    pub takeovers: Vec<SilencedTakeover>,
}

/// A takeover record after the silence call.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SilencedTakeover {
    /// The scope.
    #[schema(value_type = String, example = "192.0.2.0/24")]
    pub scope: IpNet,
    /// The record (its job's id).
    pub id: TakeoverId,
    /// Where it stands: `done` after the commit.
    pub state: TakeoverState,
    /// The commit's counts.
    pub counts: TakeoverCounts,
}

/// The authentication service, which keeps the runs, or the `501` stub answer without it.
fn runs_of(
    auth: Option<Extension<Arc<AuthService>>>,
    method: &str,
    path: &str,
) -> Result<Arc<AuthService>, ApiError> {
    auth.map(|Extension(auth)| auth)
        .ok_or_else(|| not_implemented(method, path))
}

#[utoipa::path(
    get,
    path = "/migrate/runs/{id}",
    tag = "migrate",
    operation_id = "get_run",
    summary = "Get a takeover run",
    description = "Scope: `migrate.read`. An open run of a takeover script (ADR 0038): its sittings, its mirrors, its plan and its window, with one entry per takeover job of the window (`takeover`, the job's state and step, the state of its takeover record and of Tenko's scope) and what their adoptions skipped (`skipped`), all read in one view. A run's delegated session reads its own run only; any other id answers 404, whether or not such a run exists.",
    params(("id" = String, Path, description = "Run identifier (UUID): the `delegation` of the collect")),
    responses(
        (status = 200, description = "The run", body = RunView),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`; a delegated session whose run is not open (`auth.delegation.refused`, `params.reason` `run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such open run, or for a delegated session not its own (`migrate.run.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "No authentication service (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn get_run(
    State(app): State<AppState>,
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    app.authorize(&cx.principal, Action::Read, &anywhere(ObjectKind::Takeover))?;
    let id = parse_id::<DelegationId>("id", &id)?;
    runs_of(auth, "GET", "/migrate/runs/{id}")?;
    let node = app.platform.node.id.unwrap_or(NodeId(1));
    let view = app.store.read(ReadConsistency::Local).await?;
    // Off the async threads: after the commit a read covers every lease row of the window's
    // finished scopes. The run, its plan and its jobs come from the one view.
    let run = off_thread(move || {
        let (run, _) = view.get_typed(&RUNS, &id)?.ok_or(NO_RUN)?;
        let (plan, _) = view.get_typed(&RUN_PLANS, &id)?.ok_or(NO_RUN)?;
        let window = run_view(view.as_ref(), &run, node)?;
        Ok(RunView {
            run,
            plan,
            takeover: window.takeover,
            skipped: window.skipped,
        })
    });
    Ok(Json(run.await?).into_response())
}

const NO_RUN: AuthError = AuthError::NoObject {
    code: tenko_core::migrate::codes::RUN_NOT_FOUND,
};

/// One item a window's adoption skipped.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SkippedRow {
    /// The scope.
    #[schema(value_type = Option<String>, example = "192.0.2.0/24")]
    pub scope: Option<IpNet>,
    /// A lease's address, a name, or a PTR's owner.
    pub item: String,
    /// The skip code; null when the adoption's causes are missing ("cause missing"). An item
    /// skipped for two reasons is listed under each.
    pub code: Option<String>,
}

/// A page of `GET /migrate/runs/{id}/skipped`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SkippedPage {
    /// The items, in the window's order of jobs, then each adoption's order.
    pub items: Vec<SkippedRow>,
    /// The cursor of the next page; null on the last page.
    pub next_cursor: Option<String>,
    /// The items whose cause is missing, in the whole window; a `code` filter does not list them.
    /// An adoption output or a job record that does not decode is not counted: the run's view
    /// (`GET /migrate/runs/{id}`) shows the first as `skipped.by_code` null and the second as
    /// a `takeover` entry in the state `missing`.
    pub unknown: usize,
}

#[utoipa::path(
    get,
    path = "/migrate/runs/{id}/skipped",
    tag = "migrate",
    operation_id = "list_run_skipped",
    summary = "List what a takeover window's adoptions skipped",
    description = "Scope: `migrate.read`. The items each finished adoption of the run's window skipped, with their skip code, for every window job whose adoption is done, all read in one view. A cursor holds the adoptions done at its page: once another adoption is done, or the window is replaced, it is refused (`sys.invalid_cursor`) and the list is read again from its first page. A run's delegated session reads its own run only, after a person started the run's window; any other id answers 404, whether or not such a run exists.",
    params(
        ("id" = String, Path, description = "Run identifier (UUID)"),
        ("code" = Option<String>, Query, description = "Only the items skipped with this code"),
        ("limit" = Option<u32>, Query, description = "Page size, 1 to 1,000 (default 100)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous page's `next_cursor`, with the same `code`")
    ),
    responses(
        (status = 200, description = "A page of skipped items", body = SkippedPage),
        (status = 400, description = "The request is malformed (`sys.invalid_request`, `sys.invalid_query`), or the cursor is not of this run and filter, or an adoption was done since its page (`sys.invalid_cursor`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.read`; a delegated session before the run's window (`auth.delegation.refused`, `params.reason` `condition`) or whose run is not open (`run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such open run, or for a delegated session not its own (`migrate.run.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "No authentication service (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn list_run_skipped(
    State(app): State<AppState>,
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    filters: Filters,
) -> Result<Response, ApiError> {
    app.authorize(&cx.principal, Action::Read, &anywhere(ObjectKind::Takeover))?;
    let id = parse_id::<DelegationId>("id", &id)?;
    runs_of(auth, "GET", "/migrate/runs/{id}/skipped")?;
    filters.only(&["code"])?;
    let page = filters.page()?;
    let limit = page.limit()?;
    let code = filters.get("code")?.map(str::to_owned);
    let scope = filters.scope("migrate.runs.skipped").with(&id.to_string());
    let view = app.store.read(ReadConsistency::Local).await?;
    let read = off_thread(move || {
        let (run, _) = view.get_typed(&RUNS, &id)?.ok_or(NO_RUN)?;
        let done = adoptions(view.as_ref(), &run)?;
        // The cursor is bound to the adoptions done at its page: one done since would hold
        // items before the cursor that its pages never showed.
        let scope = (done.iter()).fold(scope, |scope, done| scope.with(&done.job.to_string()));
        let after: Option<(JobId, usize)> = page.cursor(scope)?;
        let start = match after {
            Some((job, _)) => (done.iter().position(|done| done.job == job))
                .ok_or_else(crate::list::invalid_cursor)?,
            None => 0,
        };
        let (mut items, mut next) = (Vec::new(), None);
        'jobs: for adoption in &done[start..] {
            let skip = (after.filter(|(job, _)| *job == adoption.job)).map_or(0, |(_, at)| at);
            let rows = adoption.rows(code.as_deref()).into_iter().enumerate();
            for (at, (item, code)) in rows.skip(skip) {
                if items.len() == limit {
                    next = Some(encode_cursor(scope, &(adoption.job, at)));
                    break 'jobs;
                }
                items.push(SkippedRow {
                    scope: adoption.scope,
                    item: item.to_owned(),
                    code: code.map(str::to_owned),
                });
            }
        }
        Ok(SkippedPage {
            items,
            next_cursor: next,
            unknown: done.iter().map(Adoption::unknown).sum(),
        })
    });
    Ok(Json(read.await?).into_response())
}

#[utoipa::path(
    post,
    path = "/migrate/runs/{id}/close",
    tag = "migrate",
    operation_id = "close_run",
    summary = "Close a takeover run",
    description = "Scope: `migrate.write`, an interactive session that signed in within five minutes. A person decides that the run is over, done or abandoned: its record and plan are deleted and the delegated sessions of its sittings end, so that its domain takes a new run, with any plan. Refused while a takeover or revert job its delegated session started, or a person's revert of its window, is not final, a mirror of the run exists, or an unserved zone the run created (a served one is what the run produced and does not count). Audited as `migrate.run.close`.",
    params(("id" = String, Path, description = "Run identifier (UUID)")),
    security(("session" = [])),
    responses(
        (status = 204, description = "Closed"),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, a token was used, or the sign-in is older than five minutes (`auth.step_up_required`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such open run (`migrate.run.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "A takeover or revert job of the run is not final, or a mirror of the run or an unserved zone it created exists; `params.jobs` names the jobs, `params.mirrors` the mirrors and `params.zones` the zones, comma-separated, the jobs checked first (`migrate.run.busy`); or the run changed meanwhile: a sitting joined or a takeover started (`auth.conflict`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "No authentication service (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn close_run(
    State(app): State<AppState>,
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    app.authorize(
        &cx.principal,
        Action::Delete,
        &anywhere(ObjectKind::Takeover),
    )?;
    let id = parse_id::<DelegationId>("id", &id)?;
    super::needs_a_fresh_session(auth.clone(), &cx, "/migrate/runs/{id}/close").await?;
    let runs = runs_of(auth, "POST", "/migrate/runs/{id}/close")?;
    let view = app.store.read(ReadConsistency::Local).await?;
    let (_, revision) = view
        .get_typed(&tenko_core::migrate::tables::RUNS, &id)?
        .ok_or(AuthError::NoObject {
            code: tenko_core::migrate::codes::RUN_NOT_FOUND,
        })?;
    let jobs = open_run_jobs(view.as_ref(), id)?;
    if !jobs.is_empty() {
        return Err(AuthError::RunBusy {
            mirrors: String::new(),
            zones: String::new(),
            jobs: jobs.join(","),
        }
        .into());
    }
    // The close expects the revision these jobs were read at: a takeover started since puts
    // the run row, so the close fails instead of ending a run with a job in flight.
    runs.close_run(&cx, id, revision).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The run's takeover and revert jobs that are not final: those its delegated session
/// created, and a person's revert of the run's window. A cleanup job
/// (`migrate.takeover.cleanup`) does not count: it needs no session.
fn open_run_jobs(
    view: &dyn tenko_store::ReadView,
    run: DelegationId,
) -> Result<Vec<String>, tenko_store::StoreError> {
    use tenko_core::migrate::jobs::{REVERT, TAKEOVER};
    let kinds = [TAKEOVER, REVERT].map(tenko_jobs::JobKind::from_static);
    let mut open = Vec::new();
    // By the state index: only the jobs not yet final are read, never the whole history.
    for job in tenko_jobs::query::open_jobs(view, &kinds)? {
        let ours = job.created.by.delegation() == Some(run)
            || (job.spec.kind.as_str() == REVERT && revert::run_of(view, &job)? == Some(run));
        if ours {
            open.push(job.id.to_string());
        }
    }
    Ok(open)
}

/// `POST /migrate/runs/{id}/window`: the configurations a person binds.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowStart {
    /// For each DHCP server of the plan the run's mirror of it and the configuration hash the
    /// person was shown (`last_hash` of `GET /migrate/mirrors/{id}`), and no other entry.
    pub mirrors: Vec<WindowEntry>,
}

#[utoipa::path(
    post,
    path = "/migrate/runs/{id}/window",
    tag = "migrate",
    operation_id = "start_run_window",
    summary = "Start a takeover run's window",
    description = "Scope: `migrate.write`, an interactive session that signed in within five minutes. A person starts the window of a takeover run (ADR 0038): for each DHCP server of the plan the run's mirror and the configuration hash the person was shown, which must be the stored one and the newest push this controller took since its start, with no open loss entry; the two mirrors of a two-server plan paired with each other; and every zone of the plan created by the run. From then on the run's delegated session creates no mirror and no zone; the script's phase 4 checks the bound configurations before any change. A later call replaces the window, with no takeover job in it, once every takeover job of the window rolled back, was canceled, or succeeded and was reverted; the run's close ends it. Audited as `migrate.run.window`.",
    params(("id" = String, Path, description = "Run identifier (UUID)")),
    request_body(content = WindowStart, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 204, description = "Started"),
        (status = 400, description = "The request is malformed or has a field the body does not know (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, a token was used, the sign-in is older than five minutes (`auth.step_up_required`), or a takeover script's delegated session (`auth.delegation.refused`, `params.reason` `unlisted`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such open run (`migrate.run.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The run is not ready, `detail` says what to do (`migrate.run.binding`, `params.reason`: `missing` a server without its run mirror or without an entry for it; `hash` a hash that is not the stored one, or not that of the newest push this controller took since its start and within the mirror's stale time; `losses` open loss entries; `pair` mirrors not paired with each other; each with `params.server`; `extra` an entry that names no run mirror of the plan, or a second entry for one, with the plan's number of DHCP servers in `params.servers`; `zones` a plan zone the run did not create, `params.zone`); a takeover job of the window that is not final, committed and not reverted, failed or gone keeps the window (`migrate.run.busy`, `params.jobs` names the window's jobs not rolled back, canceled or reverted); or the run changed meanwhile (`auth.conflict`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "No authentication or mirror service (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn start_run_window(
    State(app): State<AppState>,
    mirrors: Mirrors,
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<WindowStart>,
) -> Result<Response, ApiError> {
    let route = ("POST", "/migrate/runs/{id}/window");
    app.authorize(
        &cx.principal,
        Action::Update,
        &anywhere(ObjectKind::Takeover),
    )?;
    let id = parse_id::<DelegationId>("id", &id)?;
    super::needs_a_fresh_session(auth.clone(), &cx, route.1).await?;
    let auth = runs_of(auth, route.0, route.1)?;
    let service = service(mirrors, route.0, route.1)?;
    // What this controller holds of each run mirror: its row, the newest push's hash, the losses.
    let mut pushed = std::collections::BTreeMap::new();
    let (record, _) = auth.run(id).await?;
    // The window's jobs that leave Windows as it was: rolled back, canceled, or succeeded and
    // reverted. Any other (open, committed, failed or without a record) keeps the window.
    let view = app.store.read(ReadConsistency::Local).await?;
    let window = record
        .window
        .as_ref()
        .map_or(&[][..], |window| &window.jobs);
    let mut released = Vec::new();
    for job in window {
        let state = (view.get_typed(&JOBS, job)?).map(|(job, _)| job.state);
        let reverted = || -> Result<bool, tenko_store::StoreError> {
            let row = view.get_typed(&TAKEOVERS, &TakeoverId::for_job(*job))?;
            Ok(row.is_some_and(|(row, _)| row.state == TakeoverState::Reverted))
        };
        let free = match state {
            Some(JobState::RolledBack | JobState::Canceled) => true,
            Some(JobState::Succeeded) => reverted()?,
            _ => false,
        };
        if free {
            released.push(*job);
        }
    }
    drop(view);
    for entry in record.mirrors {
        let item = match service.get(entry.mirror).await {
            Err(MirrorError::NotFound(_)) => continue,
            found => found?,
        };
        let hash = (service.newest(entry.mirror, item.mirror.token)).map(|n| n.hash.clone());
        pushed.insert(entry.mirror, (item.mirror, hash, item.losses_open));
    }
    auth.bind_window(&cx, id, (&body.mirrors, &released), &pushed)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[utoipa::path(
    delete,
    path = "/migrate/runs/{id}/scopes/{cidr}",
    tag = "migrate",
    operation_id = "remove_run_scope",
    summary = "Remove a run's switched-off scope",
    description = "Scope: `migrate.write`, an interactive session. Removes the disabled DHCP scope that a takeover run prepared for a network of its plan: first the run's own reservations of the network (the hosts, interfaces and addresses the run made and nobody else changed; a person's address or interface on a run host keeps it), then the scope, then its IPAM prefix with the ranges the run created, without cascade: an address of someone else moves to the prefix around it, or the removal stops with the scope gone and the prefix kept, which serves nothing. The run's delegated session (ADR 0038) removes it within five minutes of its approval, in a later sitting than the one that prepared it, and only while nobody else changed it: the scope, the prefix and their ranges (deleted ones too), addresses and exclusions are as the run wrote them, with no option set, pool setting or policy, and no active lease; an IPAM refusal names no object to it. A person removes any disabled scope of the run. Audited as the scope's and the prefix's deletion.",
    params(
        ("id" = String, Path, description = "Run identifier (UUID)"),
        ("cidr" = String, Path, description = "The scope's network with its length, the slash percent-encoded (`192.0.2.0%2F24`)")
    ),
    security(("session" = [])),
    responses(
        (status = 204, description = "Removed"),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `migrate.write`, or a token was used; `auth.delegation.refused` with `params.reason` `plan` for a network the run's plan does not prepare, and for its delegated session `condition` past five minutes after its approval or for a scope its own sitting prepared, or `run` without an open run", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such open run (`migrate.run.not_found`), or the network has no prefix or scope the run created (`dhcp.scope.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The scope is enabled, or for a delegated session someone else changed it; `params.item` names the network or the kind of object, `detail` what to do (`migrate.takeover.scope_enabled`); or an address of someone else holds the prefix (`ipam.in_use`). A takeover holds the scope: `migrate.takeover.running`, `params.reason` (`job`: an open takeover, revert or restore job; `silencing`; `reverted`) and `params.scope`; nothing is written, or, when a takeover starts during the removal, the reservations already deleted stay deleted and the scope stays.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "The server runs no mirror service (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "IPAM not configured (`ipam.unavailable`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn remove_run_scope(
    State(app): State<AppState>,
    mirrors: Mirrors,
    configs: Configs,
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    who: Option<Extension<Authenticated>>,
    ipam: Result<Ipam, ApiError>,
    Path((id, cidr)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let route = ("DELETE", "/migrate/runs/{id}/scopes/{cidr}");
    app.authorize(
        &cx.principal,
        Action::Delete,
        &anywhere(ObjectKind::Takeover),
    )?;
    let run = parse_id::<DelegationId>("id", &id)?;
    let cidr = parse_cidr(&cidr)?;
    let sitting = sitting(&cx, who)?;
    run_scope(auth, run, cidr).await?;
    let service = service(mirrors, route.0, route.1)?;
    let (Ipam(ipam), config) = (ipam?, configs.get()?);
    let removed = service
        .remove(&cx, (&ipam, &config), (run, sitting.as_ref()), cidr)
        .await;
    removed.map_err(|error| {
        if sitting.is_some() {
            unnamed(error)
        } else {
            error
        }
    })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------------------
// The calls of a run's window (ADR 0038): its delegated session's only

/// The notice and the silence call of every run on this node, which the server adds as a
/// request extension once the takeover job's steps are registered with the engine; without
/// it the start, the notice and the silence call answer 501, so nothing can start.
type Calls = Option<Extension<Arc<Silence>>>;

/// The run of a window call and the calls, in this order: the right on takeovers; the
/// session's own run (403 `migrate.run.session_only` to a person; the allow-list refused
/// another run with 404 and a run without a window with 403 `condition` before any handler);
/// the calls, else 501.
fn window_call(
    app: &AppState,
    (cx, who): (&RequestCtx, Option<Extension<Authenticated>>),
    raw: &str,
    action: Action,
    calls: Calls,
    (method, path): (&str, &str),
) -> Result<(DelegationId, Arc<Silence>), ApiError> {
    app.authorize(&cx.principal, action, &anywhere(ObjectKind::Takeover))?;
    let id = parse_id::<DelegationId>("id", raw)?;
    let Some(sitting) = sitting(cx, who)? else {
        let detail = "only a takeover script's delegated session makes this call, for its own run";
        return Err(ApiError::from_coded_error(
            CodedError::new(tenko_core::migrate::codes::RUN_SESSION_ONLY, 403, detail)
                .with_title("Only a takeover script's session"),
        ));
    };
    if sitting.id != id {
        return Err(AuthError::NoObject {
            code: tenko_core::migrate::codes::RUN_NOT_FOUND,
        }
        .into());
    }
    let calls = calls.ok_or_else(|| not_implemented(method, path))?;
    Ok((id, calls.0))
}

/// Refuses a body on a call that takes none (400 `sys.invalid_request`); the body is never
/// read back to the caller or logged.
fn no_body(body: &Bytes) -> Result<(), ApiError> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(invalid("body", "this call takes no body"))
    }
}

/// The 403 line every window call shares.
const WINDOW_CALL_403: &str = "The principal lacks the scope `migrate.write`; a person (`migrate.run.session_only`); a takeover script's delegated session before a person started its run's window (`auth.delegation.refused`, `params.reason` `condition`) or whose run is not open (`run`)";

#[utoipa::path(
    post,
    path = "/migrate/runs/{id}/takeover",
    tag = "migrate",
    operation_id = "start_run_takeover",
    summary = "Start the takeover jobs of a run's window",
    description = "A takeover script's delegated session (ADR 0038) only, for its own run, once a person started the run's window, and only for a plan with the operation `takeover`; a person is refused. Starts one takeover job per plan scope that has none in the window yet, each in one write with the run row that lists it; the scope's own row is written again unchanged, so that a change of the scope that read it before the start is refused. A scope that has a window job, in any state, is answered from it and started no more in this window, so a repeated call converges. Each job checks the scope, waits for a push of each mirror of the scope that is newer than the start and carries the configuration the window bound (the source still answers), adopts its leases and names, and then waits for the silence call. An `Idempotency-Key` is not stored with the jobs. Without the takeover job's steps on this node (the DHCP and DNS modules) it answers 501 and starts nothing.",
    params(("id" = String, Path, description = "Run identifier (UUID)")),
    security(("session" = [])),
    responses(
        (status = 200, description = "Every plan scope had a window job, or the plan has no scope: nothing was started, and no refusal of this node (`migrate.takeover.running` without `params.scope`) is given; the window's jobs", body = Started),
        (status = 202, description = "Jobs were started; every job of the window. A job whose check refuses the scope fails before anything is written: the run's view shows the code, and `GET /jobs/{id}` the text and the params: `migrate.takeover.diff` (`params.item`, the first 20, and `params.count`) while a reservation is not written, while a policy of Tenko's that counts for the scope is switched on, or while an option, a range, a lease time, a MAC filter or the DDNS settings would make Tenko serve a client otherwise than Windows does; `migrate.takeover.zone` (`params.zone`, `params.reason` `not_primary`, `not_flipped` or `no_dhcp_updates`) while a zone the clients' names go to is missing, not primary or takes no DHCP updates. The text says what to do and how to go on: the same window, a new run, or the network stays in Windows", body = Started),
        (status = 400, description = "The request is malformed or has a body (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = WINDOW_CALL_403, body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such open run, or not the session's own (`migrate.run.not_found`); no window mirror's snapshot holds a plan scope (`migrate.mirror.scope_not_found`, `params.mirror`, `params.scope`); no Tenko scope of the network (`dhcp.scope.not_found`, `params.prefix`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "A takeover holds the scope (`migrate.takeover.running`, `params.reason` `job` with `params.job`, `silencing` or `done`: an earlier takeover of the network is committed, so go back by hand first, with the revert as the last step (`deploy/windows/takeover/README.md`); `params.scope`); this node would not run the window's steps to their end (`migrate.takeover.running` without `params.scope`: `params.reason` `module` when the installation's stored modules lack the DHCP or the DNS module, `update` while an installed update waits for its restart or its confirmation, `role` while this node does not run both the dhcp and the dns role, while its dhcp role has no IPv4 `relay` or `direct` listener, so that it gives no DHCPv4 address, or while that role is still starting; the notice and the silence call ask the same); Tenko's scope is switched on, or another Tenko scope of any VRF is switched on at, around or inside the network, which `detail` does not name (`migrate.takeover.scope_enabled`, `params.scope`); the window's binding, freshness, clock or scope rule (`migrate.run.binding`, `migrate.takeover.not_fresh`, `migrate.takeover.clock`, `migrate.takeover.scope_left`); a window job whose record is gone (`migrate.takeover.state`, `params.reason` `missing`: cancel the run's window and start it again); the window changed during the start, or three writes lost on the run's revision (`auth.conflict`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "The takeover job's steps do not run on this node (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn start_run_takeover(
    State(app): State<AppState>,
    (mirrors, engine, calls): (Mirrors, Option<Extension<JobEngine>>, Calls),
    auth: Option<Extension<Arc<AuthService>>>,
    Ctx(cx): Ctx,
    who: Option<Extension<Authenticated>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let route = ("POST", "/migrate/runs/{id}/takeover");
    let (run, _) = window_call(&app, (&cx, who), &id, Action::Create, calls, route)?;
    no_body(&body)?;
    let (_, plan) = runs_of(auth, route.0, route.1)?.run(run).await?;
    if !plan.operations.contains(&PlanOperation::Takeover) {
        return Err(plan_refused());
    }
    let service = service(mirrors, route.0, route.1)?;
    let Some(Extension(engine)) = engine else {
        return Err(not_implemented(route.0, route.1));
    };
    let started =
        (plan_start(&engine, &service, &cx, run).await).map_err(ApiError::from_coded_error)?;
    let status = if started.submitted > 0 {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(started)).into_response())
}

#[utoipa::path(
    post,
    path = "/migrate/runs/{id}/notice",
    tag = "migrate",
    operation_id = "notice_run_window",
    summary = "Send the silencing notice of a run's window",
    description = "A takeover script's delegated session (ADR 0038) only, for its own run, once a person started the run's window; a person is refused. While every job of the window waits at its silence step (step index 3), Tenko writes one `silencing` takeover record per scope with the interface bindings a rollback restores, and the window's one deadline on every job, in one write, after the evidence, the budget and the size of the commit are checked; then the script tells the Windows servers to stop. Called again while every record is `silencing`, it answers the stored values. Without the takeover job's steps on this node it answers 501.",
    params(("id" = String, Path, description = "Run identifier (UUID)")),
    security(("session" = [])),
    responses(
        (status = 200, description = "The window's stored values", body = NoticeAccepted),
        (status = 400, description = "The request is malformed or has a body (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = WINDOW_CALL_403, body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such open run, or not the session's own (`migrate.run.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The notice's refusals, each unchanged: this node would not serve the window (`migrate.takeover.running`, `params.reason` `module`, `update` or `role`, as for the start); a job not waiting at its silence step, or a scope, a zone or whether Tenko writes the scope's names changed since step 1 (`migrate.takeover.state`, `params.reason`); a newest push without bindings or with none on (`migrate.takeover.no_final_push`); a budget too short or unknown, or a commit that could exceed the store's batch limit (`migrate.takeover.budget`, `params.reason` `lease`, `unknown`, `job` or `size`); step 1's rules for the window, the diff and the zones the clients' names go to (their codes, `migrate.takeover.diff` and `migrate.takeover.zone` among them)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "The takeover job's steps do not run on this node (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "The node's clock is held (`sys.clock.held`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn notice_run_window(
    State(app): State<AppState>,
    calls: Calls,
    Ctx(cx): Ctx,
    who: Option<Extension<Authenticated>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let route = ("POST", "/migrate/runs/{id}/notice");
    let (run, calls) = window_call(&app, (&cx, who), &id, Action::Update, calls, route)?;
    no_body(&body)?;
    let notice = (calls.notice(&cx, run).await).map_err(ApiError::from_coded_error)?;
    Ok(Json(NoticeAccepted {
        budget_secs: notice
            .deadline
            .saturating_since(notice.silencing_at)
            .as_secs(),
        silencing_at: notice.silencing_at,
        deadline: notice.deadline,
        restore: notice.restore,
    })
    .into_response())
}

#[utoipa::path(
    post,
    path = "/migrate/runs/{id}/silence",
    tag = "migrate",
    operation_id = "silence_run_window",
    summary = "Commit a run's window once Windows is silent",
    description = "A takeover script's delegated session (ADR 0038) only, for its own run, once a person started the run's window; a person is refused. After the notice, the two newest pushes of every window mirror must show the Windows servers silent; then the delta since the adoption is written and every scope of the window is committed in one write: Tenko's scopes are switched on and every takeover record is `done`. The body is empty or `{\"note\": \"...\"}`, the person's word on the window, kept only in the commit's audit record `migrate.takeover.silence`. Called again after the commit, it answers the records and writes nothing. Without the takeover job's steps on this node it answers 501.",
    params(("id" = String, Path, description = "Run identifier (UUID)")),
    request_body(content = Option<SilenceRequest>, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 200, description = "Each takeover record of the window after the call", body = WindowSilenced),
        (status = 400, description = "The request is malformed, has a field the body does not know, or a note of more than 4,096 bytes or with a hidden character (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = WINDOW_CALL_403, body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such open run, or not the session's own (`migrate.run.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The silence call's refusals, each unchanged: this node would not serve the window (`migrate.takeover.running`, `params.reason` `module`, `update` or `role`, as for the start); no notice, a record not `silencing`, a job not waiting, or a scope, zone or record changed, or another Tenko scope of any VRF switched on at or inside a window's network, which `detail` does not name (`migrate.takeover.state`); the pushes are no evidence (`migrate.takeover.no_final_push`, `params.reason`); an absent lease or a new skip (`migrate.takeover.absent`, `migrate.takeover.skips`), but for a lease that Windows gave after the adoption at an address Tenko leases to nobody, which the answer counts in `counts.leases_skipped`, and which the audit records `migrate.takeover.adopt` and `migrate.takeover.silence` (`skipped_new`: their number and the first 20 addresses) name; the engine's refusals of the commit (`jobs.step.deadline_passed`, `jobs.timeout`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "The takeover job's steps do not run on this node (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "The node's clock is held (`sys.clock.held`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn silence_run_window(
    State(app): State<AppState>,
    calls: Calls,
    Ctx(cx): Ctx,
    who: Option<Extension<Authenticated>>,
    Path(id): Path<String>,
    body: Result<OptionalJson<SilenceRequest>, ApiError>,
) -> Result<Response, ApiError> {
    let route = ("POST", "/migrate/runs/{id}/silence");
    let (run, calls) = window_call(&app, (&cx, who), &id, Action::Update, calls, route)?;
    let OptionalJson(body) = body?;
    // The note's bound is the call's own, on the bytes it stores.
    (calls.silence(&cx, run, body.note.as_deref()).await).map_err(ApiError::from_coded_error)?;
    let view = app.store.read(ReadConsistency::Linearizable).await?;
    let (record, _) = view.get_typed(&RUNS, &run)?.ok_or(AuthError::NoObject {
        code: tenko_core::migrate::codes::RUN_NOT_FOUND,
    })?;
    let mut takeovers = Vec::new();
    for job in record.window.iter().flat_map(|window| &window.jobs) {
        if let Some((row, _)) = view.get_typed(&TAKEOVERS, &TakeoverId::for_job(*job))? {
            takeovers.push(SilencedTakeover {
                scope: row.scope,
                id: row.id,
                state: row.state,
                counts: row.counts,
            });
        } else {
            // Every field of an entry comes from the record: the answer cannot show this job.
            tracing::warn!(%run, %job, "a window job has no takeover record: left out of the silence call's answer");
        }
    }
    Ok(Json(WindowSilenced { takeovers }).into_response())
}

// ---------------------------------------------------------------------------------------
// Findings

/// The health findings of the mirrored sources and the takeovers for `GET /system/status`
/// (plan section 2.12): one warning per (code, case), naming its mirrors by name and short id
/// (`mirrors`, since names are not unique) and by id (`ids`), and for the takeover findings
/// `case`, `scopes`, `takeovers`, `evidence`, `severity`, `silent_since` and `deadline` where
/// they have a value. When they cannot be read, the one warning `migrate.findings.unread`:
/// after an empty list the findings index drops every one of them as resolved.
pub(crate) async fn warnings(
    mirrors: Option<Arc<MirrorService>>,
) -> Vec<crate::dto::system::StatusWarning> {
    let Some(mirrors) = mirrors else {
        return Vec::new();
    };
    let found = match mirrors.findings().await {
        Ok(found) => found,
        Err(error) => {
            tracing::warn!(%error, "the findings of the mirrored sources could not be read");
            return vec![crate::dto::system::StatusWarning {
                code: tenko_core::migrate::codes::FINDINGS_UNREAD.to_owned(),
                detail: "Tenko could not read its findings about the mirrored Windows servers and the takeovers. Alarms may be missing here. The node's log says why.".to_owned(),
                params: BTreeMap::new(),
            }];
        }
    };
    found.iter().map(status_warning).collect()
}

/// The English text of a finding's (code, case), with `{mirrors}`, `{silent_since}`,
/// `{deadline}` and `{evidence}` to fill: the UI's `dashboard.finding.health.<code>.<case>`,
/// word for word for the takeover findings.
fn finding_text(code: &str, case: Option<&str>) -> &'static str {
    use tenko_migrate::mirror::findings::cases;
    match (code, case) {
        (findings::MIRROR_STALE, _) => {
            "no push for three intervals from the mirrored sources: {mirrors}"
        }
        (findings::MIRROR_UNBOUND, _) => {
            "the Hardened profile refuses the pushes of mirrors whose token has no source prefix; replace their tokens with prefixes: {mirrors}"
        }
        (findings::MIRROR_TOKEN_EXPIRING, _) => {
            "the token of a mirrored source expires within fourteen days: {mirrors}"
        }
        (findings::MIRROR_SCOPE_ACTIVE, Some(cases::WINDOW)) => {
            "The Windows servers {mirrors} answer this scope again while the takeover window is open; Tenko's scope is off. Pushes: {evidence}."
        }
        (findings::MIRROR_SCOPE_ACTIVE, Some(cases::TWO_ANSWER)) => {
            "Tenko serves the scope and the Windows servers {mirrors} have an interface of it bound: both can answer unless Windows' authorization stops it. Pushes: {evidence}."
        }
        (findings::MIRROR_SCOPE_ACTIVE, Some(cases::UNREAD)) => {
            "Tenko serves the scope and the Windows servers {mirrors} run; their bindings could not be read. Pushes: {evidence}."
        }
        (findings::MIRROR_SCOPE_ACTIVE, _) => {
            "A Windows server answers or may answer a scope Tenko took over: {mirrors}."
        }
        (findings::TAKEOVER_NOT_STOPPED, _) => {
            "The Windows servers {mirrors} pushed more than 600 s after the commit: their DHCP service ran then. Pushes: {evidence}."
        }
        (_, Some(cases::UNKNOWN)) => {
            "Tenko cannot read whether it serves the scope (a stored record it needs is missing or unreadable), and it is not proven that Windows answers it, after the takeover committed at {silent_since}. Pushes: {evidence}."
        }
        (_, Some(cases::BEHIND)) => {
            "Tenko's DHCP role has not loaded the scope's latest change, so it is not known whether Tenko serves the scope, and it is not proven that Windows answers it. Pushes: {evidence}."
        }
        (_, Some(cases::WINDOW)) => {
            "Tenko does not serve the scope, and it is not proven that Windows answers it, since {silent_since}: the takeover window is open and rolls back at {deadline} unless it is committed. Pushes: {evidence}."
        }
        (_, Some(cases::ROLLING_BACK)) => {
            "Tenko does not serve the scope, and it is not proven that Windows answers it, since {silent_since}: the takeover window rolls back. Pushes: {evidence}."
        }
        (_, Some(cases::STUCK)) => {
            "Tenko does not serve the scope, and it is not proven that Windows answers it, since {silent_since}: the rollback of the takeover ({takeovers}) failed, so it stays silencing while its job no longer waits. The takeover script's README says what to do in each state (\"Going back by hand\"); the revert of a committed takeover is sent only when Windows serves every scope of its window. Pushes: {evidence}."
        }
        (_, Some(cases::ROLLED_BACK)) => {
            "Tenko does not serve the scope, and it is not proven that Windows answers it, since {silent_since}: the takeover window rolled back, and not every Windows server of the scope has proven since, with a recent push, that it answers again. Pushes: {evidence}."
        }
        (_, Some(cases::OVERLAP)) => {
            "Tenko's own scope is off and another Tenko scope, in some VRF, answers addresses of the scope; it is not proven that Windows answers it since the takeover committed at {silent_since}. GET /api/v1/dhcp/scopes lists the scopes you may read by network in every VRF, those at, around and inside the scope's network among them. Pushes: {evidence}."
        }
        (_, Some(cases::SCOPE_OFF)) => {
            "Tenko does not serve the scope, and it is not proven that Windows answers it, after the takeover committed at {silent_since}: Tenko's scope is disabled or deleted. Pushes: {evidence}."
        }
        (_, Some(cases::NOT_SERVING)) => {
            "Tenko does not serve the scope, and it is not proven that Windows answers it, after the takeover committed at {silent_since}: Tenko's DHCP role does not serve the scope. The role has stopped, or no relay or direct entry of [dhcp] listen with an IPv4 address is listening on this node. Pushes: {evidence}."
        }
        (_, Some(cases::REVERT_FAILED)) => {
            "Tenko does not serve the scope, or cannot read whether it does, and it is not proven that Windows answers it, after the takeover committed at {silent_since}: a revert failed or was canceled. The takeover script's README says what to do in each state (\"Going back by hand\"); the revert of a committed takeover is sent only when Windows serves every scope of its window. Pushes: {evidence}."
        }
        (_, Some(cases::REVERTING)) => {
            "Tenko does not serve the scope, and it is not proven that Windows answers it, while the takeover is being reverted (counted from {silent_since}). Pushes: {evidence}."
        }
        _ => {
            "Tenko does not serve the scope, and it is not proven that Windows answers it, since {silent_since}: the scope was reverted to Windows, and not every Windows server of the scope has proven since, with a recent push, that it answers again. The takeover script's README says what to do in each state (\"Going back by hand\"); the revert of a committed takeover is sent only when Windows serves every scope of its window. Pushes: {evidence}."
        }
    }
}

/// What this controller holds of a mirror's pushes, in English and named by the mirror: the
/// latest push with its bound and its off addresses, or that none came since the node's
/// memory of it starts.
fn evidence_text(evidence: &tenko_migrate::mirror::Evidence) -> String {
    let name = &evidence.name;
    let Some(push) = &evidence.push else {
        return format!("{name}: no push on this node since {}", evidence.since);
    };
    let head = format!("{name}: push {} seq {}", push.received, push.sequence);
    match push.bindings.as_deref() {
        None | Some([]) => format!("{head}, bindings not read"),
        Some(bindings) => {
            let list = |bound: bool| {
                let addresses: Vec<String> = bindings
                    .iter()
                    .filter(|binding| binding.bound == bound)
                    .map(|binding| binding.address.to_string())
                    .collect();
                if addresses.is_empty() {
                    "none".to_owned()
                } else {
                    addresses.join(" ")
                }
            };
            format!("{head}, bound {}, off {}", list(true), list(false))
        }
    }
}

/// `template` with each `{name}` replaced by its param in one pass, so that a value is never
/// read as a placeholder; a param with no value is empty.
fn fill(template: &str, params: &std::collections::BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((head, tail)) = rest.split_once('{') {
        let Some((name, after)) = tail.split_once('}') else {
            break;
        };
        out.push_str(head);
        out.push_str(params.get(name).map_or("", String::as_str));
        rest = after;
    }
    out.push_str(rest);
    out
}

/// A finding as a warning of the status: its English text and its params, each left out
/// when it has no value; a `both_silent` with no mirror left has the evidence "none".
fn status_warning(finding: &tenko_migrate::mirror::Finding) -> crate::dto::system::StatusWarning {
    let join = |items: Vec<String>, by: &str| Some(items.join(by)).filter(|text| !text.is_empty());
    let evidence = join(finding.evidence.iter().map(evidence_text).collect(), "; ")
        .or_else(|| (finding.code == findings::TAKEOVER_BOTH_SILENT).then(|| "none".to_owned()));
    let params: std::collections::BTreeMap<String, String> = [
        ("case", finding.case.map(str::to_owned)),
        ("severity", finding.severity.map(str::to_owned)),
        (
            "mirrors",
            join(
                finding
                    .mirrors
                    .iter()
                    .map(|(id, name)| format!("{name} ({})", Mirror::short_id(*id)))
                    .collect(),
                ", ",
            ),
        ),
        (
            "ids",
            join(
                finding
                    .mirrors
                    .iter()
                    .map(|(id, _)| id.to_string())
                    .collect(),
                ",",
            ),
        ),
        ("count", Some(finding.mirrors.len().to_string())),
        (
            "scopes",
            join(
                finding.scopes.iter().map(ToString::to_string).collect(),
                ",",
            ),
        ),
        (
            "takeovers",
            join(
                finding.takeovers.iter().map(ToString::to_string).collect(),
                ",",
            ),
        ),
        ("evidence", evidence),
        (
            "silent_since",
            finding.silent_since.map(|at| at.to_string()),
        ),
        ("deadline", finding.deadline.map(|at| at.to_string())),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name.to_owned(), value?)))
    .collect();
    crate::dto::system::StatusWarning {
        code: finding.code.to_owned(),
        detail: fill(finding_text(finding.code, finding.case), &params),
        params,
    }
}

// ---------------------------------------------------------------------------------------
// Registration

/// The routes of the area; the push reads its body within its own bound.
pub(crate) fn routes() -> OpenApiRouter<AppState> {
    mirror_routes().merge(scope_and_takeover_routes())
}

// The registration is split into small functions that are never inlined: the server builds
// the router while its start-up future runs on a thread with a small stack, and one long
// chain of `routes!` keeps every temporary in one stack frame.

#[inline(never)]
fn mirror_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(push_mirror_snapshot, get_mirror_snapshot))
        .routes(routes!(list_mirrors, create_mirror))
        .routes(routes!(get_mirror, update_mirror, delete_mirror))
        .routes(routes!(delete_mirror_overriding))
        .routes(routes!(replace_mirror_token))
        .routes(routes!(list_mirror_losses))
        .routes(routes!(ack_mirror_losses))
}

#[inline(never)]
fn scope_and_takeover_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_mirror_scope_diff))
        .routes(routes!(prepare_mirror_scope))
        .routes(routes!(list_takeovers))
        .routes(routes!(get_takeover))
        .routes(routes!(list_takeover_leases))
        .routes(routes!(revert_takeover))
        .routes(routes!(get_run))
        .routes(routes!(list_run_skipped))
        .routes(routes!(close_run))
        .routes(routes!(start_run_takeover))
        .routes(routes!(notice_run_window))
        .routes(routes!(silence_run_window))
        .routes(routes!(start_run_window))
        .routes(routes!(remove_run_scope))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, header},
    };
    use serde_json::Value;
    use tenko_core::{Action, Authorizer, ObjectKind};
    use tower::ServiceExt;
    use utoipa_axum::router::OpenApiRouter;

    use super::routes;
    use crate::{
        API_BASE,
        routes::tenancy::testkit::{Policy, Reply},
        state::AppState,
    };

    const MIRROR: &str = "0190d1c2-0000-7000-8000-000000000001";

    fn router(state: AppState) -> Router {
        let (router, _) = OpenApiRouter::<AppState>::new()
            .nest(API_BASE, routes())
            .split_for_parts();
        router.with_state(state)
    }

    async fn send(router: &Router, method: &str, path: &str, body: Option<&str>) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{API_BASE}{path}"));
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(body.map_or_else(Body::empty, |text| Body::from(text.to_owned())))
            .expect("request");
        let response = router.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|value| value.to_str().expect("text").to_owned())
            .unwrap_or_default();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("JSON")
        };
        Reply {
            status,
            content_type,
            etag: None,
            body,
        }
    }

    fn with_policy(read: bool, write: bool) -> (Router, Arc<Policy>) {
        let policy = Policy::new(read, write);
        let state = AppState {
            authorizer: Some(Arc::clone(&policy) as Arc<dyn Authorizer>),
            ..AppState::default()
        };
        (router(state), policy)
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "one row per operation, read top to bottom"
    )]
    async fn every_operation_checks_its_right_on_its_object_then_answers_501() {
        let (router, policy) = with_policy(true, true);
        let scope = format!("/migrate/mirrors/{MIRROR}/scopes/192.0.2.0%2F24");
        let cases: [(&str, String, Option<&str>, Action, ObjectKind); 12] = [
            (
                "GET",
                "/migrate/mirrors".to_owned(),
                None,
                Action::Read,
                ObjectKind::Mirror,
            ),
            (
                "POST",
                "/migrate/mirrors".to_owned(),
                Some(r#"{"name":"lab","kind":"windows-dhcp"}"#),
                Action::Create,
                ObjectKind::Mirror,
            ),
            (
                "GET",
                format!("/migrate/mirrors/{MIRROR}"),
                None,
                Action::Read,
                ObjectKind::Mirror,
            ),
            (
                "PATCH",
                format!("/migrate/mirrors/{MIRROR}"),
                Some("{}"),
                Action::Update,
                ObjectKind::Mirror,
            ),
            (
                "DELETE",
                format!("/migrate/mirrors/{MIRROR}"),
                None,
                Action::Delete,
                ObjectKind::Mirror,
            ),
            (
                "POST",
                format!("/migrate/mirrors/{MIRROR}/token"),
                Some("{}"),
                Action::Administer,
                ObjectKind::Mirror,
            ),
            (
                "PUT",
                format!("/migrate/mirrors/{MIRROR}/snapshot"),
                None,
                Action::Execute,
                ObjectKind::Mirror,
            ),
            (
                "GET",
                format!("/migrate/mirrors/{MIRROR}/snapshot"),
                None,
                Action::Read,
                ObjectKind::Mirror,
            ),
            (
                "GET",
                format!("/migrate/mirrors/{MIRROR}/losses"),
                None,
                Action::Read,
                ObjectKind::Mirror,
            ),
            (
                "POST",
                format!("/migrate/mirrors/{MIRROR}/losses/ack"),
                Some(r#"{"sequence":1,"keys":[]}"#),
                Action::Update,
                ObjectKind::Mirror,
            ),
            (
                "GET",
                format!("{scope}/diff"),
                None,
                Action::Read,
                ObjectKind::Mirror,
            ),
            (
                "POST",
                format!("{scope}/prepare"),
                None,
                Action::Create,
                ObjectKind::Takeover,
            ),
        ];
        for (method, path, body, action, kind) in cases {
            let reply = send(&router, method, &path, body).await;
            reply.assert_problem(501, "sys.not_implemented");
            let asked = policy.asked();
            let (last_action, object) = asked.last().expect("a question");
            assert_eq!(*last_action, action, "{method} {path}");
            assert_eq!(object.kind, kind, "{method} {path}");
            if path.contains(MIRROR) && kind == ObjectKind::Mirror {
                assert_eq!(object.id.to_string(), MIRROR, "{method} {path}");
            }
        }
    }

    /// The two record reads ask `Read` on a takeover, then answer from the (empty) store.
    #[tokio::test]
    async fn the_record_reads_check_read_on_a_takeover_then_answer() {
        let (router, policy) = with_policy(true, false);
        let reply = send(&router, "GET", "/migrate/takeovers", None).await;
        assert_eq!(reply.status.as_u16(), 200, "{:?}", reply.body);
        let path = format!("/migrate/takeovers/{MIRROR}");
        (send(&router, "GET", &path, None).await).assert_problem(404, "migrate.takeover.not_found");
        let asked = policy.asked();
        assert_eq!(asked.len(), 2);
        for (action, object) in &asked {
            assert_eq!(*action, Action::Read);
            assert_eq!(object.kind, ObjectKind::Takeover);
        }
        assert_eq!(asked[1].1.id.to_string(), MIRROR);
    }

    /// Fabricated: `n` takeover rows, the `k`-th oldest of `mirror(k)`; the ids, newest first.
    async fn rows(
        store: &tenko_store::MemStore,
        mirror: impl Fn(usize) -> tenko_core::MirrorId,
        n: usize,
    ) -> Vec<tenko_core::TakeoverId> {
        use tenko_core::{
            JobId, Principal, SystemComponent, Timestamp, UserId,
            migrate::{Takeover, TakeoverId, TakeoverState, tables::TAKEOVERS},
        };
        use tenko_store::{Store as _, WriteBatch};
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        let mut jobs: Vec<JobId> = (0..n).map(|_| JobId::generate()).collect();
        jobs.sort_unstable();
        let mut ids = Vec::new();
        for (k, job) in jobs.into_iter().enumerate() {
            let row = Takeover {
                id: TakeoverId::for_job(job),
                mirror: mirror(k),
                scope: "192.0.2.0/24".parse().expect("a network"),
                sequence: 1,
                state: TakeoverState::Done,
                counts: tenko_core::migrate::TakeoverCounts::default(),
                partner: None,
                job,
                at: Timestamp::now(),
                by: UserId::generate(),
                run: None,
                silencing_at: None,
                restore: std::collections::BTreeMap::new(),
                committed_at: None,
                final_seq: std::collections::BTreeMap::new(),
            };
            batch.put_typed(&TAKEOVERS, &row.id, &row).expect("encode");
            ids.push(row.id);
        }
        store.propose(batch).await.expect("commit");
        ids.sort_unstable();
        ids.reverse();
        ids
    }

    /// Pages of one item follow the cursor through the rows a filter keeps, newest first; a
    /// page stops after 4,096 records with a cursor, and the next goes on from there.
    #[tokio::test]
    async fn a_takeover_page_reads_a_bounded_run_of_records() {
        use tenko_core::MirrorId;
        use tenko_store::{ReadConsistency, Store as _};

        use super::{TAKEOVERS_SCANNED, takeover_page};
        let store = tenko_store::MemStore::default();
        let (kept, other) = (MirrorId::generate(), MirrorId::generate());
        let ids = rows(&store, |k| if k % 2 == 0 { kept } else { other }, 5).await;
        let view = store.read(ReadConsistency::Local).await.expect("a view");
        let keep = |row: &tenko_core::migrate::Takeover| row.mirror == kept;
        let (mut listed, mut before) = (Vec::new(), None);
        for _ in 0..5 {
            let (items, next) = takeover_page(view.as_ref(), keep, before, 1).expect("a page");
            listed.extend(items.into_iter().map(|item| (item.id, item.mirror)));
            before = next;
            if before.is_none() {
                break;
            }
        }
        // Newest first, the oldest is k = 0: the kept rows are the first, third and fifth.
        let expected = [ids[0], ids[2], ids[4]];
        assert!(
            listed.iter().all(|(_, mirror)| *mirror == kept),
            "{listed:?}"
        );
        assert_eq!(
            listed.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            expected
        );
        assert!(before.is_none());

        let store = tenko_store::MemStore::default();
        let ids = rows(
            &store,
            |k| if k == 0 { kept } else { other },
            TAKEOVERS_SCANNED + 1,
        )
        .await;
        let oldest = *ids.last().expect("rows");
        let view = store.read(ReadConsistency::Local).await.expect("a view");
        let keep = |row: &tenko_core::migrate::Takeover| row.mirror == kept;
        let (items, next) = takeover_page(view.as_ref(), keep, None, 100).expect("a page");
        assert!(items.is_empty());
        let next = next.expect("a cursor at the bound");
        let (items, next) = takeover_page(view.as_ref(), keep, Some(next), 100).expect("a page");
        assert_eq!(
            items.iter().map(|item| item.id).collect::<Vec<_>>(),
            [oldest]
        );
        assert!(next.is_none());
    }

    #[tokio::test]
    async fn a_reader_reads_and_is_refused_the_writes_before_the_scope_is_parsed() {
        let (router, policy) = with_policy(true, false);
        send(&router, "GET", "/migrate/mirrors", None)
            .await
            .assert_problem(501, "sys.not_implemented");
        send(
            &router,
            "DELETE",
            &format!("/migrate/mirrors/{MIRROR}"),
            None,
        )
        .await
        .assert_problem(403, "auth.forbidden");
        // A write with a malformed scope is refused for the right first, so a session-only
        // operation never tells a token anything about the path.
        send(
            &router,
            "POST",
            &format!("/migrate/mirrors/{MIRROR}/scopes/not-a-network/prepare"),
            None,
        )
        .await
        .assert_problem(403, "auth.forbidden");
        assert_eq!(policy.asked().len(), 3);
    }

    /// Row G3: the override action checks the right of the plain delete (`Action::Delete` on
    /// the mirror) before anything else of a valid body.
    #[tokio::test]
    async fn g3_the_override_checks_the_delete_right_on_its_mirror() {
        let (router, policy) = with_policy(true, false);
        send(
            &router,
            "POST",
            &format!("/migrate/mirrors/{MIRROR}/delete"),
            Some(r#"{"reason":"the server was rebuilt"}"#),
        )
        .await
        .assert_problem(403, "auth.forbidden");
        let asked = policy.asked();
        let (action, object) = asked.last().expect("a question");
        assert_eq!(*action, Action::Delete);
        assert_eq!(object.kind, ObjectKind::Mirror);
        assert_eq!(object.id.to_string(), MIRROR);
    }

    #[tokio::test]
    async fn a_malformed_path_is_refused_after_the_right_or_before_the_stub() {
        let (router, _) = with_policy(true, true);
        send(&router, "GET", "/migrate/mirrors/not-a-uuid", None)
            .await
            .assert_problem(400, "sys.invalid_request");
        send(
            &router,
            "GET",
            &format!("/migrate/mirrors/{MIRROR}/scopes/192.0.2.1%2F24/diff"),
            None,
        )
        .await
        .assert_problem(400, "sys.invalid_request");
        send(&router, "GET", "/migrate/takeovers/7", None)
            .await
            .assert_problem(400, "sys.invalid_request");
    }
}

#[cfg(test)]
#[path = "migrate_tests.rs"]
mod service_tests;
