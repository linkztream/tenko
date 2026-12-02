//! `GET|POST /dns/zones/{id}/transfer`: the transfer state of a zone and a refresh now
//! (WP6.1, DNS-09).
//!
//! The state comes from the leader service `dns.transfer` (`tenko_dns::zone::secondary`),
//! which the server adds as the request extension `SecondaryService`: the serial held, each
//! primary's last success and last error, the next refresh and the expiry. A zone the
//! service has not seen (a primary zone, or a follower controller) shows the serial in the
//! store and its primaries without results. `POST` queues a refresh of a secondary zone at
//! once, audited as `dns.transfer.trigger`, and answers 202 with the state. `POST
//! .../compare` compares a zone an open takeover run created with each domain controller of
//! the run's stored plan (`tenko_dns::zone::compare`).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{FromRequestParts, Path, State},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use tenko_auth::{AuthError, AuthService, authz::anywhere};
use tenko_core::{
    Action, CodedError, ObjectKind, ObjectRef,
    dns::{ZoneCompareReport, ZoneId, codes},
};
use tenko_dns::zone::{
    ZoneError, ZoneService,
    secondary::{SecondaryService, TransferState},
};

use super::{PrimaryState, TransferStatus, Zones, lists::Egress, parse_id};
use crate::{
    extract::Ctx,
    problem::{ApiError, ProblemDetails},
    routes::auth::OptionalJson,
    state::AppState,
};

/// The secondary service of the request, from the extension the server adds while the DNS
/// module runs.
pub(crate) struct Secondaries(Option<SecondaryService>);

impl Secondaries {
    fn get(self) -> Result<SecondaryService, ApiError> {
        self.0.ok_or_else(|| {
            ApiError::from_coded_error(
                CodedError::new(
                    tenko_core::dns::codes::MODULE_DISABLED,
                    409,
                    "the transfer service does not run on this server",
                )
                .with_title("DNS module disabled"),
            )
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Secondaries {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Ok(Secondaries(
            parts.extensions.get::<SecondaryService>().cloned(),
        )))
    }
}

fn status(zone: ZoneId, state: TransferState) -> TransferStatus {
    TransferStatus {
        zone,
        serial: state.serial,
        primaries: state
            .primaries
            .into_iter()
            .map(|primary| PrimaryState {
                address: primary.address.to_string(),
                last_success: primary.last_success,
                last_error: primary.last_error,
            })
            .collect(),
        next_refresh: state.next_refresh,
        expires: state.expires,
        running: state.running,
    }
}

#[utoipa::path(
    get,
    path = "/dns/zones/{id}/transfer",
    tag = "dns",
    operation_id = "get_dns_zone_transfer",
    summary = "Get the transfer state of a zone",
    description = "Scope: `dns.read`. The serial held, each primary's last success and the stable code of its last failure (`dns.transfer.failed`, `dns.transfer.tsig`, `dns.transfer.refused`), the next refresh and the expiry, as the leader's transfer service sees them; a zone it has not seen shows the serial in the store. A takeover script's delegated session (ADR 0038) calls it after a person started the run's window, for a zone its run created only; any other id answers 404, whether or not such a zone exists.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    responses(
        (status = 200, description = "The serial, the sources and the refresh timers", body = TransferStatus),
        (status = 400, description = "The request is malformed (`sys.invalid_request`, `sys.invalid_value`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.read`; a takeover script's delegated session before the run's window (`auth.delegation.refused`, `params.reason` `condition`) or whose run is not open (`run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone, or for a delegated session not one its run created (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn get_dns_zone_transfer(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    secondaries: Secondaries,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Read, &ObjectRef::from(id))?;
    let service = zones.get()?;
    let secondaries = secondaries.get()?;
    let view = service.view(None).await?;
    let zone = ZoneService::zone(view.as_ref(), id)?.zone;
    let state = secondaries.state(view.as_ref(), &zone)?;
    Ok((StatusCode::OK, Json(status(id, state))).into_response())
}

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/transfer",
    tag = "dns",
    operation_id = "trigger_dns_zone_transfer",
    summary = "Transfer a secondary zone now",
    description = "Scope: `dns.write`. Queues a refresh of a secondary zone on the leader's transfer service at once (IXFR with the AXFR fallback), audited as `dns.transfer.trigger`; the answer is the state when the refresh was queued. A takeover script's delegated session (ADR 0038) calls it after a person started the run's window, for a zone its run created only; any other id answers 404, whether or not such a zone exists.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    responses(
        (status = 202, description = "The transfer is queued", body = TransferStatus),
        (status = 400, description = "The request is malformed (`sys.invalid_request`, `sys.invalid_value`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write`; a takeover script's delegated session before the run's window (`auth.delegation.refused`, `params.reason` `condition`) or whose run is not open (`run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone, or for a delegated session not one its run created (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The zone is not a secondary zone (`dns.zone.invalid`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn trigger_dns_zone_transfer(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    secondaries: Secondaries,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Execute, &ObjectRef::from(id))?;
    zones.get()?;
    let state = secondaries.get()?.trigger(&cx, id).await?;
    Ok((StatusCode::ACCEPTED, Json(status(id, state))).into_response())
}

/// The body of a compare: none, or an empty object; any field is refused.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CompareBody {}

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/compare",
    tag = "dns",
    operation_id = "compare_dns_zone",
    summary = "Compare a takeover zone with its domain controllers",
    description = "Scope: `dns.write` and `migrate.read`. Compares a zone that an open takeover run created with each domain controller of the run's stored plan, by the rules of `docs/dns.md` section 10.9; the apex SOA, its timers included, is not compared, nor the apex NS set once Tenko holds the zone as primary. Each controller is `equal`, `differs`, `refused`, `failed` or `not_tried`. `serial` and `revision` are Tenko's copy as compared: a caller that waited until the transfer state shows a serial compares again when `serial` differs from it, and does not take that result as a stop. No body, or an empty object. Audited as `dns.zone.compare` with each controller's state; when that record cannot be written, or the client goes away, the transfers may have run without an audit record. A zone no open run created answers 409 `dns.zone.invalid`, told by its status from the 400 of a copy past one change set. A takeover script's delegated session (ADR 0038) calls it after a person started the run's window, for a zone its run created only; any other id answers 404, whether or not such a zone exists.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    responses(
        (status = 200, description = "Each controller's result", body = ZoneCompareReport),
        (status = 400, description = "The request is malformed or its body is not empty (`sys.invalid_request`), or Tenko's copy is past one change set (`dns.zone.invalid`, field `rrsets`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write` or `migrate.read` (`auth.forbidden`); a takeover script's delegated session before the run's window (`auth.delegation.refused`, `params.reason` `condition`) or whose run is not open (`run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone, or for a delegated session not one its run created (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "No open takeover run created the zone (`dns.zone.invalid`), or the DNS module does not run (`dns.module.disabled`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Another compare runs on this node (`dns.zone.compare.busy`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn compare_dns_zone(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    auth: Option<Extension<Arc<AuthService>>>,
    Egress(policy): Egress,
    Path(id): Path<String>,
    OptionalJson(CompareBody {}): OptionalJson<CompareBody>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Execute, &ObjectRef::from(id))?;
    // The report names the plan's controllers and their addresses, the run's to read. It
    // guards a future role or grant with `dns.write` but not `migrate.read`: none exists today.
    app.authorize(&cx.principal, Action::Read, &anywhere(ObjectKind::Takeover))?;
    let service = zones.get()?;
    let zone = ZoneService::zone(service.view(None).await?.as_ref(), id)?.zone;
    let run = match (zone.created.by.delegation(), auth) {
        (Some(run), Some(Extension(auth))) => match auth.run(run).await {
            Ok((_, plan)) => Some((run, plan)),
            Err(AuthError::NoObject { .. }) => None,
            Err(error) => return Err(error.into()),
        },
        _ => None,
    };
    let Some((run, plan)) = run else {
        let detail = format!("no open takeover run created {}", zone.name);
        return Err(ZoneError::new(codes::ZONE_INVALID, 409, detail).into());
    };
    let report = service.compare(&cx, id, run, &plan, &policy).await?;
    Ok((StatusCode::OK, Json(report)).into_response())
}
