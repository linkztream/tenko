//! `PUT|DELETE /dns/zones/{id}/scopes/{scope}/publish`: the one writer of a scope's mapping
//! ([`Publish`]), which IPAM names the scope receives besides `default`.
//!
//! The zone service holds the rules it can see in the zone row and the views
//! (`tenko_dns::zone::ZoneChange::publish`); the VRFs and tenants live in IPAM, which the
//! DNS crate does not read, so this route checks that the ids exist and, on a zone of a
//! tenant, that each VRF is that tenant's. A VRF's tenant never changes and a VRF is only
//! soft-deleted, so a check read before the write cannot meet another answer at the write.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use tenko_core::{
    Action, ObjectRef, RequestCtx,
    dns::{DnsError, Publish, ScopeName, ZoneId, codes},
};
use tenko_dns::zone::{ZoneChange, ZoneService};
use tenko_ipam::tables::{TENANTS, VRFS};
use tenko_store::ReadViewExt as _;

use super::{Zones, invalid, parse_id, with_etag, zones::zone_item};
use crate::{
    extract::Ctx,
    problem::{ApiError, ProblemDetails},
    routes::auth::{ApiJson, if_match},
    state::AppState,
};

#[utoipa::path(
    put,
    path = "/dns/zones/{id}/scopes/{scope}/publish",
    tag = "dns",
    operation_id = "set_dns_scope_publish",
    summary = "Set which IPAM names a zone scope receives",
    description = "Scope: `dns.write`. `{\"kind\": \"all\"}` or `{\"kind\": \"to\", \"vrfs\": [...], \"tenants\": [...]}`: the scope receives every IPAM name of the zone, or the names of addresses in one of the VRFs or in a VRF of one of the tenants. The lists are stored sorted. Refused (`dns.zone.invalid`): the scope `default`, which receives every name; a zone that is not primary; `to` with both lists empty; an id twice; a VRF or tenant that does not exist; on a zone of a tenant, another tenant or its VRF; a mapping that leaves the scopes one view weighs for the zone receiving different names (parameter `by`; `default` receives all); a data format below 10, until every controller runs this version. Audited as `dns.zone.update` with the field `publish`.",
    params(
        ("id" = String, Path, description = "Zone identifier (UUID)"),
        ("scope" = String, Path, description = "The scope name"),
        ("If-Match" = Option<String>, Header, description = "The revision of the zone the client read; a stale revision is refused with 412")
    ),
    request_body(content = Publish, content_type = "application/json"),
    responses(
        (status = 200, description = "The zone with the mapping; the `ETag` is its revision", body = super::ZoneItem),
        (status = 400, description = "The request is malformed (`sys.invalid_request`), or the mapping is refused (`dns.zone.invalid`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 412, description = "The zone changed since it was read (`If-Match`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn set_dns_scope_publish(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    Path((id, scope)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<Publish>,
) -> Result<Response, ApiError> {
    write(&app, &cx, zones, (&id, &scope), &headers, Some(body)).await
}

#[utoipa::path(
    delete,
    path = "/dns/zones/{id}/scopes/{scope}/publish",
    tag = "dns",
    operation_id = "clear_dns_scope_publish",
    summary = "Clear the IPAM names a zone scope receives",
    description = "Scope: `dns.write`. The scope then receives no IPAM name. Refused as the `PUT` is, for the weighing of a view and the data format.",
    params(
        ("id" = String, Path, description = "Zone identifier (UUID)"),
        ("scope" = String, Path, description = "The scope name"),
        ("If-Match" = Option<String>, Header, description = "The revision of the zone the client read; a stale revision is refused with 412")
    ),
    responses(
        (status = 200, description = "The zone without the mapping; the `ETag` is its revision", body = super::ZoneItem),
        (status = 400, description = "The request is malformed (`sys.invalid_request`), or the change is refused (`dns.zone.invalid`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 412, description = "The zone changed since it was read (`If-Match`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn clear_dns_scope_publish(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    Path((id, scope)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    write(&app, &cx, zones, (&id, &scope), &headers, None).await
}

async fn write(
    app: &AppState,
    cx: &RequestCtx,
    zones: Zones,
    (id, scope): (&str, &str),
    headers: &HeaderMap,
    publish: Option<Publish>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(id)?;
    let scope = ScopeName::new(scope).map_err(|_| invalid("scope", "not a scope name"))?;
    app.authorize(&cx.principal, Action::Update, &ObjectRef::from(id))?;
    let service = zones.get()?;
    let expect = if_match(headers)?;
    if let Some(publish) = &publish {
        check_targets(&service, id, publish).await?;
    }
    let change = ZoneChange {
        publish: Some((scope, publish)),
        ..ZoneChange::default()
    };
    let written = service.update(cx, id, change, expect).await?;
    let view = service.view(Some(written.revision)).await?;
    let row = ZoneService::zone(view.as_ref(), id)?;
    let revision = row.revision;
    Ok(with_etag(
        StatusCode::OK,
        &zone_item(view.as_ref(), row)?,
        revision,
    ))
}

/// The VRFs and tenants of a mapping exist and are not deleted, and on a zone of a tenant
/// each VRF is that tenant's (the zone service refuses another tenant itself).
async fn check_targets(
    service: &ZoneService,
    id: ZoneId,
    publish: &Publish,
) -> Result<(), ApiError> {
    let Publish::To { vrfs, tenants } = publish else {
        return Ok(());
    };
    let refused =
        |field: &str, reason: &str| ApiError::from(DnsError::invalid(codes::ZONE_INVALID, field, reason));
    let view = service.view(None).await?;
    let zone = ZoneService::zone(view.as_ref(), id)?.zone;
    for vrf in vrfs {
        let Some((vrf, _)) = view
            .get_typed(&VRFS, vrf)?
            .filter(|(vrf, _)| !vrf.meta.is_deleted())
        else {
            return Err(refused("publish.vrfs", "no such VRF"));
        };
        if zone.tenant.is_some_and(|own| own != vrf.tenant) {
            return Err(refused(
                "publish.vrfs",
                "a zone of a tenant receives the names of that tenant's VRFs only",
            ));
        }
    }
    for tenant in tenants {
        if !view
            .get_typed(&TENANTS, tenant)?
            .is_some_and(|(tenant, _)| !tenant.meta.is_deleted())
        {
            return Err(refused("publish.tenants", "no such tenant"));
        }
    }
    Ok(())
}
