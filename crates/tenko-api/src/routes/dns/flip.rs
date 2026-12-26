//! `POST /dns/zones/{id}/flip` and `POST /dns/zones/{id}/release` (Windows takeover plan
//! section 2.6, ADR 0034; MIG-04): the flip of a zone between secondary and primary in
//! place, and the release of the frozen (`transfer`) names a takeover did not adopt, on the
//! zone service (`tenko_dns::zone::flip`). `POST /dns/zones/{id}/make-static` makes the names
//! static that an earlier version's flip, an approved Windows import or a released owner left
//! for an account to take; it asks for what the release asks for.
//!
//! The flip changes which server is the authority of a zone, and the release deletes
//! records or changes who may write the names a takeover is to adopt, so both need an
//! interactive session that signed in within five minutes, as creating a mirror does: after
//! the scope check a token is refused with `auth.forbidden` and an older sign-in with
//! `auth.step_up_required`; the flip declares `security(("session" = []))`, and the
//! release keeps the default, since a token may run its dry run. A release's dry run changes
//! nothing and lists only names a `dns.read` caller reads in the records, so it needs the
//! scope alone. A flip to secondary names the servers the node will connect to, so their
//! addresses pass the egress policy of server-side fetches and their TSIG keys need
//! `dns.keys`, by the same checks as a zone's `source`.
//!
//! A takeover script's delegated session (ADR 0038) needs no fresh sign-in: it flips its run's
//! zones once a person started the run's window, with only the body its plan implies, and its
//! flip writes the run's transfer list ([`tenko_auth::delegation::flip_in_plan`],
//! [`tenko_auth::delegation::run_lists`]).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use tenko_auth::{AuthError, AuthService, delegation};
use tenko_core::{
    Action, ObjectRef,
    dns::{SecondarySource, ZoneFlip, ZoneId, ZoneMakeStatic, ZoneRelease},
};
use tenko_dns::zone::ZoneService;
use tenko_store::ReadView;

use super::{
    Zones,
    lists::Egress,
    model::{MadeStaticItem, ZoneMakeStaticResult},
    parse_id,
    records::rrset_item,
    zones::{check_key_references, check_primaries},
};
use crate::{
    extract::Ctx,
    problem::{ApiError, ProblemDetails},
    routes::{auth::ApiJson, needs_a_fresh_session},
    state::AppState,
};

type Auth = Option<Extension<Arc<AuthService>>>;

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/flip",
    tag = "dns",
    operation_id = "flip_dns_zone",
    summary = "Flip a zone between secondary and primary in place",
    description = "Scope: `dns.write`, an interactive session that signed in within five minutes. `{\"to\": \"primary\", \"soa\": {...}, \"ns\": [...]}` turns a secondary zone into a primary zone: the transfer service stops refreshing it, the SOA `mname` and `rname` and the apex NS set become the given values, the serial continues from the copy's, and the records stay (the A, AAAA and DHCID RRsets of a name that holds a DHCID RRset and nothing but A, AAAA and DHCID, and the PTR records pointing at such names in a zone of the same tenant, stay `transfer`, frozen for the takeover; every other RRset of the copy becomes `manual`, a static record, which in a zone that takes secure updates with name ownership a computer that registers its own name cannot change; `ad` and `dynamic` RRsets that an earlier flip left are judged the same way, and `manual`, `ipam` and `dhcp` ones stay). `{\"to\": \"secondary\", \"primaries\": [...]}` turns a primary zone back into a secondary of the named primaries: the next transfer replaces every record, whatever its serial, and the owners of its names are removed; a primary's address passes the egress policy of server-side fetches and a key needs `dns.keys`. One change set per zone of at most 20,000 RRsets, 50,000 records and 8 MiB, only a zone with the scope `default` alone, and one flip or release at a time on a node; audited as `dns.zone.flip` with the RRsets by origin. A catalog zone is refused. A takeover script's delegated session (ADR 0038) flips a zone its run created once a person started the run's window, in a plan whose operations hold `flip`, with only the body the plan implies: `{\"to\": \"primary\", \"soa\": {\"mname\": \"<node_name>.<domain>\", \"rname\": \"hostmaster.<domain>\"}, \"ns\": [\"<node_name>.<domain>\"]}` or `{\"to\": \"secondary\", \"primaries\": [{\"address\": <the PDC emulator's first address>}]}`. Its flip to primary writes in the same change set the access list `takeover-<run id>`, one host prefix per address of the plan's domain controllers (created when absent and audited as `dns.acl.create`), and the zone's `transfer`: that list allowed, each address notified, `require_tsig` false; the audit record names the list in `transfer`. Its flip to secondary sets `served` false, so that the session may delete the zone.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    request_body(content = ZoneFlip, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 200, description = "The zone's kind, serial and RRsets by origin after the flip", body = tenko_core::dns::ZoneFlipReport),
        (status = 400, description = "The request is malformed, or the values are invalid (`sys.invalid_request`, `dns.zone.invalid`; `source.primaries` for an address the egress policy refuses, `scopes` for a zone with other scopes, `rrsets` for a zone past one change set, `dnssec` for a signed copy, `kind` for a copy that is missing or written in part, `update.kerberos` and `dnssec.mode` for a setting a secondary zone cannot keep)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write` (or `dns.keys` for a key it names), or a token was used (`auth.forbidden`), or the sign-in is older than five minutes (`auth.step_up_required`); a takeover script's delegated session (`auth.delegation.refused`, `params.reason`): `condition` before the run's window, `plan` for another body or a plan without `flip`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone or key (`dns.zone.not_found`, `dns.key.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The zone is not of the kind the flip starts from, or is a catalog zone (`dns.zone.flip.not_secondary`, `dns.zone.flip.not_primary`, `dns.zone.flip.catalog`); for a takeover script's delegated session, a zone a person changed since the run created it whose transfer settings are not the run's (`migrate.run.transfer`, `params.zone`), the run's access list holding an entry that is not an address of the plan's domain controllers, or a person's list holding its name (`migrate.run.acl`, `params.name`); each `detail` says what to do. A takeover, revert or restore job targets the zone: `migrate.takeover.running`, `params.reason` `job` and `params.zone`; nothing is written.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "A flip, a release or an act that makes names static runs on this node (`dns.zone.flip.busy`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn flip_dns_zone(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    auth: Auth,
    Egress(policy): Egress,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<ZoneFlip>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Execute, &ObjectRef::from(id))?;
    // ADR 0038: a takeover run's session flips its zones after the window (the check's
    // condition), with its plan's values only, and writes the run's transfer list.
    let run = if let Some(run) = cx.principal.delegation() {
        let refused = || ApiError::from(AuthError::DelegationRefused { reason: "plan" });
        let auth = auth.ok_or_else(refused)?;
        let plan = auth.delegation_plan(&cx).await?;
        if !delegation::flip_in_plan(&plan, &body) {
            return Err(refused());
        }
        // The lists are built from the stored plan alone: no caller's value can fail them.
        let internal = || ApiError::new(tenko_core::error::codes::INTERNAL, 500, "the run's lists");
        Some(delegation::run_lists(&plan, run).ok_or_else(internal)?)
    } else {
        needs_a_fresh_session(auth, &cx, "/dns/zones/{id}/flip").await?;
        None
    };
    body.validate()?;
    let service = zones.get()?;
    if let ZoneFlip::Secondary { primaries } = &body {
        // One view before the flip: a job submitted after it is the known gap of a scope write.
        refuse_held_zone(service.view(None).await?.as_ref(), id, "flip")?;
        let keys: Vec<_> = primaries.iter().filter_map(|p| p.key.as_ref()).collect();
        check_key_references(&app, &cx, &service, keys).await?;
        let source = SecondarySource {
            primaries: primaries.clone(),
        };
        check_primaries(&policy, Some(&source))?;
    }
    let report = service.flip(&cx, id, &body, run.as_ref()).await?;
    Ok((StatusCode::OK, Json(report)).into_response())
}

/// Refuses `what` (a write of the zone's own row) while an open takeover, revert or restore
/// job targets the zone (rows H14 and H18): 409 `migrate.takeover.running` with `reason` `job`
/// and `zone`, the zone's name. A record write is not refused.
pub(super) fn refuse_held_zone(
    view: &dyn ReadView,
    id: ZoneId,
    what: &str,
) -> Result<(), ApiError> {
    if tenko_dhcp::config::open_job_targeting(view, &ObjectRef::from(id))?.is_none() {
        return Ok(());
    }
    let name = ZoneService::zone(view, id)?.zone.name.to_string();
    Err(ApiError::new(
        tenko_core::migrate::codes::TAKEOVER_RUNNING,
        409,
        format!(
            "an open takeover, revert or restore job targets the zone {name} (see that zone's job under Jobs): {what} it once the job has ended"
        ),
    )
    .with_param("reason", "job")
    .with_param("zone", name))
}

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/release",
    tag = "dns",
    operation_id = "release_dns_zone",
    summary = "Release the frozen names of a primary zone",
    description = "Scope: `dns.write`, and for anything but a dry run an interactive session that signed in within five minutes. Turns every remaining `transfer` RRset of a primary zone into `manual`, or deletes them with `delete` (with a serial step and a journal entry), after listing them with `dry_run`: the names a takeover did not adopt because no mirrored lease or reservation stands behind them. At most 20,000 frozen RRsets (50,000 records, 8 MiB) in one change set, and one flip or release at a time on a node. Audited as `dns.zone.release` with the counts. A catalog zone is refused.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    request_body(content = ZoneRelease, content_type = "application/json"),
    responses(
        (status = 200, description = "The names and RRsets released, deleted or (in a dry run) listed", body = tenko_core::dns::ZoneReleaseReport),
        (status = 400, description = "The request is malformed (`sys.invalid_request`), or the frozen RRsets pass one change set (`dns.zone.invalid`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write`, or a token was used for more than a dry run (`auth.forbidden`), or the sign-in is older than five minutes (`auth.step_up_required`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The zone is not a primary zone, or is a catalog zone (`dns.zone.flip.not_primary`, `dns.zone.flip.catalog`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "A flip, a release or an act that makes names static runs on this node (`dns.zone.flip.busy`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn release_dns_zone(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    auth: Auth,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<ZoneRelease>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Execute, &ObjectRef::from(id))?;
    if !body.dry_run {
        needs_a_fresh_session(auth, &cx, "/dns/zones/{id}/release").await?;
    }
    let report = zones.get()?.release(&cx, id, body).await?;
    Ok((StatusCode::OK, Json(report)).into_response())
}

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/make-static",
    tag = "dns",
    operation_id = "make_dns_names_static",
    summary = "Make the open names of a primary zone static",
    description = "Scope: `dns.write`, and for anything but a dry run an interactive session that signed in within five minutes. An RRset with the origin `ad` came without an owner (a flip to primary in 0.0.12 or 0.0.13, an approved Windows import, a released owner), and in a zone that takes secure updates with name ownership the computer account that is called like its name can take it. The write changes every such RRset in every scope: at a name with an owner it becomes `dynamic`, the owner's; at every other name `manual`, which in such a zone a computer account changes only as a privileged principal. An owner whose hold runs or has ended counts as none. With `dynamic`, for a zone with Kerberos settings, the `dynamic` RRsets at names without an owner become `manual` too, except at a name that holds a DHCID. `left` counts the `dynamic` ones that stay open; those at locator and wildcard names, which keep no owner, are not counted. TTL, data, serial and all other RRsets stay. `dry_run` lists in `sets` what would change, with its `digest`; the write names that digest in `approve` and closes exactly that list, or writes nothing. One write takes at most the first 20,000 RRsets, 50,000 records and 8 MiB, and what the store takes in one batch; `more` counts the rest for the next one. One flip, release or write of this act runs at a time on a node. Audited as `dns.zone.make_static` with the counts, the digest and the first 100 names.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    request_body(content = ZoneMakeStatic, content_type = "application/json"),
    responses(
        (status = 200, description = "The RRsets that were (or, in a dry run, would be) changed, as they were before, and the counts; `sets` is empty and there is no `revision` when there was nothing to change", body = ZoneMakeStaticResult),
        (status = 400, description = "The request is malformed or has a field the server does not know (`sys.invalid_request`), or a write has no `approve` (`dns.zone.invalid`, field `approve`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write`, or a token was used for more than a dry run (`auth.forbidden`), or the sign-in is older than five minutes (`auth.step_up_required`); a takeover script's delegated session (`auth.delegation.refused`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The list is not the approved one: an RRset, or the owner of a name, changed since the dry run, or an earlier request used the `Idempotency-Key` (`dns.zone.make_static.changed`, `params.digest` the digest of the list as it is now); the zone is not a primary zone, or is a catalog zone (`dns.zone.flip.not_primary`, `dns.zone.flip.catalog`); `dynamic` in a zone without Kerberos settings (`dns.owner.off`). Nothing is written.", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "A flip, a release or a write of this act runs on this node (`dns.zone.flip.busy`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn make_dns_names_static(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    auth: Auth,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<ZoneMakeStatic>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Execute, &ObjectRef::from(id))?;
    if !body.dry_run {
        needs_a_fresh_session(auth, &cx, "/dns/zones/{id}/make-static").await?;
    }
    let report = zones.get()?.make_static(&cx, id, &body).await?;
    let sets = report
        .sets
        .into_iter()
        .map(|set| {
            Ok(MadeStaticItem {
                rrset: rrset_item(&set.rrset, Some(set.revision))?,
                principal: set.rrset.principal,
                owner: set.owner,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    let result = ZoneMakeStaticResult {
        zone: report.zone,
        dry_run: report.dry_run,
        rrsets: report.rrsets,
        to_owner: report.to_owner,
        imported: report.imported,
        left: report.left,
        more: report.more,
        digest: report.digest,
        sets,
        revision: report.revision,
    };
    Ok((StatusCode::OK, Json(result)).into_response())
}

#[cfg(test)]
mod tests;
