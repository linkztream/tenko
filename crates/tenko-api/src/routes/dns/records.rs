//! `GET /dns/zones/{id}/records`, `POST .../records/batch`, `POST .../records/import` and
//! `GET .../records/export` (MIG-15).
//!
//! The batch applies its changes together or not at all; `dry_run=true` answers the diff
//! without writing. The import answers its preview with `dry_run=true` (200) and otherwise
//! starts the job `dns.import` (202 with `Location: /api/v1/jobs/{id}`), whose final step
//! carries the report. The export answers the zone file as `text/dns`.

use axum::{
    Json,
    extract::{FromRequest as _, Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use tenko_cluster::model::tables::NODES;
use tenko_core::{
    Action, CodedError, ObjectRef, Revision,
    dns::{Origin, RrSet, RrSetKey, ZoneId},
};
use tenko_dns::zone::{
    RrSetFilter, ZoneService,
    import::{
        ClaimDigest, ClaimRequest, ClaimRule, HeldReason, ImportReport, ImportRequest, claim,
    },
    records::{BatchOutcome, Change, Op},
};
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt as _};

use super::{
    ClaimHeldName, ClaimHeldReason, ClaimableName, DnsJobStarted, DryRunParams, ExportParams,
    ImportLoss, ImportTypeCount, RecordBatch, RecordBatchResult, RecordDiff, RecordFilters,
    RecordOp, RrSetItem, ZoneFileClaimable, ZoneFileImport, ZoneFileImportReport, Zones,
    flip::refuse_held_zone, parse_id,
};
use crate::{
    API_BASE,
    dto::Page,
    extract::Ctx,
    list::{CursorScope, PageParams, encode_key_cursor},
    problem::{ApiError, ProblemDetails},
    routes::auth::ApiJson,
    state::AppState,
};

/// The item of an RRset, with the revision it stands at when it is stored.
pub(crate) fn rrset_item(rrset: &RrSet, revision: Option<Revision>) -> Result<RrSetItem, ApiError> {
    Ok(RrSetItem {
        scope: rrset.scope.clone(),
        name: rrset.name.clone(),
        rtype: rrset.rtype,
        ttl: rrset.ttl,
        records: rrset.records()?,
        origin: rrset.origin,
        key: rrset.key.clone(),
        updated: rrset.updated.clone(),
        revision,
    })
}

#[utoipa::path(
    get,
    path = "/dns/zones/{id}/records",
    tag = "dns",
    operation_id = "list_dns_records",
    summary = "List the RRsets of a zone",
    description = "Scope: `dns.read`. The RRsets of one scope in canonical name order (RFC 4034), types ascending; `name` keeps the owners whose name relative to the apex (or whole name) starts with the text, `@` the apex. A takeover script's delegated session (ADR 0038) calls it after a person started the run's window, for a zone its run created only; any other id answers 404, whether or not such a zone exists.",
    params(("id" = String, Path, description = "Zone identifier (UUID)"), RecordFilters),
    responses(
        (status = 200, description = "A page of RRsets in name and type order", body = Page<RrSetItem>),
        (status = 400, description = "The request is malformed (`sys.invalid_query`, `sys.invalid_cursor`), or the scope does not exist (`dns.zone.invalid`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.read`; a takeover script's delegated session before the run's window (`auth.delegation.refused`, `params.reason` `condition`) or whose run is not open (`run`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone, or for a delegated session not one its run created (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn list_dns_records(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    Path(id): Path<String>,
    Query(filters): Query<RecordFilters>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Read, &ObjectRef::from(id))?;
    let service = zones.get()?;
    let page = PageParams {
        limit: filters.limit,
        cursor: filters.cursor.clone(),
        at_least: None,
    };
    let limit = page.limit()?;
    let filter = RrSetFilter {
        scope: filters.scope.clone().unwrap_or_default(),
        name: filters.name.clone(),
        rtype: filters.rtype,
        origin: filters.origin,
    };
    let cursor_scope = CursorScope::new("dns.records")
        .with(&id.to_string())
        .with(filter.scope.as_str())
        .with(filter.name.as_deref().unwrap_or_default())
        .with(
            &filter
                .rtype
                .map(|rtype| rtype.to_string())
                .unwrap_or_default(),
        )
        .with(
            &filter
                .origin
                .map(|origin| format!("{origin:?}"))
                .unwrap_or_default(),
        );
    let after = page.key_cursor(cursor_scope)?;
    let view = service.view(None).await?;
    let zone = ZoneService::zone(view.as_ref(), id)?.zone;
    if !zone.has_scope(&filter.scope) {
        return Err(tenko_dns::zone::ZoneError::zone_invalid(
            "scope",
            "the zone has no such scope",
        )
        .into());
    }
    let (rows, next) = ZoneService::rrsets(view.as_ref(), &zone, &filter, after.as_deref(), limit)?;
    let items = rows
        .iter()
        .map(|(rrset, revision)| rrset_item(rrset, Some(*revision)))
        .collect::<Result<Vec<_>, _>>()?;
    let next = next.map(|key| encode_key_cursor(cursor_scope, &key));
    Ok(Json(Page::new(items, next, view.revision())).into_response())
}

fn batch_result(outcome: &BatchOutcome) -> Result<RecordBatchResult, ApiError> {
    let serial = outcome.serial();
    let revision = outcome.written.as_ref().map(|written| written.revision);
    let changes = outcome
        .diff
        .iter()
        .map(|diff| {
            let before = outcome.before.get(&diff.key).copied();
            let item = |rrset: Option<&RrSet>, revision| {
                rrset.map(|rrset| rrset_item(rrset, revision)).transpose()
            };
            Ok(RecordDiff {
                scope: diff.key.scope.clone(),
                name: diff.key.name.clone(),
                rtype: diff.key.rtype,
                before: item(diff.before.as_ref(), before)?,
                after: item(diff.after.as_ref(), revision)?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(RecordBatchResult {
        dry_run: outcome.dry_run,
        changes,
        serial,
        revision,
    })
}

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/records/batch",
    tag = "dns",
    operation_id = "change_dns_records",
    summary = "Change RRsets of a zone in one batch",
    description = "Scope: `dns.write`. The changes run in order and apply together or not at all: `set` replaces an RRset, `add` and `remove` change its records (an RRset left empty is deleted), `delete` removes it. The SOA follows the zone settings; the serial moves once per scope the batch touches. A change of an RRset of another origin needs `take_over`. `dry_run=true` answers the diff without writing.",
    params(("id" = String, Path, description = "Zone identifier (UUID)"), DryRunParams),
    request_body(content = RecordBatch, content_type = "application/json"),
    responses(
        (status = 200, description = "The diff, and after a write the serial and revision", body = RecordBatchResult),
        (status = 400, description = "The request is malformed (`sys.invalid_request`, `sys.invalid_value`), a record breaks a rule of its type (`dns.record.invalid`), or the zone holds no records or lacks the scope (`dns.zone.invalid`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "RRsets conflict (`dns.record.conflict`), belong to another origin without `take_over` (`dns.record.origin`), or an RRset is not at the `expect_revision` of its change (`dns.record.changed`, parameters `scope`, `name` and `type` of the first such change in the request). For `dns.record.changed`: This request wrote nothing. An earlier request with the same `Idempotency-Key` can have made the change: read the RRset. When it did and each RRset stands at its revision again, the parameters are those of the first change with `expect_revision`.", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn change_dns_records(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    Path(id): Path<String>,
    Query(query): Query<DryRunParams>,
    ApiJson(body): ApiJson<RecordBatch>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Update, &ObjectRef::from(id))?;
    let service = zones.get()?;
    let mut conditions = Vec::new();
    let mut changes = Vec::with_capacity(body.changes.len());
    for change in body.changes {
        let scope = change.scope.unwrap_or_default();
        if let Some(revision) = change.expect_revision {
            let key = RrSetKey {
                zone: id,
                scope: scope.clone(),
                name: change.name.clone(),
                rtype: change.rtype,
            };
            conditions.push((key, revision));
        }
        changes.push(Change {
            op: match change.op {
                RecordOp::Set => Op::Set,
                RecordOp::Add => Op::Add,
                RecordOp::Remove => Op::Remove,
                RecordOp::Delete => Op::Delete,
            },
            scope,
            name: change.name,
            rtype: change.rtype,
            ttl: change.ttl,
            records: change.records,
            take_over: change.take_over.unwrap_or(false),
            origin: Origin::Manual,
        });
    }
    let dry_run = query.dry_run.unwrap_or(false);
    let outcome = service
        .change_records_if(&cx, id, &changes, &conditions, dry_run)
        .await?;
    Ok(Json(batch_result(&outcome)?).into_response())
}

/// The reason a candidate stays static, in the answer's form.
fn held_reason(reason: HeldReason) -> ClaimHeldReason {
    match reason {
        HeldReason::Reserved => ClaimHeldReason::Reserved,
        HeldReason::ServiceName => ClaimHeldReason::ServiceName,
        HeldReason::NameServer => ClaimHeldReason::NameServer,
        HeldReason::TenkoNode => ClaimHeldReason::TenkoNode,
        HeldReason::ServiceTarget => ClaimHeldReason::ServiceTarget,
        HeldReason::NotAHost => ClaimHeldReason::NotAHost,
        HeldReason::OtherData => ClaimHeldReason::OtherData,
        HeldReason::Rule => ClaimHeldReason::Rule,
        HeldReason::TooMany => ClaimHeldReason::TooMany,
        HeldReason::NotApproved => ClaimHeldReason::NotApproved,
    }
}

/// The claim part of an import request: the rule, the approval, the page, and the host
/// names of the Tenko nodes, which no claimable name may take.
async fn claim_request(
    app: &AppState,
    body: Option<ZoneFileClaimable>,
) -> Result<ClaimRequest, ApiError> {
    let body = body.unwrap_or_default();
    let within = body
        .within
        .iter()
        .map(|net| {
            net.trim().parse::<ipnet::IpNet>().map_err(|_| {
                ApiError::from_coded_error(
                    CodedError::new(
                        claim::CLAIMABLE_INVALID,
                        400,
                        format!("claimable.within: {net} is not a prefix (address/length)"),
                    )
                    .with_param("field", "within"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let approval = body
        .approve
        .as_deref()
        .map(str::parse::<ClaimDigest>)
        .transpose()?;
    let after = body.after.as_deref().map(claim::parse_cursor).transpose()?;
    Ok(ClaimRequest {
        rule: ClaimRule {
            under: body.under,
            within,
            except: body.except,
        },
        approval,
        after,
        limit: body.limit.map(|limit| limit as usize),
        reserved_hosts: node_hosts(app).await?,
    })
}

/// The host names of the Tenko nodes: this node's and every enrolled node's.
async fn node_hosts(app: &AppState) -> Result<Vec<String>, ApiError> {
    let mut hosts: Vec<String> = app.platform.node.name.iter().cloned().collect();
    let view = app.store.read(ReadConsistency::Local).await?;
    let nodes = view.scan_typed(&NODES, KeyRange::all(), claim::MAX_RESERVED_HOSTS, false)?;
    hosts.extend(nodes.into_iter().map(|(_, node, _)| node.name));
    hosts.truncate(claim::MAX_RESERVED_HOSTS);
    Ok(hosts)
}

/// The answer form of an import report.
pub(crate) fn import_report(report: ImportReport) -> ZoneFileImportReport {
    ZoneFileImportReport {
        dry_run: report.dry_run,
        added: report.added,
        replaced: report.replaced,
        removed: report.removed,
        types: report
            .types
            .into_iter()
            .map(|(rtype, records)| ImportTypeCount {
                rtype,
                records: u32::try_from(records).unwrap_or(u32::MAX),
            })
            .collect(),
        losses: report
            .losses
            .into_iter()
            .map(|loss| ImportLoss {
                line: loss.line,
                code: loss.code,
                detail: loss.detail,
            })
            .collect(),
        claimable: report.claimable,
        serial: report.serial,
        revision: report.revision,
        claimable_digest: report.claimable_digest,
        claimable_names: report
            .claimable_names
            .into_iter()
            .map(|entry| ClaimableName {
                name: entry.name,
                rtype: entry.rtype,
                line: entry.line,
                claimant: entry.claimant,
                records: entry.records,
                more: entry.more,
            })
            .collect(),
        claimable_next: report.claimable_next,
        claimable_overflow: report.claimable_overflow,
        held_back: report.held_back,
        held_back_names: report
            .held_back_names
            .into_iter()
            .map(|entry| ClaimHeldName {
                name: entry.name,
                rtype: entry.rtype,
                line: entry.line,
                reason: held_reason(entry.reason),
            })
            .collect(),
    }
}

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/records/import",
    tag = "dns",
    operation_id = "import_dns_zone_file",
    summary = "Import a zone file into a zone",
    description = "Scope: `dns.write`. `$ORIGIN` and `$TTL` are honored, `$GENERATE` is expanded, `$INCLUDE` is refused. With `dry_run=true` the file is read against the zone and the answer is the preview: records per type, the RRsets that would be added, replaced and removed, and the losses. Without it the preview runs first and then the import job (`dns.import`) starts; its steps write the RRsets in chunks and its final step's output is the report (JSON). In the `windows` dialect the preview also lists, a page at a time, the A, AAAA and PTR RRsets that would become claimable by the computer they name, with the digest that approves exactly that set, and the candidates that stay static with the reason. An import makes names claimable only with `claimable.approve` set to that digest; without it every candidate is imported static.",
    params(("id" = String, Path, description = "Zone identifier (UUID)"), DryRunParams),
    request_body(content = ZoneFileImport, content_type = "application/json"),
    responses(
        (status = 200, description = "The preview of a dry run", body = ZoneFileImportReport),
        (status = 202, description = "The import job; follow it at the `Location`", body = DnsJobStarted),
        (status = 400, description = "The request is malformed (`sys.invalid_request`), the zone holds no records or lacks the scope (`dns.zone.invalid`), or the claimable part is malformed or past its bounds, or given outside the `windows` dialect (`dns.import.claimable_invalid`, parameter `field`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.write`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 408, description = "The zone file did not arrive within ten minutes (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The approved claimable set is not the one the file, the zone, its records and the DHCIDs at the pointers' targets give now (`dns.import.claimable_changed`, parameter `digest`): preview again", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 413, description = "The request is larger than 512 MiB (`sys.body_too_large`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "The zone file does not parse, uses `$INCLUDE`, holds more than 10,000,000 records or makes more than 1,000,000 with `$GENERATE`, or would leave the zone with more than 10,000,000 RRsets (`dns.zonefile.invalid`, parameters `line` and `reason`); or an approval of a file with more than 250,000 candidates (`dns.import.claimable_too_many`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "An import of the zone is running, or two imports are (`dns.import.busy`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn import_dns_zone_file(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    Path(id): Path<String>,
    Query(query): Query<DryRunParams>,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Update, &ObjectRef::from(id))?;
    let service = zones.get()?;
    // One import request is read and checked at a time, after its authorization; its body
    // has a deadline, so a slow sender cannot hold the permit.
    let Ok(_permit) = super::super::dns::IMPORT_READS.acquire().await else {
        return Err(ApiError::from_coded_error(CodedError::new(
            tenko_core::error::codes::INTERNAL,
            500,
            "the import is not available",
        )));
    };
    let ApiJson(body) = tokio::time::timeout(
        std::time::Duration::from_secs(super::super::dns::IMPORT_BODY_SECS),
        ApiJson::<ZoneFileImport>::from_request(request, &()),
    )
    .await
    .map_err(|_| {
        ApiError::from_coded_error(CodedError::new(
            tenko_core::error::codes::INVALID_REQUEST,
            408,
            "the zone file did not arrive within ten minutes",
        ))
    })??;
    let request = ImportRequest {
        zone: id,
        scope: body.scope.unwrap_or_default(),
        text: body.zone_file,
        replace: body.replace,
        dialect: match body.dialect.unwrap_or_default() {
            super::ZoneFileDialect::Rfc1035 => tenko_dns::zone::zonefile::Dialect::Rfc1035,
            super::ZoneFileDialect::Windows => tenko_dns::zone::zonefile::Dialect::Windows,
        },
        claim: claim_request(&app, body.claimable).await?,
    };
    if query.dry_run.unwrap_or(false) {
        let report = service.preview_import(&cx, &request).await?;
        return Ok(Json(import_report(report)).into_response());
    }
    let zone_row = |view: &dyn tenko_store::ReadView| refuse_held_zone(view, id, "import into");
    let (job_id, _) = service.start_import_with(&cx, request, zone_row).await?;
    let mut response = (StatusCode::ACCEPTED, Json(DnsJobStarted { job_id })).into_response();
    if let Ok(location) = HeaderValue::from_str(&format!("{API_BASE}/jobs/{job_id}")) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/dns/zones/{id}/records/export",
    tag = "dns",
    operation_id = "export_dns_zone_file",
    summary = "Export a zone as a zone file",
    description = "Scope: `dns.read`. RFC 1035 text: `$ORIGIN` and `$TTL`, the apex SOA, then every RRset in canonical name order with the types ascending, one record per line, owners relative to the apex. The same data gives the same bytes, and a file the export wrote imports and exports to the same bytes (MIG-15). Every export writes the audit record `dns.zone.export`.",
    params(("id" = String, Path, description = "Zone identifier (UUID)"), ExportParams),
    responses(
        (status = 200, description = "The zone file (RFC 1035) in byte-stable order (MIG-15)", body = String, content_type = "text/dns"),
        (status = 400, description = "The request is malformed (`sys.invalid_request`), or the zone holds no records or lacks the scope (`dns.zone.invalid`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.read`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn export_dns_zone_file(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    Path(id): Path<String>,
    Query(query): Query<ExportParams>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Read, &ObjectRef::from(id))?;
    let service = zones.get()?;
    let scope = query.scope.unwrap_or_default();
    let file = service.export(&cx, id, &scope).await?;
    let disposition = format!("attachment; filename=\"{}.zone\"", file.zone);
    let mut response = (StatusCode::OK, file.text).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/dns"));
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}
