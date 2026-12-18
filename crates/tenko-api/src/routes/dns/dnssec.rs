//! `GET /dns/zones/{id}/dnssec`, `POST /dns/zones/{id}/dnssec/rollover` and
//! `POST /dns/zones/{id}/dnssec/rollover/confirm` (WP6.3, ADR 0018): the signing state of a
//! zone, the start of a key rollover and the confirmation that the parent holds the new DS.
//!
//! The state shows the keys without their private parts, each with its DNSKEY record, the
//! DS records the parent should hold (SHA-256, for the KSK or CSK that is published or
//! active), the serial last signed, the earliest signature expiry, the rollover that runs
//! and the health findings of the zone. Signing is switched on and off through the zone's
//! `dnssec` policy (`PATCH /dns/zones/{id}`, which needs `dns.keys` for a changed policy);
//! the signer acts on the change.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State, rejection::BytesRejection},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use tenko_auth::authz::anywhere;
use tenko_core::{
    Action, CodedError, JobId, ObjectKind, ObjectRef, Timestamp,
    dns::{DnssecKeyMeta, RecordData, ZoneId},
};
use tenko_dns::{
    dnssec::{crypto, health, keys, rollover},
    zone::ZoneService,
};
use tenko_jobs::{
    DNSSEC_PARENT, JobEngine, JobError, JobKind, JobQuery, JobState, JobSummary, StepState,
};

use super::{
    DnsJobStarted, DnssecFinding, DnssecKeyItem, DnssecStatus, RolloverRequest, Zones, parse_id,
};
use crate::{
    API_BASE,
    extract::Ctx,
    problem::{ApiError, ProblemDetails},
    routes::{
        auth::ApiJson,
        jobs::{CompleteStepRequest, complete_parent, may_act_on_keys, parse_complete_body},
        not_implemented,
    },
    state::AppState,
};

fn key_item(key: &DnssecKeyMeta) -> DnssecKeyItem {
    DnssecKeyItem {
        id: key.id,
        role: key.role,
        algorithm: key.algorithm,
        key_tag: key.key_tag,
        state: key.state,
        dnskey: crypto::dnskey(key.role, key.algorithm, &key.public_key.0),
        published: key.published,
        activated: key.activated,
        retired: key.retired,
    }
}

#[utoipa::path(
    get,
    path = "/dns/zones/{id}/dnssec",
    tag = "dns",
    operation_id = "get_dns_zone_dnssec",
    summary = "Get the signing state and keys of a zone",
    description = "Scope: `dns.read`. The keys without private parts, the DS records for the \
                   parent, the serial last signed, the earliest signature expiry, the \
                   rollover that runs and the health findings (OPS-09). A zone that was never \
                   signed answers its mode and no keys.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    responses(
        (status = 200, description = "The signing state, the keys without private parts and the DS records", body = DnssecStatus),
        (status = 400, description = "The request is malformed (`sys.invalid_request`, `sys.invalid_value`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.read`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn get_dns_zone_dnssec(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(&cx.principal, Action::Read, &ObjectRef::from(id))?;
    let service = zones.get()?;
    let view = service.view(None).await?;
    let zone = ZoneService::zone(view.as_ref(), id)?.zone;
    let state = ZoneService::sign_state(view.as_ref(), id)?.map(|(state, _)| state);
    let status = match state {
        Some(state) => DnssecStatus {
            zone: id,
            mode: zone.dnssec.mode,
            keys: state.keys.iter().map(key_item).collect(),
            ds: keys::ds_records(&zone.name, &state),
            signed_serial: state.signed_serial,
            last_signed: state.last_signed,
            expires: state.expires,
            next_resign: state.next_resign,
            rollover_job: state.rollover_job,
            findings: health::findings(&zone, &state, Timestamp::now())
                .into_iter()
                .map(|finding| DnssecFinding {
                    code: finding.code.to_owned(),
                    detail: finding.detail,
                })
                .collect(),
        },
        None => DnssecStatus {
            zone: id,
            mode: zone.dnssec.mode,
            keys: Vec::new(),
            ds: Vec::<RecordData>::new(),
            signed_serial: None,
            last_signed: None,
            expires: None,
            next_resign: None,
            rollover_job: None,
            findings: Vec::new(),
        },
    };
    Ok((StatusCode::OK, Json(status)).into_response())
}

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/dnssec/rollover",
    tag = "dns",
    operation_id = "start_dns_key_rollover",
    summary = "Start a DNSSEC key rollover",
    description = "Scope: `dns.keys`. Starts the job `dns.dnssec.rollover` for the role: a ZSK \
                   rolls by pre-publication (publish, wait the DNSKEY TTL, sign with the new \
                   key, wait the largest TTL, retire the old one), a KSK or CSK by double KSK \
                   with CDS and CDNSKEY (publish beside the old key, wait, a person confirms \
                   the new DS at the parent, the new key takes over, wait, retire). Audited as \
                   `dns.key.rollover`; every step as `dns.dnssec.rollover`.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    request_body(content = RolloverRequest, content_type = "application/json"),
    responses(
        (status = 202, description = "The rollover job; follow it at the `Location`", body = DnsJobStarted),
        (status = 400, description = "The request is malformed, or the zone does not use the role (`dns.zone.invalid`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.keys`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The zone is not signed online (`dns.dnssec.not_online`) or a rollover runs (`dns.dnssec.rollover_running`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn start_dns_key_rollover(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<RolloverRequest>,
) -> Result<Response, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    app.authorize(
        &cx.principal,
        Action::Execute,
        &anywhere(ObjectKind::DnsKey),
    )?;
    let service = zones.get()?;
    let role = body.role;
    let job = service
        .start_rollover(&cx, id, role, |zone, _| rollover::job_spec(zone, role))
        .await?;
    let mut response = (StatusCode::ACCEPTED, Json(DnsJobStarted { job_id: job })).into_response();
    if let Ok(location) = HeaderValue::from_str(&format!("{API_BASE}/jobs/{job}")) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    Ok(response)
}

#[utoipa::path(
    post,
    path = "/dns/zones/{id}/dnssec/rollover/confirm",
    tag = "dns",
    operation_id = "confirm_dns_parent_ds",
    summary = "Confirm the DS at the parent for a key rollover",
    description = "Scope: `dns.keys`. Completes the step `dns.dnssec.parent` of the zone's KSK \
                   or CSK rollover once the parent has served the new DS for at least the TTL of \
                   the old DS records; while that rollover rolls back, it completes the step's \
                   undo task instead, once the new DS is removed from the parent if the new key \
                   is not active, or kept there if it is. When more than one job of the zone \
                   waits for its parent (a rollover started while an earlier one's undo task \
                   waits), it completes none and answers 409 naming the jobs: complete the one \
                   meant with `POST /api/v1/jobs/{id}/steps/{index}/complete`. \
                   The jobs route completes both too for a caller \
                   with `dns.keys` and refuses them to anyone else (`jobs.step.reserved`). \
                   The body is empty or `{\"note\": \"...\"}`, \
                   kept in the job's transition log and its audit record.",
    params(("id" = String, Path, description = "Zone identifier (UUID)")),
    request_body(
        content = Option<CompleteStepRequest>,
        description = "An optional note about what was done at the parent",
        content_type = "application/json"
    ),
    responses(
        (status = 200, description = "The step or its undo task is done; the job after the request", body = JobSummary),
        (status = 400, description = "The request is malformed (`sys.invalid_request`), or the note is longer than 4,096 bytes (`jobs.note.too_long`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "The principal lacks the scope `dns.keys`", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such zone (`dns.zone.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "No rollover of the zone waits for its parent (`jobs.step.not_waiting`), more than one job of the zone waits for it (`dns.dnssec.rollover_running`, `params.jobs` the jobs; nothing is completed), or the step stopped waiting during the request (`jobs.invalid_transition`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "The job engine does not run on this node (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(super) async fn confirm_dns_parent_ds(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    zones: Zones,
    engine: Option<Extension<JobEngine>>,
    Path(id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<JobSummary>, ApiError> {
    let id = parse_id::<ZoneId>(&id)?;
    may_act_on_keys(&app, &cx)?;
    let request = parse_complete_body(body)?;
    let service = zones.get()?;
    let Some(Extension(engine)) = engine else {
        return Err(not_implemented(
            "POST",
            "/dns/zones/{id}/dnssec/rollover/confirm",
        ));
    };
    let view = service.view(None).await?;
    let zone = ZoneService::zone(view.as_ref(), id)?.zone;
    let rollover =
        ZoneService::sign_state(view.as_ref(), id)?.and_then(|(state, _)| state.rollover_job);
    drop(view);
    // The rollover the zone names first; then its rollovers that roll back, newest first:
    // the undo of the publish step already cleared the name while the parent's undo waits.
    let rolling_back = engine
        .list(&JobQuery {
            states: vec![JobState::RollingBack],
            kinds: vec![JobKind::from_static(rollover::ROLLOVER_JOB)],
            target: Some(ObjectRef::from(id)),
            ..JobQuery::default()
        })
        .await?;
    let candidates = rollover
        .into_iter()
        .chain(rolling_back.items.into_iter().map(|job| job.id));
    // The jobs and their waiting parent steps; the engine checks both again when it writes.
    let mut waiting: Vec<(JobId, u16)> = Vec::new();
    for candidate in candidates {
        // The named rollover is listed again while its publish step is not undone yet.
        if waiting.iter().any(|(job, _)| *job == candidate) {
            continue;
        }
        let job = match engine.job(candidate).await {
            Ok(job) => job,
            Err(JobError::NotFound(_)) => continue,
            Err(error) => return Err(error.into()),
        };
        if !matches!(job.state, JobState::Waiting | JobState::RollingBack) {
            continue;
        }
        let index = job.steps.iter().position(|step| {
            step.kind == DNSSEC_PARENT && matches!(step.state, StepState::WaitingForManual { .. })
        });
        if let Some(index) = index.and_then(|index| u16::try_from(index).ok()) {
            waiting.push((job.id, index));
        }
    }
    let (job, index) = match waiting.as_slice() {
        [] => {
            return Err(ApiError::from_coded_error(
                CodedError::new(
                    "jobs.step.not_waiting",
                    409,
                    format!("no key rollover of zone {} waits for its parent", zone.name),
                )
                .with_param("zone", zone.name.as_str()),
            ));
        }
        [one] => *one,
        // A rollover started while an earlier one's undo waits: a confirm cannot tell which
        // DS change at the parent it is for, so the person completes the one meant by its job.
        many => {
            let routes: Vec<String> = many
                .iter()
                .map(|(job, index)| format!("POST {API_BASE}/jobs/{job}/steps/{index}/complete"))
                .collect();
            let jobs: Vec<String> = many.iter().map(|(job, _)| job.to_string()).collect();
            return Err(ApiError::from_coded_error(
                CodedError::new(
                    tenko_core::dns::codes::DNSSEC_ROLLOVER_RUNNING,
                    409,
                    format!(
                        "{} key rollover jobs of zone {} wait for its parent: {}; complete the \
                         one meant through the jobs route: {}",
                        many.len(),
                        zone.name,
                        jobs.join(", "),
                        routes.join(", ")
                    ),
                )
                .with_param("zone", zone.name.as_str())
                .with_param("jobs", jobs.join(",")),
            ));
        }
    };
    complete_parent(&engine, job, index, request.note, &cx)
        .await
        .map(Json)
}
