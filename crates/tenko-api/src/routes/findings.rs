//! The findings (U1): one list, one count and one live topic over everything Tenko noticed
//! that a person may need to decide on.
//!
//! Area: findings. Requirements: IPAM-10, IPAM-15, IPAM-21, IPAM-23, IPAM-19.
//!
//! | Endpoint | Success | Errors |
//! |---|---|---|
//! | `GET /findings` | 200 page of findings, the most urgent first | 400 `sys.invalid_query`, `sys.invalid_cursor`, `ipam.invalid_filter`, 404 `ipam.not_found` (prefix or site filter), 500 and 503 ("What cannot be read") |
//! | `GET /findings/counts` | 200 counts per severity, area and source | 500 and 503 ("What cannot be read") |
//! | `GET /findings/{id}` | 200 one finding | 404 `findings.not_found`, 500 and 503 ("What cannot be read") |
//!
//! A finding is derived from its source and never stored ([`tenko_ipam::findings`]): an open
//! proposal, a prefix's utilization alarm, a row of the reconciliation view (or a scan
//! artifact on a network's edge address), a job waiting for a person, a health condition of
//! `GET /system/status`. The sources keep their own routes; the counts here are the ones the
//! rail badges, the status bar and the dashboard show, and `sources.proposal` equals the
//! number of open proposals of `GET /proposals?state=open`. The topic `findings` of
//! `GET /events` announces each change of the index.
//!
//! The list takes `severity` (`act`, `review`, `info`), `kind`, `subject` (`address`, `host`,
//! `prefix`, `record`, `job`, `node`, `device`), `area`, `source` (each repeatable or
//! comma-separated), `prefix` (a prefix identifier: findings about it, its addresses and its
//! networks), `site` (a site identifier: the findings of the site's prefixes) and `q` (text
//! of the summary, the subject or the code), and pages like every list (`limit`, `cursor`).
//!
//! # What cannot be read
//!
//! | Answer | When | Worth a retry |
//! |---|---|---|
//! | 503 `findings.unavailable` | This server runs no index | No |
//! | 503 `sys.not_ready`, `reason` `starting` | The first load of the index has not ended; a request waits 5 s for it | Yes, in seconds |
//! | 503 `sys.store.shutting_down` | The node ends before a good load | Yes, after its restart |
//! | 503 `sys.store.stopped` | The store stopped on a storage failure before a good load | Only after its restart |
//! | 500 `sys.store.storage`, 500 `sys.internal` | The first load failed on the disk, or on a panic. Tenko tries again, at most a minute apart | Yes, after a minute |
//! | 500 `sys.store.codec` or `sys.store.storage`, `GET /findings/{id}` only | That finding cannot be read | Not until the record is readable |
//!
//! After a good load the last list always answers. While it may lack something it has one
//! finding more, the marker ([`tenko_ipam::findings::of_unread`]): of the source and the kind
//! `health`, with the code `sys.store.codec`, to act on. It passes every filter except
//! `severity`. While it is up, `GET /findings/{id}` asks the one record of a proposal, an
//! alarm or a job that the index lacks.
//!
//! # Authorization
//!
//! A principal sees a finding when it may read its source: a proposal's finding with read
//! access to the proposal (a scoped reader: where the proposal's subject lies in its scope),
//! an alarm's with read access to the prefix, a job's with read access to the job (its
//! targets), a row of the reconciliation view with read access to observations (a scoped
//! reader: where the address lies in its scope), a health condition with read access to the
//! system. The counts count what the principal sees. The marker goes to everybody who may read
//! the system or something of one of the sources, and names nothing of what is unread. An
//! identifier that the principal may not read answers as one that nothing has. Only the record
//! of a proposal or a job names its scope, and the error of one that cannot be read says that
//! it exists: a principal who may read all of its source gets the error, any other the 404.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State},
};
use tenko_auth::authz::anywhere;
use tenko_core::{
    Action, ObjectKind, ObjectRef, PrefixId, RequestCtx, SiteId, Timestamp, ipam::Prefix,
};
use tenko_ipam::{
    findings::{
        Finding, FindingArea, FindingCounts, FindingKind, FindingLevel, FindingQuery,
        FindingSource, FindingsIndex, SubjectKind, UNREAD_ID,
    },
    scope::ScopeIndex,
    tables::PREFIXES,
};
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt, StoreError};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use super::{
    common::{ReadScope, enum_params, read_scope},
    system::{StatusSources, system_object},
};
use crate::{
    dto::Page,
    extract::Ctx,
    findings::FindingsService,
    list::{Filters, encode_cursor},
    problem::{ApiError, ProblemDetails},
    state::AppState,
};

/// The findings service is not running on this server (503).
pub const UNAVAILABLE: &str = "findings.unavailable";
/// No finding with this identifier, or none the principal may read (404). Params: `id`.
pub const NOT_FOUND: &str = "findings.not_found";

/// What a 503 of the three operations means. It ends as every 503 that can be the store's.
const NOT_LOADED_503: &str = "No findings to answer from: this server runs no index \
    (`findings.unavailable`, a retry does not help); the first load has not ended after 5 s \
    (`sys.not_ready` with `reason` `starting`, try again in seconds); or, before a load was good, \
    the node ends (`sys.store.shutting_down`) or its store stopped on a storage failure \
    (`sys.store.stopped`), try again after its restart: if the request was a change, it may have \
    been made; read it before you try again";
/// What a 500 of the list and of the counts means.
const LOAD_FAILED_500: &str = "The first load of the findings failed on the disk \
    (`sys.store.storage`) or on an internal error (`sys.internal`); Tenko tries again at most a \
    minute apart, so try again after a minute";
/// What a 500 of one finding means.
const ONE_UNREAD_500: &str = "The first load of the findings failed on the disk \
    (`sys.store.storage`) or on an internal error (`sys.internal`); Tenko tries again at most a \
    minute apart, so try again after a minute. Or this finding cannot be read \
    (`sys.store.codec`, `sys.store.storage`): a retry helps only once its record is readable. For \
    a proposal or a job only a principal who may read all of them gets this answer, any other a \
    404. While no read of the reconciliation view has been good since the start, every \
    `reconcile:` identifier answers `sys.store.codec` to a principal who may read observations";

/// How long a request waits for the first load of the index after a start.
const LOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The routes of the area.
pub(crate) fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_findings))
        .routes(routes!(count_findings))
        .routes(routes!(get_finding))
}

/// The service, its index loaded, with fresh health conditions. Without a good load it is the
/// error that the module's table gives.
async fn service(
    app: &AppState,
    service: Option<Extension<Arc<FindingsService>>>,
    sources: StatusSources,
    now: Timestamp,
) -> Result<Arc<FindingsService>, ApiError> {
    let Some(Extension(service)) = service else {
        return Err(ApiError::new(
            UNAVAILABLE,
            503,
            "the findings index does not run on this server",
        ));
    };
    service.wait_loaded(LOAD_WAIT).await?;
    if service.health_stale() {
        let warnings = sources.warnings(app, now).await;
        service.set_health(&warnings, now);
    }
    Ok(service)
}

/// What a principal may read of each source.
struct Access {
    proposals: ReadScope,
    prefixes: ReadScope,
    jobs: ReadScope,
    /// `None` without read access to observations.
    observations: Option<ReadScope>,
    health: bool,
}

impl Access {
    fn of(app: &AppState, cx: &RequestCtx, index: Option<&Arc<ScopeIndex>>) -> Self {
        let scope = |kind| read_scope(app.authorizer.as_deref(), index.cloned(), cx, kind);
        let observations = app
            .authorize(
                &cx.principal,
                Action::Read,
                &anywhere(ObjectKind::Observation),
            )
            .is_ok()
            .then(|| scope(ObjectKind::Observation));
        Self {
            proposals: scope(ObjectKind::Proposal),
            prefixes: scope(ObjectKind::Prefix),
            jobs: scope(ObjectKind::Job),
            observations,
            health: app
                .authorize(&cx.principal, Action::Read, &system_object())
                .is_ok(),
        }
    }

    /// Whether every finding passes.
    fn everything(&self) -> bool {
        self.proposals.is_all()
            && self.prefixes.is_all()
            && self.jobs.is_all()
            && self.observations.as_ref().is_some_and(ReadScope::is_all)
            && self.health
    }

    /// Whether some finding passes, of any source.
    fn anything(&self) -> bool {
        self.health
            || [&self.proposals, &self.prefixes, &self.jobs]
                .into_iter()
                .chain(&self.observations)
                .any(|scope| !scope.is_nothing())
    }

    fn admits(&self, finding: &Finding) -> bool {
        if finding.id == UNREAD_ID {
            return self.anything();
        }
        let object = record_of(finding);
        let by =
            |scope: &ReadScope| scope.admits_by(|index| index.anchors_of_finding(object, finding));
        match finding.source {
            FindingSource::Proposal => by(&self.proposals),
            FindingSource::Alarm => by(&self.prefixes),
            FindingSource::Job => by(&self.jobs),
            // The topology is a read of observations, as its map is.
            FindingSource::Reconcile | FindingSource::Topology => {
                self.observations.as_ref().is_some_and(by)
            }
            FindingSource::Health => self.health,
        }
    }

    /// Whether the principal may ask for the record of the finding `id`, which the index
    /// lacks. An alarm's identifier is its prefix, so its scope is known before the read; the
    /// scope of a proposal and of a job is known only from the record.
    fn may_ask(&self, id: &str) -> bool {
        let Some((source, record)) = id.split_once(':') else {
            return false;
        };
        if source == FindingSource::Proposal.as_str() {
            !self.proposals.is_nothing()
        } else if source == FindingSource::Job.as_str() {
            !self.jobs.is_nothing()
        } else if source == FindingSource::Alarm.as_str() {
            record
                .parse::<PrefixId>()
                .is_ok_and(|prefix| self.prefixes.admits(&ObjectRef::from(prefix)))
        } else {
            source == FindingSource::Reconcile.as_str()
                && (self.observations.as_ref()).is_some_and(|scope| !scope.is_nothing())
        }
    }

    /// Whether the principal may learn that the record of the finding `id` cannot be read, and
    /// so that it exists. The scope of an alarm is known ([`Self::may_ask`]); that of a
    /// proposal or a job is not, so only who reads all of them may.
    fn may_know_unread(&self, id: &str) -> bool {
        match id.split_once(':') {
            Some(("alarm", _)) => true,
            Some(("proposal", _)) => self.proposals.is_all(),
            Some(("job", _)) => self.jobs.is_all(),
            _ => false,
        }
    }
}

/// The record a finding stands for, as authorization knows it.
fn record_of(finding: &Finding) -> ObjectRef {
    let id = || Uuid::parse_str(&finding.evidence.id).unwrap_or(Uuid::nil());
    match finding.source {
        FindingSource::Proposal => ObjectRef::new(ObjectKind::Proposal, id()),
        FindingSource::Alarm => ObjectRef::new(ObjectKind::Prefix, id()),
        FindingSource::Job => ObjectRef::new(ObjectKind::Job, id()),
        FindingSource::Reconcile | FindingSource::Topology => {
            ObjectRef::new(ObjectKind::Observation, Uuid::nil())
        }
        FindingSource::Health => system_object(),
    }
}

/// Lists findings, the most urgent first, then the newest.
#[utoipa::path(
    get,
    path = "/findings",
    tag = "findings",
    operation_id = "list_findings",
    summary = "List findings",
    description = "U1. Everything Tenko noticed that a person may need to decide on, from every source (open proposals, utilization alarms, the reconciliation view and scan artifacts, jobs waiting for a person, health conditions), each with a severity (`act`, `review`, `info`), a subject, the evidence by reference and a default action. Ordered by severity, then the newest first. A principal sees the findings whose source it may read. When Tenko could not read everything its findings come from, the list has one finding more, of the kind and the source `health` with the code `sys.store.codec`: findings may then be missing or out of date. Everybody who may read some finding gets it, and it passes every filter except `severity`, so a list of only `review` or `info` does not carry it. It does not speak for the findings of the topology and of the health conditions: one that could not be derived stays as it was or is missing, without it.",
    params(
        crate::list::PageParams,
        ("severity" = Option<String>, Query, description = "Only findings of these severities: `act`, `review`, `info`. Repeat the parameter or separate the values with commas."),
        ("kind" = Option<String>, Query, description = "Only findings of these kinds: `conflict`, `job_waiting`, `utilization`, `unknown_device`, `orphaned_record`, `orphaned_address`, `ptr_mismatch`, `intent_differs`, `outside_prefixes`, `vlan`, `host_name`, `dns`, `ghost`, `scan_artifact`, `health`, `topology_root`, `wlan_class`, `wlan_prefix`."),
        ("subject" = Option<String>, Query, description = "Only findings whose subject is of these kinds: `address`, `host`, `prefix`, `record`, `job`, `node`, `device`."),
        ("area" = Option<String>, Query, description = "Only findings of these areas: `ipam`, `dns`, `dhcp`, `discovery`, `topology`, `jobs`, `connectors`, `nodes`, `settings`."),
        ("source" = Option<String>, Query, description = "Only findings of these sources: `proposal`, `alarm`, `reconcile`, `job`, `health`, `topology`."),
        ("prefix" = Option<String>, Query, description = "Only findings about this prefix (identifier): its own subject, an address or a network inside it."),
        ("site" = Option<String>, Query, description = "Only findings about the prefixes of this site (identifier)."),
        ("q" = Option<String>, Query, description = "Only findings whose summary, subject or code contains this text (without case).")
    ),
    responses(
        (status = 200, description = "A page of findings", body = Page<Finding>),
        (status = 400, description = "Invalid parameter (`sys.invalid_query`, `sys.invalid_cursor`, `ipam.invalid_filter`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "The prefix or site filter names no prefix or site (`ipam.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 500, description = LOAD_FAILED_500, body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = NOT_LOADED_503, body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn list_findings(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    findings: Option<Extension<Arc<FindingsService>>>,
    index: Option<Extension<Arc<ScopeIndex>>>,
    sources: StatusSources,
    filters: Filters,
) -> Result<Json<Page<Finding>>, ApiError> {
    filters.only(&[
        "severity", "kind", "subject", "area", "source", "prefix", "site", "q",
    ])?;
    let page = filters.page()?;
    let scope = filters.scope("findings");
    let mut query = FindingQuery {
        severities: enum_params::<FindingLevel>(&filters, "severity", "a severity")?,
        kinds: enum_params::<FindingKind>(&filters, "kind", "a finding kind")?,
        subjects: enum_params::<SubjectKind>(&filters, "subject", "a subject kind")?,
        areas: enum_params::<FindingArea>(&filters, "area", "an area")?,
        sources: enum_params::<FindingSource>(&filters, "source", "a source")?,
        within: None,
        text: filters
            .get("q")?
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned),
        limit: Some(page.limit()?),
        cursor: page.cursor::<String>(scope)?,
    };
    let prefix = filters.parse::<PrefixId>("prefix")?;
    let site = filters.parse::<SiteId>("site")?;
    if prefix.is_some() || site.is_some() {
        query.within = Some(within(&app, prefix, site).await?);
    }
    let service = service(&app, findings, sources, cx.now).await?;
    let access = Access::of(&app, &cx, index.as_ref().map(|Extension(index)| index));
    let found = if access.everything() {
        service.index().list(&query, &|_| true)?
    } else {
        service
            .index()
            .list(&query, &|finding: &Finding| access.admits(finding))?
    };
    Ok(Json(Page::new(
        found.items,
        found
            .next_cursor
            .map(|cursor| encode_cursor(scope, &cursor)),
        found.revision,
    )))
}

/// The prefixes of a prefix and a site filter: the prefix itself, the prefixes of the
/// site; both given, the prefix when it is the site's.
async fn within(
    app: &AppState,
    prefix: Option<PrefixId>,
    site: Option<SiteId>,
) -> Result<Vec<(PrefixId, tenko_core::VrfId, ipnet::IpNet)>, ApiError> {
    let view = app.store.read(ReadConsistency::Local).await?;
    let mut out = Vec::new();
    if let Some(id) = prefix {
        let found: Prefix = view
            .get_typed(&PREFIXES, &id)?
            .map(|(prefix, _)| prefix)
            .filter(|prefix| !prefix.meta.is_deleted())
            .ok_or_else(|| ApiError::from(tenko_ipam::IpamError::not_found(ObjectRef::from(id))))?;
        if site.is_none_or(|site| found.site == Some(site)) {
            out.push((found.id, found.vrf, found.cidr));
        }
        return Ok(out);
    }
    if let Some(site) = site {
        if view
            .get_typed(&tenko_ipam::tables::SITES, &site)?
            .is_none_or(|(found, _)| found.meta.is_deleted())
        {
            return Err(tenko_ipam::IpamError::not_found(ObjectRef::from(site)).into());
        }
        for (_, found, _) in view.scan_typed(&PREFIXES, KeyRange::all(), usize::MAX, false)? {
            let found: Prefix = found;
            if !found.meta.is_deleted() && found.site == Some(site) {
                out.push((found.id, found.vrf, found.cidr));
            }
        }
    }
    Ok(out)
}

/// Counts the findings per severity, area and source.
#[utoipa::path(
    get,
    path = "/findings/counts",
    tag = "findings",
    operation_id = "count_findings",
    summary = "Count findings per severity, area and source",
    description = "U1. The counts every surface reads: the rail badges, the status bar and the dashboard. `problems` is `act` plus `review`; information is never counted as a problem. `sources.proposal` equals the open proposals of `GET /proposals?state=open`. A principal counts the findings whose source it may read. The finding that says that something could not be read (`sys.store.codec`) counts among `act`, the area `nodes` and the source `health`.",
    responses(
        (status = 200, description = "The counts", body = FindingCounts),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 500, description = LOAD_FAILED_500, body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = NOT_LOADED_503, body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn count_findings(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    findings: Option<Extension<Arc<FindingsService>>>,
    index: Option<Extension<Arc<ScopeIndex>>>,
    sources: StatusSources,
    filters: Filters,
) -> Result<Json<FindingCounts>, ApiError> {
    filters.only(&[])?;
    let service = service(&app, findings, sources, cx.now).await?;
    let access = Access::of(&app, &cx, index.as_ref().map(|Extension(index)| index));
    Ok(Json(if access.everything() {
        service.index().counts()
    } else {
        service
            .index()
            .counts_where(&|finding: &Finding| access.admits(finding))
    }))
}

/// Shows one finding.
#[utoipa::path(
    get,
    path = "/findings/{id}",
    tag = "findings",
    operation_id = "get_finding",
    summary = "Get one finding",
    params(("id" = String, Path, description = "Finding identifier, such as `proposal:<id>` or `reconcile:<digest>`")),
    responses(
        (status = 200, description = "The finding", body = Finding),
        (status = 401, description = "No valid session or token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such finding, or none the principal may read (`findings.not_found`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 500, description = ONE_UNREAD_500, body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = NOT_LOADED_503, body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn get_finding(
    State(app): State<AppState>,
    Ctx(cx): Ctx,
    findings: Option<Extension<Arc<FindingsService>>>,
    index: Option<Extension<Arc<ScopeIndex>>>,
    sources: StatusSources,
    Path(id): Path<String>,
) -> Result<Json<Finding>, ApiError> {
    let service = service(&app, findings, sources, cx.now).await?;
    let access = Access::of(&app, &cx, index.as_ref().map(|Extension(index)| index));
    let found = match service.index().get(&id) {
        Some(finding) => Some(finding),
        None => unlisted(&app, service.index(), &access, &id).await?,
    };
    found
        .filter(|finding| access.everything() || access.admits(finding))
        .map(Json)
        .ok_or_else(|| {
            ApiError::new(NOT_FOUND, 404, format!("no finding {id}")).with_param("id", id.clone())
        })
}

/// The finding `id` that the index lacks: none while the index has everything. While the
/// marker is up its own record answers, or that the record cannot be read, to whom that may be
/// said; a finding of the reconciliation view has no record, and is unknown once the view was
/// read.
async fn unlisted(
    app: &AppState,
    index: &FindingsIndex,
    access: &Access,
    id: &str,
) -> Result<Option<Finding>, ApiError> {
    if index.get(UNREAD_ID).is_none() || !access.may_ask(id) {
        return Ok(None);
    }
    if id.starts_with("reconcile:") {
        return if index.view_never_read() {
            Err(ApiError::new(
                StoreError::CODEC,
                500,
                "the findings of the reconciliation view cannot be read",
            ))
        } else {
            Ok(None)
        };
    }
    let view = app.store.read(ReadConsistency::Local).await?;
    match FindingsIndex::read_record(view.as_ref(), id) {
        Err(error)
            if (error.is(StoreError::CODEC) || error.is(StoreError::STORAGE))
                && !access.may_know_unread(id) =>
        {
            Ok(None)
        }
        read => Ok(read?),
    }
}

#[cfg(test)]
pub(crate) mod testkit;
#[cfg(test)]
mod tests;
