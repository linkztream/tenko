//! Health, status, the internal CA root and the OpenAPI document; in-app updates and the
//! module switch in the submodules [`updates`] and [`modules`]. The metrics moved to their
//! own area, `routes/metrics.rs` (WP3.0, owned by WP3.5).
//!
//! Area: system. Owner: WP1.7 (`GET /system/ca-root`: WP1.8b; [`updates`] and [`modules`]:
//! WP2.10).
//! Requirements: API-01, API-10, OPS-05, OPS-19, OPS-22, OPS-24, OPS-25.
//!
//! Liveness, readiness, the CA root and the OpenAPI document are open. `GET /system/status`
//! needs an authenticated principal with read access to the system.
//!
//! `GET /openapi.json` answers the committed `docs/api/openapi.json`, embedded at build
//! time, byte for byte: the document that `tenko openapi` prints and CI compares with the
//! generated one, so the route, the file and the command agree (E3).
//!
//! `GET /system/ca-root` answers the root certificate of the internal CA while the listener
//! is in TLS mode a, so that admin clients and the first-run wizard can install it (Q5). The
//! server binary provides it as the request extension `Arc<CaRootSource>`; without it, or
//! in another TLS mode, the answer is 404 `tls.no_internal_ca`.
//!
//! `GET /system/tls` ([`tls`]) reports the certificate of the listener, the files it comes
//! from and the CA root.
//!
//! `GET /health` and `GET /system/status` name the version the server runs as: the request
//! extension [`RunningVersion`] when the server binary provides it (under the version layout
//! of in-app updates, the version the update service reports), else the crate version.
//!
//! `GET /system/status` shows the leader-only work of the controller (`leader`) when the
//! server binary provides the request extension [`LeaderSource`] (the leader supervisor,
//! WP3.1b); a leader service that gave up adds the warning
//! `cluster.leader.service_failing`, and a clock that differs from the leader's by more
//! than five seconds the warning `cluster.clock_skew` (R35).
//!
//! `POST /system/clock/confirm` ends a hold of the clock guard (`tenko_core::clock`): an
//! administrator of the system, on a session that signed in within five minutes, says the
//! clock of the node the finding names, by its node id, is right. Only that node confirms;
//! another refuses with 409 `sys.clock.other_node`. It is audited as `sys.clock.confirm` with the node, the jump and
//! its reason, answers 204 whether or not a hold was in force, and works during a wait too. The
//! server binary raises the conditions `sys.clock.jumped` and `sys.clock.held` while the clock
//! is held.

use std::sync::{Arc, atomic::Ordering};

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use tenko_cluster::ca::{TlsMode, TlsService};
use tenko_core::{
    Action, CodedError, ObjectKind, ObjectRef, Timestamp,
    audit::{AuditAction, AuditDraft},
    clock,
};
use tenko_store::{
    ApplyStopped, Pressure, ReadConsistency, StoreError, StoreRole, StoreSafety, WriteBatch,
    api::{
        APPLY_STOPPED, DISK_FLOOR_BYTES, DISK_UNKNOWN, FAILED_SIGN_IN_BYTES_PER_MINUTE,
        SIGN_IN_ACCOUNT_BYTES_PER_MINUTE, SIGN_IN_BYTES_PER_MINUTE, SNAPSHOT_FAILED,
    },
};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    dto::system::{
        DataFormatStatus, Health, HostStatus, LeaderServiceState, LeaderStatus, MetricsStatus,
        NodeStatus, Readiness, ReadyQuery, ReadyRole, StatusWarning, StoreDiskView, StoreSummary,
        SystemStatus, UiStatus,
    },
    extract::Ctx,
    problem::{ApiError, ProblemDetails, codes},
    state::AppState,
};

pub mod diagnostics;
pub mod modules;
pub mod tls;
pub mod updates;

pub(crate) fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .merge(diagnostics::routes())
        .merge(modules::routes())
        .merge(tls::routes())
        .merge(updates::routes())
        .routes(routes!(health))
        .routes(routes!(ready))
        .routes(routes!(system_status))
        .routes(routes!(get_ca_root))
        .routes(routes!(openapi_document))
        .routes(routes!(confirm_clock))
}

/// The committed OpenAPI document (`docs/api/openapi.json`), served by
/// `GET /openapi.json`. `tenko openapi` writes it anew; CI fails when it differs from the
/// generated document.
pub const OPENAPI_DOCUMENT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/api/openapi.json"
));

/// Media type of `GET /system/ca-root`.
pub const PEM_FILE: &str = "application/x-pem-file";

/// Stable code of `GET /system/ca-root` when the internal CA does not serve the listener.
pub const NO_INTERNAL_CA: &str = "tls.no_internal_ca";

/// `Cache-Control` of `GET /system/ca-root`: the root changes only when the CA is created
/// again, so clients and proxies may keep it for an hour.
const CA_ROOT_CACHE: &str = "public, max-age=3600";

/// `Content-Disposition` of `GET /system/ca-root`.
const CA_ROOT_FILE: &str = "attachment; filename=\"tenko-ca-root.pem\"";

/// The internal CA root behind `GET /system/ca-root`: the PEM of the root certificate and
/// the TLS service whose mode decides whether it is the root clients need. The server binary
/// adds it as the request extension `Arc<CaRootSource>` when it runs the internal CA. Holds
/// no key material.
#[derive(Debug, Clone)]
pub struct CaRootSource {
    tls: TlsService,
    root_pem: Arc<str>,
    /// SHA-256 of the root certificate, hex, as the server prints it at readiness.
    fingerprint: Arc<str>,
}

impl CaRootSource {
    /// A source for the root `root_pem` (one PEM certificate) of the CA that issues the
    /// certificate of `tls`, with the root's SHA-256 `fingerprint` in hex.
    pub fn new(
        tls: TlsService,
        root_pem: impl Into<Arc<str>>,
        fingerprint: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            tls,
            root_pem: root_pem.into(),
            fingerprint: fingerprint.into(),
        }
    }

    /// The root while the listener is in TLS mode a (internal CA), `None` in the other
    /// modes.
    pub fn current(&self) -> Option<Arc<str>> {
        matches!(self.tls.status().mode, TlsMode::InternalCa).then(|| Arc::clone(&self.root_pem))
    }

    /// What the root certificate says, while the listener is in TLS mode a and the PEM can
    /// be read.
    pub fn info(&self) -> Option<tenko_cluster::ca::CertInfo> {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};
        let root = self.current()?;
        let der = CertificateDer::from_pem_slice(root.as_bytes()).ok()?;
        tenko_cluster::ca::CertInfo::from_der(&der).ok()
    }

    /// The SHA-256 fingerprint of the root (hex) while the listener is in TLS mode a,
    /// `None` in the other modes.
    pub fn fingerprint(&self) -> Option<Arc<str>> {
        matches!(self.tls.status().mode, TlsMode::InternalCa).then(|| Arc::clone(&self.fingerprint))
    }
}

/// The version this server runs as, as the update service sees it (OPS-24). The server
/// binary adds it as a request extension, so that the liveness probe, which the UI asks
/// to see the restart into a newly installed version, names the same version as
/// `GET /system/updates`. Without it the handlers report the crate version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningVersion(Arc<str>);

impl RunningVersion {
    /// The running version `version`, for example `0.4.1`.
    pub fn new(version: impl Into<Arc<str>>) -> Self {
        Self(version.into())
    }

    /// The version.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where `GET /system/status` reads the leader-only work of this controller: the leader
/// supervisor of the server binary adds it as a request extension.
#[derive(Clone)]
pub struct LeaderSource(Arc<dyn Fn() -> LeaderStatus + Send + Sync>);

impl LeaderSource {
    /// A source that answers what `read` returns at the time of the request.
    pub fn new(read: impl Fn() -> LeaderStatus + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    /// The leader-only work now.
    pub fn current(&self) -> LeaderStatus {
        (self.0)()
    }
}

impl std::fmt::Debug for LeaderSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaderSource").finish_non_exhaustive()
    }
}

/// Where `GET /system/status` reads the data-directory format: the server binary adds it
/// as a request extension and refreshes what it answers in the background.
#[derive(Clone)]
pub struct DataFormatSource(Arc<dyn Fn() -> Option<DataFormatStatus> + Send + Sync>);

impl DataFormatSource {
    /// A source that answers what `read` returns at the time of the request.
    pub fn new(read: impl Fn() -> Option<DataFormatStatus> + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    /// The format now, if known.
    pub fn current(&self) -> Option<DataFormatStatus> {
        (self.0)()
    }
}

impl std::fmt::Debug for DataFormatSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataFormatSource").finish_non_exhaustive()
    }
}

/// Warning code of a format migration that waits for voters with an older binary.
pub const MIGRATION_BLOCKED: &str = "upgrade.migration_blocked";

/// Warning code of a `dns` role that has stopped answering.
pub const DNS_ROLE_NOT_SERVING: &str = "dns.role.not_serving";

/// Warning code of a `dns` role whose index is far behind the store.
pub const DNS_ROLE_LAGGING: &str = "dns.role.lagging";

/// Warning code of a `dns` role whose `[dns] forwarders` get no query: the recursion resolves
/// the names outside the zones and no view forwards (`docs/dns-resolver.md` section 10.1).
pub const DNS_FORWARDERS_UNUSED: &str = "dns.recursion.forwarders_unused";

/// The warning `dns.recursion.forwarders_unused`, when `[dns] forwarders` get no query.
fn unused_forwarders_warning(role: &tenko_dns::status::DnsStatus) -> Option<StatusWarning> {
    let count = role.unused_forwarders;
    (count > 0).then(|| StatusWarning {
        code: DNS_FORWARDERS_UNUSED.to_owned(),
        detail: format!(
            "the {count} upstream(s) of [dns] forwarders get no query: the built-in recursion \
             resolves the names outside the zones and no view forwards; set [dns.recursion] \
             enabled = false and restart to send every such name to them"
        ),
        params: [
            ("node", role.node.to_string()),
            ("count", count.to_string()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
    })
}

/// Revisions a `dns` role may be behind the store before the status warns.
pub const DNS_LAG_WARNING: u64 = 1_000;

/// The warnings of the `dns` role of this node: not answering, far behind the store, the
/// findings of the validator, `[dns] forwarders` that get no query.
pub fn dns_role_warnings(role: &tenko_dns::status::DnsStatus) -> Vec<StatusWarning> {
    use tenko_core::dns::{AnchorState, findings};
    let mut params = std::collections::BTreeMap::new();
    params.insert("node".to_owned(), role.node.to_string());
    if !role.serving {
        return vec![StatusWarning {
            code: DNS_ROLE_NOT_SERVING.to_owned(),
            detail: "the dns role of this node has stopped answering queries".to_owned(),
            params,
        }];
    }
    if role.lag > DNS_LAG_WARNING {
        params.insert("lag".to_owned(), role.lag.to_string());
        return vec![StatusWarning {
            code: DNS_ROLE_LAGGING.to_owned(),
            detail: format!(
                "the dns role answers from revision {}, {} revisions behind the store",
                role.revision, role.lag
            ),
            params,
        }];
    }
    // WP10.2: the validator's findings (recursion plan section 2.3): the clock, stale and
    // pending anchors, the negative trust anchors in force, the rules whose upstream
    // strips the DNSSEC records.
    let mut warnings: Vec<StatusWarning> = unused_forwarders_warning(role).into_iter().collect();
    let node = |extra: &[(&str, String)]| {
        let mut params = params.clone();
        for (key, value) in extra {
            params.insert((*key).to_owned(), value.clone());
        }
        params
    };
    if role
        .validation
        .as_ref()
        .is_some_and(|report| report.clock_wrong)
    {
        warnings.push(StatusWarning {
            code: findings::VALIDATION_CLOCK.to_owned(),
            detail: "the root's DNSKEY set fails as expired or not yet valid: the clock is \
                     probably wrong (OPS-09); validation stays on"
                .to_owned(),
            params: node(&[]),
        });
    }
    for anchor in &role.trust_anchors {
        if anchor.trusted().next().is_none() {
            warnings.push(StatusWarning {
                code: findings::TRUST_ANCHOR_STALE.to_owned(),
                detail: format!(
                    "every trust anchor key of {} is revoked or pending: the zone cannot be \
                     validated; add the current anchor",
                    anchor.zone
                ),
                params: node(&[("zone", anchor.zone.to_string())]),
            });
        }
        for key in anchor
            .keys
            .iter()
            .filter(|key| key.state == AnchorState::AddPend)
        {
            warnings.push(StatusWarning {
                code: findings::TRUST_ANCHOR_PENDING.to_owned(),
                detail: format!(
                    "key {} of {} waits for its add hold-down (RFC 5011)",
                    key.key_tag, anchor.zone
                ),
                params: node(&[
                    ("zone", anchor.zone.to_string()),
                    ("key_tag", key.key_tag.to_string()),
                ]),
            });
        }
    }
    for nta in &role.active_ntas {
        warnings.push(StatusWarning {
            code: findings::NTA_ACTIVE.to_owned(),
            detail: format!(
                "names under {} are insecure instead of bogus until {}: {}",
                nta.zone,
                nta.expires_at.to_rfc3339(),
                nta.reason
            ),
            params: node(&[
                ("zone", nta.zone.to_string()),
                ("id", nta.id.to_string()),
                ("expires_at", nta.expires_at.to_rfc3339()),
            ]),
        });
    }
    for (rule, suffix) in &role.stripping_rules {
        warnings.push(StatusWarning {
            code: findings::FORWARDER_STRIPS_DNSSEC.to_owned(),
            detail: format!(
                "the upstream of forwarding rule {suffix} answers without the DNSSEC records \
                 of a secure zone, so its answers are bogus; set validate = false on the rule \
                 or change the upstream"
            ),
            params: node(&[("rule", rule.to_string()), ("suffix", suffix.clone())]),
        });
    }
    warnings
    // WP10.2: end.
}

// WP7.5: the health rows of the dhcp role.
/// Warning code of a `dhcp` role that answers no request: no listener, or stopped.
pub const DHCP_ROLE_NOT_SERVING: &str = "dhcp.role.not_serving";

/// Warning code of a `dhcp` role whose lease writes the store refuses (P3-Q14).
pub const DHCP_ROLE_STORE_REFUSED: &str = tenko_dhcp::lease::refusal::FINDING;

/// Warning code of a `dhcp` role whose writer of the lease history and facts drops rows
/// (ADR 0030).
pub const DHCP_ROLE_DERIVED_DROPPED: &str = tenko_dhcp::lease::derived::FINDING;

// WP14.2 T4d-a: the warning of a role that decides on an image the store has left.
/// Warning code of a `dhcp` role that decides on an image the store has left
/// ([`tenko_dhcp::role::DhcpStatus::lagging`]): scopes changed since then lease nothing new.
pub const DHCP_ROLE_LAGGING: &str = "dhcp.role.lagging";

/// Warning code of a `dhcp` role of which a worker has ended by a fault
/// ([`tenko_dhcp::role::WORKER_ENDED`]).
pub const DHCP_ROLE_WORKER_ENDED: &str = "dhcp.role.worker_ended";

/// Warning code of a `dhcp` role that no request of a new client reaches
/// ([`tenko_dhcp::role::SCOPE_UNREACHABLE`]).
pub const DHCP_ROLE_SCOPE_UNREACHABLE: &str = "dhcp.role.scope_unreachable";

/// Warning code of a profile that expects conflict detection while no `probe` role runs
/// (TGL-16 under Hardened).
pub const DHCP_PROBE_MISSING: &str = "dhcp.probe.missing";

/// The warnings of the `dhcp` role of this node.
pub fn dhcp_role_warnings(role: &tenko_dhcp::role::DhcpStatus) -> Vec<StatusWarning> {
    let node = || {
        let mut params = std::collections::BTreeMap::new();
        params.insert("node".to_owned(), role.node.to_string());
        params
    };
    let mut warnings = Vec::new();
    if !role.serving {
        warnings.push(StatusWarning {
            code: DHCP_ROLE_NOT_SERVING.to_owned(),
            detail: if role.listeners.is_empty() {
                "the dhcp role of this node has no listener ([dhcp] listen is empty), so it \
                 answers no DHCP request"
                    .to_owned()
            } else {
                "the dhcp role of this node has stopped answering DHCP requests".to_owned()
            },
            params: node(),
        });
    }
    if let Some(refusal) = &role.refusal {
        let mut params = node();
        params.insert("since".to_owned(), refusal.since.to_rfc3339());
        params.insert("refused".to_owned(), refusal.refused.to_string());
        params.insert("dropped".to_owned(), refusal.dropped.to_string());
        warnings.push(StatusWarning {
            code: DHCP_ROLE_STORE_REFUSED.to_owned(),
            detail: format!(
                "the store refuses the dhcp role's lease writes since {}: renewals are \
                 answered for the time their leases have left and new requests are dropped \
                 ({})",
                refusal.since.to_rfc3339(),
                refusal.detail
            ),
            params,
        });
    }
    // WP9.6: the writer of the lease history and facts drops what it cannot queue.
    if let Some(dropped) = &role.derived {
        let mut params = node();
        params.insert("since".to_owned(), dropped.since.to_rfc3339());
        params.insert("dropped".to_owned(), dropped.dropped.to_string());
        warnings.push(StatusWarning {
            code: DHCP_ROLE_DERIVED_DROPPED.to_owned(),
            detail: format!(
                "the dhcp role drops the history rows and IPAM facts of its lease changes \
                 since {} because their writer cannot keep up ({} changes so far); the \
                 leases themselves are committed",
                dropped.since.to_rfc3339(),
                dropped.dropped
            ),
            params,
        });
    }
    // WP14.2 T4d-a: the role decides on an image the store has left.
    if let Some(lagging) = &role.lagging {
        warnings.push(lagging_warning(node(), lagging));
    }
    if role.probe_expected && !role.probe {
        warnings.push(StatusWarning {
            code: DHCP_PROBE_MISSING.to_owned(),
            detail: "the security profile expects conflict detection before an offer, and \
                     no probe role runs on this node"
                .to_owned(),
            params: node(),
        });
    }
    // WP9.2: the router advertisement check of DHCP-10 (`dhcp.ra.*`).
    for finding in &role.ra.findings {
        let mut params = node();
        params.extend(finding.params.clone());
        warnings.push(StatusWarning {
            code: finding.code.to_owned(),
            detail: finding.detail.clone(),
            params,
        });
    }
    // The trusted relays: `dhcp.relay.trust_any` under Lab without a list, and
    // `dhcp.relay.untrusted` for refused senders or relayed networks of the lease rows; the
    // limits per client and per scope: `dhcp.limit.refused`.
    for row in role
        .relays
        .warnings()
        .into_iter()
        .chain(role.limits.warnings())
    {
        let mut params = node();
        params.extend(row.params);
        warnings.push(StatusWarning {
            code: row.code.to_owned(),
            detail: row.detail,
            params,
        });
    }
    warnings
}

/// The health row of a reason of [`dhcp_unready`] that the role's report says nothing about;
/// the others have their own row, or are a choice (no scope serves).
fn dhcp_unready_warning(
    role: &tenko_dhcp::role::DhcpStatus,
    reason: &'static str,
) -> Option<StatusWarning> {
    let (code, detail) = match reason {
        tenko_dhcp::role::WORKER_ENDED => (
            DHCP_ROLE_WORKER_ENDED,
            "a part of the dhcp role of this node has stopped; restart the service",
        ),
        tenko_dhcp::role::SCOPE_UNREACHABLE => (
            DHCP_ROLE_SCOPE_UNREACHABLE,
            "this node has active scopes, but no listed relay agent and no direct listener \
             reaches any of them; list the relay agent and its links, or add a direct listener",
        ),
        _ => return None,
    };
    Some(StatusWarning {
        code: code.to_owned(),
        detail: detail.to_owned(),
        params: [("node".to_owned(), role.node.to_string())].into(),
    })
}

// WP14.2 T4d-a: the warning `dhcp.role.lagging`.
/// The warning of a dhcp role that decides on rows the store has left; `params` holds the
/// node.
fn lagging_warning(
    mut params: std::collections::BTreeMap<String, String>,
    lagging: &tenko_dhcp::role::Lagging,
) -> StatusWarning {
    params.insert("behind_secs".to_owned(), lagging.behind_secs.to_string());
    // The role sends 0 unless the wait is past its threshold.
    let waited = (lagging.behind_secs > 0).then(|| {
        format!(
            "the oldest change it has not applied waited {} s",
            lagging.behind_secs
        )
    });
    let fenced = (!lagging.scopes.is_empty()).then(|| {
        params.insert("scopes".to_owned(), lagging.networks.join(","));
        format!(
            "the lease fence refused leases of the scopes {} decided on an old row of each",
            lagging.networks.join(", ")
        )
    });
    let (cause, changed) = match (waited, fenced) {
        (Some(waited), Some(fenced)) => (
            format!("{waited}, and {fenced}"),
            "Scopes changed since then lease nothing new",
        ),
        (None, Some(fenced)) => (
            fenced,
            "These scopes changed since then and lease nothing new",
        ),
        (waited, None) => (
            waited.unwrap_or_default(),
            "Scopes changed since then lease nothing new",
        ),
    };
    StatusWarning {
        code: DHCP_ROLE_LAGGING.to_owned(),
        detail: format!(
            "the dhcp role of this node decides on rows the store has left: {cause}. \
             {changed}; read the log for the dhcp role's lines and restart the service"
        ),
        params,
    }
}

// WP8.2: the health row of the lease conflicts (IPAM-23).
/// Warning code of addresses that two MAC addresses hold across leases and sightings.
pub const IPAM_LEASE_CONFLICT: &str = "ipam.lease_conflict";

/// The addresses a lease-conflict warning names; the rest are counted.
const CONFLICTS_NAMED: usize = 5;

/// The warning of the lease conflicts of the reconciliation view, none when there is none.
pub fn lease_conflict_warning(
    conflicts: &[tenko_ipam::reconcile::view::ReconcileRow],
) -> Option<StatusWarning> {
    if conflicts.is_empty() {
        return None;
    }
    let named: Vec<String> = conflicts
        .iter()
        .take(CONFLICTS_NAMED)
        .map(|row| {
            let macs = row
                .macs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" and ");
            if macs.is_empty() {
                row.address.to_string()
            } else {
                format!("{} ({macs})", row.address)
            }
        })
        .collect();
    let more = conflicts.len().saturating_sub(CONFLICTS_NAMED);
    let mut params = std::collections::BTreeMap::new();
    params.insert("count".to_owned(), conflicts.len().to_string());
    params.insert(
        "addresses".to_owned(),
        conflicts
            .iter()
            .take(CONFLICTS_NAMED)
            .map(|row| row.address.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    );
    Some(StatusWarning {
        code: IPAM_LEASE_CONFLICT.to_owned(),
        detail: format!(
            "{} address(es) held by more than one MAC address across leases and sightings, \
             never resolved automatically (IPAM-23): {}{}; see the reconciliation view",
            conflicts.len(),
            named.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        ),
        params,
    })
}

/// The warning of a pending migration that voters block, naming them.
pub fn data_format_warnings(format: &DataFormatStatus) -> Vec<StatusWarning> {
    let Some(pending) = &format.pending else {
        return Vec::new();
    };
    if pending.blocked_by.is_empty() {
        return Vec::new();
    }
    let nodes = pending
        .blocked_by
        .iter()
        .map(|blocker| blocker.node.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let mut params = std::collections::BTreeMap::new();
    params.insert("stored".to_owned(), format.stored.to_string());
    params.insert("target".to_owned(), pending.target.to_string());
    params.insert("nodes".to_owned(), nodes.clone());
    vec![StatusWarning {
        code: MIGRATION_BLOCKED.to_owned(),
        detail: format!(
            "the data stays in format {} until every voter runs a binary that knows format {}; \
             upgrade controller(s) {nodes}",
            format.stored, pending.target
        ),
        params,
    }]
}

/// Warning code of a leader service that gave up and waits for its restart.
pub const LEADER_SERVICE_FAILING: &str = "cluster.leader.service_failing";

/// Warning code of a controller whose clock differs from the leader's by more than
/// [`CLOCK_SKEW_TOLERANCE_MS`].
pub const CLOCK_SKEW: &str = "cluster.clock_skew";

/// The clock skew between controllers that is tolerated, in milliseconds (R35): the clock
/// guard's tolerance.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "five seconds in milliseconds"
)]
pub const CLOCK_SKEW_TOLERANCE_MS: i64 = clock::TOLERANCE.as_millis() as i64;

/// The audit action of a confirmed clock.
const CLOCK_CONFIRM: AuditAction = AuditAction::from_static("sys.clock.confirm");

/// Stable code of a confirm that names another node than the one that answers.
pub const CLOCK_OTHER_NODE: &str = "sys.clock.other_node";

/// The body of `POST /system/clock/confirm`.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClockConfirm {
    /// The node id of the node whose clock is confirmed, as its clock finding carries it (the
    /// parameter `node_id`).
    pub node_id: String,
}

/// Warning code of a data directory whose file system is running out of room
/// ([`crate::host::disk_watch`]).
pub const DISK_LOW: &str = "node.disk.low";

/// The warning of a node whose store stopped applying the replicated log at an entry it
/// cannot apply: it serves no newer state until it can (the reason says what to do).
fn apply_stopped_warning(stopped: &ApplyStopped) -> StatusWarning {
    let mut params = std::collections::BTreeMap::new();
    params.insert("index".to_owned(), stopped.index.to_string());
    params.insert("term".to_owned(), stopped.term.to_string());
    StatusWarning {
        code: APPLY_STOPPED.to_owned(),
        detail: format!(
            "the store stopped applying the replicated log at entry {} of term {}: {}",
            stopped.index, stopped.term, stopped.reason
        ),
        params,
    }
}

/// The warnings of the store's disk guard and of a stopped Raft core (`docs/cluster.md`
/// section 12.12).
fn store_safety_warnings(safety: &StoreSafety, follower: bool) -> Vec<StatusWarning> {
    let warning = |code: &str, detail: String, needed: u64| {
        let mut params = std::collections::BTreeMap::new();
        params.insert("free".to_owned(), safety.free_bytes.to_string());
        params.insert("needed".to_owned(), needed.to_string());
        StatusWarning {
            code: code.to_owned(),
            detail,
            params,
        }
    };
    let free = gib(safety.free_bytes);
    let mut warnings = Vec::new();
    if let Some(cause) = &safety.stopped {
        let next = if safety.restartable {
            format!(
                "the server ends and its service manager starts it again once {} are free on \
                 its disk ({free} now)",
                gib(safety.reserve_bytes)
            )
        } else {
            "a start would not cure it: check the disk and the log, then restart the service"
                .to_owned()
        };
        warnings.push(warning(
            StoreError::STOPPED,
            format!("the store stopped on a storage failure ({cause}); {next}"),
            safety.reserve_bytes,
        ));
    }
    if safety.free_unknown {
        warnings.push(warning(
            DISK_UNKNOWN,
            "the free space of the store's data directory cannot be read; the store takes only \
             writes that free space until it can"
                .to_owned(),
            safety.margin_bytes,
        ));
    }
    // A follower appends whatever its leader takes, by the leader's own disk.
    let follows = if follower {
        " This controller follows: its leader keeps taking writes, so free space here or this \
         store stops when its disk is full."
    } else {
        ""
    };
    match safety.pressure {
        Pressure::Normal => {}
        Pressure::Margin => warnings.push(warning(
            StoreError::DISK_RESERVE,
            format!(
                "the store's disk has {free} free, below the {} it keeps: only writes that \
                 free space and sign-ins are taken, {} MiB of sign-ins (at most {} KiB of them \
                 per account) and {} KiB of failed ones a minute; failed sign-ins beyond that \
                 are counted, not recorded, and one summary record follows once the disk has \
                 room.{follows}",
                gib(safety.margin_bytes),
                SIGN_IN_BYTES_PER_MINUTE / (1024 * 1024),
                SIGN_IN_ACCOUNT_BYTES_PER_MINUTE / 1024,
                FAILED_SIGN_IN_BYTES_PER_MINUTE / 1024,
            ),
            safety.margin_bytes,
        )),
        Pressure::Reserve if safety.free_bytes < DISK_FLOOR_BYTES => warnings.push(warning(
            StoreError::DISK_RESERVE,
            format!(
                "the store's disk has {free} free, below the {} even a prune needs: nothing \
                 is taken, and only a person can free space on the host (docs/cluster.md \
                 section 12.12, on a full disk).{follows}",
                gib(DISK_FLOOR_BYTES)
            ),
            DISK_FLOOR_BYTES,
        )),
        Pressure::Reserve => warnings.push(warning(
            StoreError::DISK_RESERVE,
            format!(
                "the store's disk has {free} free, below the {} a snapshot and a compaction \
                 need: only writes that free space are taken, and nobody can sign in.{follows}",
                gib(safety.reserve_bytes)
            ),
            safety.reserve_bytes,
        )),
    }
    if safety.snapshot_failed {
        warnings.push(warning(
            SNAPSHOT_FAILED,
            "the store could not write its last snapshot file; the log keeps the entries until \
             a snapshot can be written"
                .to_owned(),
            safety.reserve_bytes,
        ));
    }
    warnings
}

/// The store's disk guard as the status shows it.
fn disk_view(safety: &StoreSafety) -> StoreDiskView {
    let pressure = match safety.pressure {
        Pressure::Normal => "normal",
        Pressure::Margin => "margin",
        Pressure::Reserve => "reserve",
    };
    StoreDiskView {
        free_bytes: safety.free_bytes,
        free_unknown: safety.free_unknown,
        reserve_bytes: safety.reserve_bytes,
        margin_bytes: safety.margin_bytes,
        pressure: pressure.to_owned(),
        compacting: safety.compacting,
        snapshotting: safety.snapshotting,
        snapshot_failed: safety.snapshot_failed,
    }
}

/// Bytes in GiB with one decimal, for the English text of a finding.
#[allow(clippy::cast_precision_loss)]
fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / f64::from(1_u32 << 30))
}

/// The warnings of the leader-only work: one per service that gave up, and one when this
/// controller's clock differs from the leader's by more than [`CLOCK_SKEW_TOLERANCE_MS`].
pub fn leader_warnings(leader: &LeaderStatus) -> Vec<StatusWarning> {
    let skew = leader
        .clock_skew_ms
        .filter(|skew| skew.unsigned_abs() > CLOCK_SKEW_TOLERANCE_MS.unsigned_abs())
        .map(|skew| {
            let mut params = std::collections::BTreeMap::new();
            params.insert("skew_ms".to_owned(), skew.to_string());
            params.insert(
                "tolerance_ms".to_owned(),
                CLOCK_SKEW_TOLERANCE_MS.to_string(),
            );
            StatusWarning {
                code: CLOCK_SKEW.to_owned(),
                detail: format!(
                    "the clock of this controller differs from the leader's by {skew} ms"
                ),
                params,
            }
        });
    leader
        .services
        .iter()
        .filter(|service| service.state == LeaderServiceState::Restarting)
        .map(|service| {
            let error = service.last_error.clone().unwrap_or_default();
            let mut params = std::collections::BTreeMap::new();
            params.insert("service".to_owned(), service.name.clone());
            params.insert("error".to_owned(), error.clone());
            params.insert("restarts".to_owned(), service.restarts.to_string());
            StatusWarning {
                code: LEADER_SERVICE_FAILING.to_owned(),
                detail: format!(
                    "the leader service {} gave up and is restarted: {error}",
                    service.name
                ),
                params,
            }
        })
        .chain(skew)
        .collect()
}

/// The version of the extension, else the crate version.
fn running_version(extension: Option<&Extension<RunningVersion>>) -> String {
    extension.map_or_else(
        || crate::version().to_owned(),
        |Extension(running)| running.as_str().to_owned(),
    )
}

#[utoipa::path(
    get,
    path = "/health",
    tag = "system",
    operation_id = "health",
    summary = "Liveness probe",
    responses(
        (status = 200, description = "The process answers", body = Health)
    ),
    security()
)]
async fn health(running: Option<Extension<RunningVersion>>) -> Json<Health> {
    Json(Health {
        status: "ok".to_owned(),
        version: running_version(running.as_ref()),
    })
}

#[utoipa::path(
    get,
    path = "/health/ready",
    tag = "system",
    operation_id = "ready",
    summary = "Readiness probe",
    params(ReadyQuery),
    responses(
        (status = 200, description = "The node serves requests; with `role=dhcp` it could also answer a DHCP request now", body = Readiness),
        (status = 400, description = "Another role or another query parameter (`sys.invalid_query`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Not ready (`sys.not_ready`, the cause in `params.reason`): `starting`, `shutting_down`, `store_stopped`, `store_unavailable`; with `role=dhcp` also `dhcp_not_running`, `dhcp_no_listener`, `dhcp_no_scope`, `dhcp_worker_ended`, `dhcp_scope_unreachable`, `dhcp_lagging`, `dhcp_store_refused`, `store_read_only` and `store_disk_reserve`", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security()
)]
async fn ready(
    State(state): State<AppState>,
    dhcp: Option<Extension<super::dhcp::DhcpNodeSlot>>,
    query: Result<Query<ReadyQuery>, QueryRejection>,
) -> Result<Json<Readiness>, ApiError> {
    let Query(query) = query
        .map_err(|rejection| ApiError::new(codes::INVALID_QUERY, 400, rejection.body_text()))?;
    let not_ready = |reason: &str| {
        ApiError::new(
            codes::NOT_READY,
            503,
            format!("the node is not ready: {reason}"),
        )
        .with_param("reason", reason)
    };
    if state.events().is_shutting_down() {
        return Err(not_ready("shutting_down"));
    }
    if !state.is_ready() {
        return Err(not_ready("starting"));
    }
    if state.store.status().role == StoreRole::Shutdown {
        return Err(not_ready("store_stopped"));
    }
    let view = state
        .store
        .read(ReadConsistency::Local)
        .await
        .map_err(|_| not_ready("store_unavailable"))?;
    if query.role == Some(ReadyRole::Dhcp) {
        let Some(node) = dhcp.as_ref().and_then(|Extension(slot)| slot.get()) else {
            return Err(not_ready("dhcp_not_running"));
        };
        if let Some(reason) = dhcp_unready(&state, &node.status(), node.unready()) {
            return Err(not_ready(reason));
        }
    }
    Ok(Json(Readiness {
        status: "ready".to_owned(),
        revision: view.revision(),
    }))
}

/// Why this node could not answer a DHCP request now; none while it could: `role`, the report
/// the health rows come from ([`dhcp_role_warnings`]), and `unready`, what the role says beside
/// it ([`tenko_dhcp::role::DhcpNode::unready`]). The one source of the readiness probe, of the
/// health rows of [`dhcp_unready_warning`] and of the node's report.
pub(super) fn dhcp_unready(
    state: &AppState,
    role: &tenko_dhcp::role::DhcpStatus,
    unready: Option<&'static str>,
) -> Option<&'static str> {
    use tenko_dhcp::role::WORKER_ENDED;

    let served =
        (role.leases_v4() && role.scopes > 0) || (!role.listeners6.is_empty() && role.scopes6 > 0);
    // The role learns of a store that takes no write from a client's request; ask before it.
    // A new lease is a new row, which the disk guard refuses below the margin already.
    let read_only = !state.store.status().quorum.accepts_writes();
    let safety = state.store.safety();
    let low_disk = safety.is_some_and(|safety| safety.pressure != Pressure::Normal);
    [
        (!role.serving, "dhcp_no_listener"),
        // Before the scopes: a role whose follower ended does not see the ones made since.
        (unready == Some(WORKER_ENDED), WORKER_ENDED),
        (!served, "dhcp_no_scope"),
        (unready.is_some(), unready.unwrap_or_default()),
        (role.lagging.is_some(), "dhcp_lagging"),
        (!role.accepting, "dhcp_store_refused"),
        (read_only, "store_read_only"),
        (low_disk, "store_disk_reserve"),
    ]
    .into_iter()
    .find_map(|(fails, reason)| fails.then_some(reason))
}

#[allow(
    clippy::too_many_arguments,
    reason = "one extractor per part of the status, each optional"
)]
#[utoipa::path(
    get,
    path = "/system/status",
    tag = "system",
    operation_id = "system_status",
    summary = "Get the status of the installation: version, store, certificates and warnings",
    responses(
        (status = 200, description = "Status of this node", body = SystemStatus),
        (status = 401, description = "Not authenticated", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Not allowed", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn system_status(
    State(state): State<AppState>,
    running: Option<Extension<RunningVersion>>,
    leader: Option<Extension<LeaderSource>>,
    backup: Option<Extension<Arc<dyn super::backup::BackupService>>>,
    format: Option<Extension<DataFormatSource>>,
    dns: Option<Extension<super::dns::DnsNodeSlot>>,
    zones: Option<Extension<Arc<tenko_dns::zone::ZoneService>>>,
    // WP7.5: the dhcp role's health rows.
    dhcp: Option<Extension<super::dhcp::DhcpNodeSlot>>,
    // WP8.2: the lease conflicts of IPAM-23.
    ipam: Option<Extension<Arc<tenko_ipam::IpamService>>>,
    // ADR 0028: the switch ports a bounce left down.
    connectors: Option<Extension<Arc<tenko_connect::host::ConnectorHost>>>,
    // U1: the warnings are the health conditions of the findings index.
    findings: Option<Extension<Arc<crate::findings::FindingsService>>>,
    // IAM-20: the token warnings.
    auth: Option<Extension<Arc<tenko_auth::AuthService>>>,
    // WP14.1: the findings of the mirrored sources.
    mirrors: Option<Extension<Arc<tenko_migrate::mirror::MirrorService>>>,
    Ctx(ctx): Ctx,
) -> Result<Json<SystemStatus>, ApiError> {
    state.authorize(&ctx.principal, Action::Read, &system_object())?;
    let mut status = assemble(
        auth, &state, ctx.now, running, leader, backup, format, dns, zones, dhcp, ipam, connectors,
    )
    .await;
    status
        .warnings
        .extend(super::migrate::warnings(mirrors.map(|Extension(m)| m)).await);
    if let Some(Extension(findings)) = findings {
        findings.set_health(&status.warnings, ctx.now);
        findings.add_unread(&mut status.warnings);
    }
    Ok(Json(status))
}

/// Every source of the status document that the server binary provides as a request
/// extension, for routes that assemble the status themselves (the health conditions of the
/// findings). The lease conflicts are left out: they are findings of their own.
#[derive(Clone, Default)]
pub(crate) struct StatusSources {
    running: Option<RunningVersion>,
    leader: Option<LeaderSource>,
    backup: Option<Arc<dyn super::backup::BackupService>>,
    format: Option<DataFormatSource>,
    dns: Option<super::dns::DnsNodeSlot>,
    zones: Option<Arc<tenko_dns::zone::ZoneService>>,
    dhcp: Option<super::dhcp::DhcpNodeSlot>,
    // ADR 0028: the switch ports a bounce left down.
    connectors: Option<Arc<tenko_connect::host::ConnectorHost>>,
    // IAM-20: the token warnings.
    auth: Option<Arc<tenko_auth::AuthService>>,
    // WP14.1: the findings of the mirrored sources.
    mirrors: Option<Arc<tenko_migrate::mirror::MirrorService>>,
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for StatusSources {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let extensions = &parts.extensions;
        std::future::ready(Ok(Self {
            running: extensions.get::<RunningVersion>().cloned(),
            leader: extensions.get::<LeaderSource>().cloned(),
            backup: extensions
                .get::<Arc<dyn super::backup::BackupService>>()
                .cloned(),
            format: extensions.get::<DataFormatSource>().cloned(),
            dns: extensions.get::<super::dns::DnsNodeSlot>().cloned(),
            zones: extensions
                .get::<Arc<tenko_dns::zone::ZoneService>>()
                .cloned(),
            dhcp: extensions.get::<super::dhcp::DhcpNodeSlot>().cloned(),
            connectors: extensions
                .get::<Arc<tenko_connect::host::ConnectorHost>>()
                .cloned(),
            auth: extensions.get::<Arc<tenko_auth::AuthService>>().cloned(),
            mirrors: extensions
                .get::<Arc<tenko_migrate::mirror::MirrorService>>()
                .cloned(),
        }))
    }
}

impl StatusSources {
    /// The warnings of the status document without the lease conflicts.
    pub(crate) async fn warnings(self, state: &AppState, now: Timestamp) -> Vec<StatusWarning> {
        let mirrors = super::migrate::warnings(self.mirrors).await;
        let mut warnings = assemble(
            self.auth.map(Extension),
            state,
            now,
            self.running.map(Extension),
            self.leader.map(Extension),
            self.backup.map(Extension),
            self.format.map(Extension),
            self.dns.map(Extension),
            self.zones.map(Extension),
            self.dhcp.map(Extension),
            None,
            self.connectors.map(Extension),
        )
        .await
        .warnings;
        warnings.extend(mirrors);
        warnings
    }
}

/// The status document with every part the server binary provides: what
/// `GET /system/status` answers, and what `GET /system/diagnostics` reads its findings
/// from. Its callers add the findings of the mirrored sources ([`super::migrate::warnings`]).
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one source per part of the status, each optional"
)]
pub(crate) async fn assemble(
    auth: Option<Extension<Arc<tenko_auth::AuthService>>>,
    state: &AppState,
    now: Timestamp,
    running: Option<Extension<RunningVersion>>,
    leader: Option<Extension<LeaderSource>>,
    backup: Option<Extension<Arc<dyn super::backup::BackupService>>>,
    format: Option<Extension<DataFormatSource>>,
    dns: Option<Extension<super::dns::DnsNodeSlot>>,
    zones: Option<Extension<Arc<tenko_dns::zone::ZoneService>>>,
    dhcp: Option<Extension<super::dhcp::DhcpNodeSlot>>,
    ipam: Option<Extension<Arc<tenko_ipam::IpamService>>>,
    connectors: Option<Extension<Arc<tenko_connect::host::ConnectorHost>>>,
) -> SystemStatus {
    let mut status = status_of(state, now);
    status.version = running_version(running.as_ref());
    if let Some(Extension(source)) = leader {
        let leader = source.current();
        status.warnings.extend(leader_warnings(&leader));
        status.leader = Some(leader);
    }
    let (backup, backup_warnings) =
        super::backup::summary_of(backup.as_ref().map(|Extension(service)| service)).await;
    status.backup = backup;
    status.warnings.extend(backup_warnings);
    if let Some(format) = format.and_then(|Extension(source)| source.current()) {
        status.warnings.extend(data_format_warnings(&format));
        status.data_format = Some(format);
    }
    if let Some(Extension(slot)) = dns
        && let Some(role) = slot.status()
    {
        status.warnings.extend(dns_role_warnings(&role));
        // WP13.2: the findings the acceptor's refusals raise (identity plan section 3.10),
        // only from several sources (`tenko_dns::tkey::refusals`).
        if let Some(report) = slot.gss() {
            status
                .warnings
                .extend(report.findings.iter().map(gss_refusal_warning));
        }
    }
    if let Some(Extension(slot)) = dhcp
        && let Some(node) = slot.get()
    {
        let role = node.status();
        status.warnings.extend(dhcp_role_warnings(&role));
        let unready = dhcp_unready(state, &role, node.unready());
        let row = unready.and_then(|reason| dhcp_unready_warning(&role, reason));
        status.warnings.extend(row);
    }
    // WP8.2: two MAC addresses on one address across leases and sightings (IPAM-23), the
    // conflict rows of the reconciliation view; never resolved automatically.
    if let Some(Extension(ipam)) = ipam
        && let Ok(view) = ipam.view(None).await
        && let Ok(conflicts) =
            tenko_ipam::reconcile::view::lease_conflicts(view.as_ref(), Some(ipam.leases()), now)
    {
        status.warnings.extend(lease_conflict_warning(&conflicts));
    }
    // End of the WP8.2 block.
    // WP6.3: the clock and expiry findings of signed zones (OPS-09), each naming its zone.
    if let Some(Extension(zones)) = zones.as_ref()
        && let Ok(view) = zones.view(None).await
        && let Ok(findings) = tenko_dns::dnssec::health::all(view.as_ref(), now)
    {
        status
            .warnings
            .extend(findings.into_iter().map(|finding| StatusWarning {
                code: finding.code.to_owned(),
                detail: finding.detail,
                params: finding.params,
            }));
    }
    // The transfer and update settings under the profile in force (TGL-10): what Hardened
    // refuses that a zone would allow, a zone weaker than the profile, and a deny of one
    // access list that overrides another list's allow; each naming its zone.
    if let Some(Extension(zones)) = zones.as_ref()
        && let Ok(view) = zones.view(None).await
    {
        use tenko_auth::settings::Profile;
        use tenko_dns::update::policy::UpdateProfile;
        use tenko_store::ReadViewExt as _;
        let settings = view
            .get_typed(&tenko_auth::model::SETTINGS, &())
            .ok()
            .flatten()
            .map_or_else(|| Profile::Standard.defaults(), |(settings, _)| settings);
        let site = tenko_dns::xfr::access::Site::of(&settings.transfer_site());
        let profile = match settings.profile {
            Profile::Home => UpdateProfile::Home,
            Profile::Standard => UpdateProfile::Standard,
            Profile::Hardened => UpdateProfile::Hardened,
            Profile::Lab => UpdateProfile::Lab,
        };
        if let Ok(findings) = tenko_dns::xfr::health::all(view.as_ref(), profile, &site) {
            status
                .warnings
                .extend(findings.into_iter().map(|finding| StatusWarning {
                    code: finding.code.to_owned(),
                    detail: finding.detail,
                    params: finding.params,
                }));
        }
    }
    // WP13.3: the findings of the Kerberos account's last self-test (identity plan section
    // 3.10), each with the values its localized text and its fix need.
    if let Ok(view) = state.store.read(tenko_store::ReadConsistency::Local).await
        && let Ok(Some((account, _))) =
            tenko_dns::zone::kerberos::KerberosService::account(view.as_ref())
    {
        status
            .warnings
            .extend(account.findings.into_iter().map(|finding| StatusWarning {
                code: finding.code,
                detail: finding.detail,
                params: finding.params,
            }));
    }
    // WP13.3: end.
    // IAM-20: the token warnings of the authentication service's last sweep.
    if let Some(Extension(auth)) = auth {
        status
            .warnings
            .extend(auth.token_warnings().into_iter().map(coded_warning));
    }
    // ADR 0028: every switch port a bounce left down (`connect.port_stuck`), with the
    // connector, the device and the port, until the connector host brought it up.
    if let Some(Extension(host)) = connectors
        && let Ok(stuck) = host.stuck_ports().await
    {
        status.warnings.extend(stuck.into_iter().map(coded_warning));
    }
    status
}

// WP13.2: the acceptor's findings.
/// The warning of a finding the acceptor's refusals raise.
pub fn gss_refusal_warning(finding: &tenko_dns::tkey::GssFinding) -> StatusWarning {
    let reason = match finding.code {
        tenko_core::dns::findings::GSS_CLOCK_SKEW => {
            "clients' authenticators are outside the clock skew allowed; check the node's time (OPS-09)"
        }
        tenko_core::dns::findings::GSS_KVNO_UNKNOWN => {
            "clients present tickets for a key version Tenko does not hold; the account's password was reset: adopt it again or import a new keytab"
        }
        tenko_core::dns::findings::GSS_WEAK_ETYPE => {
            "clients present RC4 tickets; set msDS-SupportedEncryptionTypes of the account to 24"
        }
        _ => {
            "the node's TKEY negotiations are at their bound; raise [dns.gss] negotiating_max or find the clients"
        }
    };
    StatusWarning {
        code: finding.code.to_owned(),
        detail: format!(
            "{reason} ({} sources refused in the last 15 minutes)",
            finding.sources
        ),
        params: [("sources".to_owned(), finding.sources.to_string())]
            .into_iter()
            .collect(),
    }
}
// WP13.2: end.

/// The warning of a coded condition: a switch port a bounce left down, a token.
pub fn coded_warning(condition: CodedError) -> StatusWarning {
    StatusWarning {
        code: condition.code.to_string(),
        detail: condition.detail,
        params: condition.params,
    }
}

/// Downloads the root certificate of the internal CA (TLS mode a), for installation on
/// admin clients. Open: the certificate is public.
#[utoipa::path(
    get,
    path = "/system/ca-root",
    tag = "system",
    operation_id = "get_ca_root",
    summary = "Download the root certificate of the internal CA as PEM",
    responses(
        (status = 200, description = "The root certificate of the internal CA", body = String, content_type = "application/x-pem-file",
            headers(
                ("Cache-Control" = String, description = "`public, max-age=3600`"),
                ("Content-Disposition" = String, description = "`attachment; filename=\"tenko-ca-root.pem\"`")
            )),
        (status = 404, description = "The listener does not use the internal CA (`tls.no_internal_ca`)", body = ProblemDetails, content_type = "application/problem+json")
    ),
    security()
)]
async fn get_ca_root(source: Option<Extension<Arc<CaRootSource>>>) -> Result<Response, ApiError> {
    let root = source
        .and_then(|Extension(source)| source.current())
        .ok_or_else(|| {
            ApiError::new(
                NO_INTERNAL_CA,
                404,
                "the server certificate does not come from the internal CA: it is imported or \
                 TLS ends in a reverse proxy, so there is no internal CA root to install",
            )
        })?;
    let mut response = root.to_string().into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(PEM_FILE));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(CA_ROOT_CACHE),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(CA_ROOT_FILE),
    );
    Ok(response)
}

/// The status document of the node.
pub(crate) fn status_of(state: &AppState, now: Timestamp) -> SystemStatus {
    let platform = &state.platform;
    let store = state.store.status();
    let listener = platform.listener.load_full();
    let (tls, mut warnings) = match &listener {
        Some(listener) => {
            let (tls, warnings) = listener.status(now);
            (Some(tls), warnings)
        }
        None => (None, Vec::new()),
    };
    let ui = listener.as_ref().map_or(
        UiStatus {
            stub: crate::ui::UI_STUB,
            from_directory: false,
        },
        |listener| listener.ui(),
    );
    warnings.extend(state.notices_list());
    warnings.extend(store.stopped.as_ref().map(apply_stopped_warning));
    let safety = state.store.safety();
    let follower = !matches!(store.role, StoreRole::Leader | StoreRole::Memory);
    warnings.extend(
        safety
            .iter()
            .flat_map(|safety| store_safety_warnings(safety, follower)),
    );
    let (kek, kek_warnings) = state
        .kek()
        .map_or_else(|| (None, Vec::new()), |kek| super::kek::summary_of(&kek));
    warnings.extend(kek_warnings);
    let host = platform.host.current();
    if ui.stub {
        warnings.push(crate::dto::system::StatusWarning {
            code: "sys.ui.stub".to_owned(),
            detail: "this development build serves a placeholder page instead of the web UI"
                .to_owned(),
            params: std::collections::BTreeMap::new(),
        });
    }
    SystemStatus {
        version: crate::version().to_owned(),
        started_at: platform.started_at,
        uptime_seconds: platform.started.elapsed().as_secs(),
        node: NodeStatus {
            id: platform.node.id,
            name: platform.node.name.clone(),
            roles: platform.node.roles.clone(),
            prepared: platform.node.prepared.clone(),
        },
        store: StoreSummary {
            role: serde_json::to_value(store.role)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default(),
            leader: store.leader,
            revision: store.revision,
            lag: store.lag,
            audit_head: store.audit_head,
            journal_oldest: store.journal_oldest,
            journal_len: store.journal_len,
            data_bytes: store.data_bytes,
            disk_bytes: store.disk_bytes,
            quorum: store.quorum.into(),
            disk: safety.as_ref().map(disk_view),
        },
        tls,
        ui,
        modules: state.modules(),
        warnings,
        cluster: state.cluster_status(),
        kek,
        leader: None,
        backup: None,
        data_format: None,
        host: host.map(|host| HostStatus {
            cpu_percent: host.cpu_percent.map(f64::from),
            memory_total: host.memory_total,
            memory_available: host.memory_available,
            disk_total: host.disk_total,
            disk_available: host.disk_available,
            sampled_at: host.sampled_at,
        }),
        metrics: match platform.history_bytes.load(Ordering::Relaxed) {
            0 => None,
            history_bytes => Some(MetricsStatus { history_bytes }),
        },
    }
}

/// The object of system-wide reads (status, metrics, audit).
pub(crate) fn system_object() -> ObjectRef {
    ObjectRef::new(ObjectKind::System, Uuid::nil())
}

#[utoipa::path(
    get,
    path = "/openapi.json",
    tag = "system",
    operation_id = "openapi_document",
    summary = "Get the OpenAPI document of this API",
    responses(
        (status = 200, description = "The OpenAPI document", body = Object, content_type = "application/json")
    ),
    security()
)]
async fn openapi_document() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        OPENAPI_DOCUMENT,
    )
        .into_response()
}

/// Ends the hold of this node's clock: the person checked that its time is right.
#[utoipa::path(
    post,
    path = "/system/clock/confirm",
    tag = "system",
    operation_id = "confirm_clock",
    summary = "Confirm that the clock of this node is right",
    description = "Tells the node that answers to trust its clock again as it is now, also during a wait: the person checked its time. `node_id` names the node as its clock finding does; a node of another id refuses with `sys.clock.other_node`. Administer the system, on an interactive session that signed in within five minutes: a token is refused with `auth.forbidden`, an older sign-in with `auth.step_up_required`. Audited as `sys.clock.confirm` with the node, the jump and its reason; answers 204 also when nothing was held.",
    request_body(content = ClockConfirm, content_type = "application/json"),
    security(("session" = [])),
    responses(
        (status = 204, description = "The clock is trusted"),
        (status = 400, description = "The request is malformed (`sys.invalid_request`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No valid session", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Not allowed, or a token was used (`auth.forbidden`), or the sign-in is older than five minutes (`auth.step_up_required`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "The body names another node than the one that answers (`sys.clock.other_node`, parameter `node`: this node's name)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "This server has no authentication service (`sys.not_implemented`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "The store did not answer (`sys.store.no_quorum`, `sys.store.timeout`, `sys.store.shutting_down`, `sys.store.stopped`): if the request was a change, it may have been made; read it before you try again", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
async fn confirm_clock(
    State(state): State<AppState>,
    auth: Option<Extension<Arc<tenko_auth::AuthService>>>,
    Ctx(ctx): Ctx,
    super::auth::ApiJson(body): super::auth::ApiJson<ClockConfirm>,
) -> Result<StatusCode, ApiError> {
    state.authorize(&ctx.principal, Action::Administer, &system_object())?;
    super::needs_a_fresh_session(auth, &ctx, "/system/clock/confirm").await?;
    // The id decides, since two machines may share a host name; the name is what a person reads.
    let node = &state.platform.node;
    let id = node.id.map(|id| id.to_string());
    let name = node.name.clone().or_else(|| id.clone()).unwrap_or_default();
    if id.as_deref() != Some(body.node_id.as_str()) {
        return Err(ApiError::new(
            CLOCK_OTHER_NODE,
            409,
            format!(
                "this is node {name}, not node id {}: confirm the clock on the node the finding \
                 names",
                body.node_id
            ),
        )
        .with_param("node", name));
    }
    let held = clock::trusted_now()
        .err()
        .or_else(|| clock::plausible_now().err());
    let mut draft = AuditDraft::success(CLOCK_CONFIRM, vec![system_object()])
        .with_source_ip(ctx.source_ip)
        .with_context("node", name)
        .with_context("node_id", body.node_id);
    if let Some(held) = held {
        draft = draft
            .with_context("reason", held.reason.as_str())
            .with_context("jump_ms", held.jump_ms.to_string());
    }
    // The record first, the release after it committed.
    let mut batch = WriteBatch::new(ctx.principal.clone(), ctx.now);
    batch.request = Some(ctx.request);
    batch.audit(draft);
    state.store.propose(batch).await?;
    clock::confirm();
    state.clear_notice(clock::JUMPED);
    state.clear_notice(clock::HELD);
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::{HeaderMap, Request},
    };
    use tenko_cluster::ca::{TlsPolicy, TrustedProxies};
    use tower::ServiceExt as _;

    use super::*;

    const ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n";

    fn tls(mode: TlsMode) -> TlsService {
        TlsService::new(mode, TlsPolicy::default()).expect("tls service")
    }

    // WP14.2 T4d-a: the detail of `dhcp.role.lagging` says what holds and nothing else.
    #[test]
    fn the_lagging_detail_names_the_wait_the_scopes_or_both() {
        let detail = |behind_secs, scopes: Vec<tenko_core::PrefixId>| {
            lagging_warning(
                std::collections::BTreeMap::new(),
                &tenko_dhcp::role::Lagging {
                    behind_secs,
                    networks: scopes.iter().map(ToString::to_string).collect(),
                    scopes,
                },
            )
            .detail
        };
        let (a, b) = (
            tenko_core::PrefixId::generate(),
            tenko_core::PrefixId::generate(),
        );
        let waited = detail(75, Vec::new());
        assert!(
            waited.contains("waited 75 s. Scopes changed since then"),
            "{waited}"
        );
        assert!(!waited.contains("fence"), "{waited}");
        let fenced = detail(0, vec![a, b]);
        assert!(
            fenced.contains(&format!(
                "the scopes {a}, {b} decided on an old row of each. These scopes changed \
                 since then and lease nothing new;"
            )),
            "{fenced}"
        );
        assert!(!fenced.contains("waited"), "{fenced}");
        let both = detail(75, vec![a]);
        assert!(
            both.contains(&format!(
                "waited 75 s, and the lease fence refused leases of the scopes {a} "
            )),
            "{both}"
        );
    }

    const FINGERPRINT: &str = "4f0c2b7e9a1d6c3b8e5f7a2d9c1b4e6f8a3d5c7e9b1f2a4c6e8d0b3f5a7c9e1";

    #[test]
    fn the_fingerprint_follows_the_tls_mode() {
        let internal = CaRootSource::new(tls(TlsMode::InternalCa), ROOT, FINGERPRINT);
        assert_eq!(internal.fingerprint().as_deref(), Some(FINGERPRINT));
        let proxied = CaRootSource::new(tls(reverse_proxy()), ROOT, FINGERPRINT);
        assert!(proxied.fingerprint().is_none());
    }

    fn reverse_proxy() -> TlsMode {
        TlsMode::ReverseProxy {
            trusted_proxies: TrustedProxies::default(),
            proxy_protocol: false,
            public_host: "ddi.example.org".to_owned(),
        }
    }

    async fn get(source: Option<CaRootSource>) -> (StatusCode, HeaderMap, String) {
        let mut router = crate::router();
        if let Some(source) = source {
            router = router.layer(Extension(Arc::new(source)));
        }
        let request = Request::get("/api/v1/system/ca-root")
            .body(Body::empty())
            .expect("request");
        let response = router.oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        (
            status,
            headers,
            String::from_utf8(body.to_vec()).expect("UTF-8"),
        )
    }

    #[tokio::test]
    async fn the_root_is_served_in_internal_ca_mode() {
        let source = CaRootSource::new(tls(TlsMode::InternalCa), ROOT, FINGERPRINT);
        let (status, headers, body) = get(Some(source)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, ROOT);
        assert_eq!(headers[header::CONTENT_TYPE], PEM_FILE);
        assert_eq!(headers[header::CACHE_CONTROL], CA_ROOT_CACHE);
        assert_eq!(headers[header::CONTENT_DISPOSITION], CA_ROOT_FILE);
    }

    #[tokio::test]
    async fn other_modes_answer_no_internal_ca() {
        let source = CaRootSource::new(tls(reverse_proxy()), ROOT, FINGERPRINT);
        let (status, headers, body) = get(Some(source)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
        let problem: serde_json::Value = serde_json::from_str(&body).expect("problem JSON");
        assert_eq!(problem["code"], NO_INTERNAL_CA);
        assert!(!body.contains("BEGIN CERTIFICATE"));
    }

    #[tokio::test]
    async fn without_a_source_the_answer_is_no_internal_ca() {
        let (status, _, body) = get(None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let problem: serde_json::Value = serde_json::from_str(&body).expect("problem JSON");
        assert_eq!(problem["code"], NO_INTERNAL_CA);
    }

    #[test]
    fn the_source_follows_a_mode_switch() {
        let service = tls(TlsMode::InternalCa);
        let source = CaRootSource::new(service.clone(), ROOT, FINGERPRINT);
        assert_eq!(source.current().as_deref(), Some(ROOT));
        service.set_mode(reverse_proxy()).expect("switch");
        assert_eq!(source.current(), None);
    }

    /// The `version` member of the JSON answer of `GET path`, with `running` as the
    /// request extension when given.
    async fn version_at(path: &str, running: Option<RunningVersion>) -> String {
        let mut router = crate::router();
        if let Some(running) = running {
            router = router.layer(Extension(running));
        }
        let request = Request::get(format!("/api/v1{path}"))
            .body(Body::empty())
            .expect("request");
        let response = router.oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let body = to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        json["version"].as_str().expect("version").to_owned()
    }

    #[tokio::test]
    async fn the_openapi_route_serves_the_committed_bytes() {
        let request = Request::get("/api/v1/openapi.json")
            .body(Body::empty())
            .expect("request");
        let response = crate::router().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let body = to_bytes(response.into_body(), 16 * 1024 * 1024)
            .await
            .expect("body");
        assert_eq!(body.as_ref(), OPENAPI_DOCUMENT.as_bytes());
        assert!(
            OPENAPI_DOCUMENT.ends_with(
                "}
"
            ),
            "the pretty-printed file"
        );
    }

    /// U3: the status names the machine when the node read its name, and leaves the member
    /// out when it did not.
    #[tokio::test]
    async fn the_status_names_the_node_when_its_name_was_read() {
        for name in [Some("tenko-01"), None] {
            let state = crate::state::AppState::with_options(
                Arc::new(tenko_store::MemStore::default()),
                crate::state::StateOptions {
                    node: NodeStatus {
                        name: name.map(str::to_owned),
                        roles: vec!["controller".to_owned()],
                        ..NodeStatus::default()
                    },
                    ..crate::state::StateOptions::default()
                },
            );
            let request = Request::get("/api/v1/system/status")
                .body(Body::empty())
                .expect("request");
            let response = crate::api(state)
                .0
                .oneshot(request)
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 256 * 1024)
                .await
                .expect("body");
            let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
            match name {
                Some(name) => assert_eq!(json["node"]["name"], name),
                None => assert!(json["node"].get("name").is_none(), "{json}"),
            }
        }
    }

    #[tokio::test]
    async fn health_and_status_name_the_running_version_of_the_server_binary() {
        for path in ["/health", "/system/status"] {
            assert_eq!(version_at(path, None).await, crate::version(), "{path}");
            assert_eq!(
                version_at(path, Some(RunningVersion::new("9.8.7"))).await,
                "9.8.7",
                "{path}"
            );
        }
    }

    #[test]
    fn a_leader_service_that_gave_up_is_a_warning() {
        use crate::dto::system::LeaderServiceStatus;

        let service = |name: &str, state, error: Option<&str>| LeaderServiceStatus {
            name: name.to_owned(),
            state,
            restarts: 2,
            last_error: error.map(str::to_owned),
            since: None,
        };
        let leader = LeaderStatus {
            leads: true,
            epoch: Some(4),
            since: None,
            clock_skew_ms: None,
            services: vec![
                service("jobs.runner", LeaderServiceState::Running, None),
                service(
                    "vault.kek_rotation",
                    LeaderServiceState::Restarting,
                    Some("the store has no quorum"),
                ),
            ],
        };
        let warnings = leader_warnings(&leader);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, LEADER_SERVICE_FAILING);
        let skewed = LeaderStatus {
            clock_skew_ms: Some(-6_200),
            ..leader.clone()
        };
        let warnings = leader_warnings(&skewed);
        assert_eq!(warnings.len(), 2);
        assert_eq!(warnings[1].code, CLOCK_SKEW);
        assert_eq!(warnings[1].params["skew_ms"], "-6200");
        let within = LeaderStatus {
            clock_skew_ms: Some(4_900),
            ..leader.clone()
        };
        assert_eq!(leader_warnings(&within).len(), 1);
        assert_eq!(warnings[0].params["service"], "vault.kek_rotation");
        assert_eq!(warnings[0].params["restarts"], "2");
        let source = LeaderSource::new(move || leader.clone());
        assert_eq!(source.current().epoch, Some(4));
        let json = serde_json::to_value(source.current()).expect("JSON");
        assert_eq!(json["services"][1]["state"], "restarting");
    }

    #[test]
    fn a_blocked_migration_names_the_voters() {
        use crate::dto::system::{FormatBlocker, PendingMigration};
        let current = DataFormatStatus {
            stored: 3,
            binary: 3,
            pending: None,
        };
        assert_eq!(data_format_warnings(&current), Vec::new());
        let running = DataFormatStatus {
            stored: 2,
            binary: 3,
            pending: Some(PendingMigration {
                target: 3,
                blocked_by: Vec::new(),
            }),
        };
        assert_eq!(data_format_warnings(&running), Vec::new());
        let blocked = DataFormatStatus {
            pending: Some(PendingMigration {
                target: 3,
                blocked_by: vec![FormatBlocker {
                    node: tenko_core::NodeId(1002),
                    version: Some("0.1.0".to_owned()),
                    data_format: Some(2),
                }],
            }),
            ..running
        };
        let warnings = data_format_warnings(&blocked);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, MIGRATION_BLOCKED);
        assert_eq!(warnings[0].params["nodes"], "1002");
        assert_eq!(warnings[0].params["target"], "3");
        let source = DataFormatSource::new(move || Some(blocked.clone()));
        let json = serde_json::to_value(source.current()).expect("JSON");
        assert_eq!(json["pending"]["blocked_by"][0]["node"], 1002);
        assert_eq!(json["stored"], 2);
    }

    #[test]
    fn the_store_safety_warnings_follow_the_pressure_and_a_stopped_core() {
        let mut safety = StoreSafety {
            free_bytes: 10,
            reserve_bytes: 100,
            margin_bytes: 200,
            pressure: Pressure::Normal,
            compacting: false,
            snapshotting: false,
            snapshot_failed: false,
            stopped: None,
            restartable: false,
            free_unknown: false,
            running_secs: 0,
        };
        let codes = |safety: &StoreSafety| -> Vec<(String, String)> {
            store_safety_warnings(safety, false)
                .into_iter()
                .map(|warning| (warning.code, warning.params["needed"].clone()))
                .collect()
        };
        assert_eq!(codes(&safety), Vec::new());
        safety.pressure = Pressure::Margin;
        assert_eq!(
            codes(&safety),
            [(StoreError::DISK_RESERVE.to_owned(), "200".to_owned())]
        );
        let margin = &store_safety_warnings(&safety, false)[0].detail;
        assert!(
            margin.contains(
                "1 MiB of sign-ins (at most 32 KiB of them per account) and 64 KiB of failed \
                 ones a minute"
            ),
            "{margin}"
        );
        safety.pressure = Pressure::Reserve;
        safety.free_bytes = DISK_FLOOR_BYTES;
        safety.snapshot_failed = true;
        safety.stopped = Some("a storage failure".to_owned());
        safety.restartable = true;
        assert_eq!(
            codes(&safety),
            [
                (StoreError::STOPPED.to_owned(), "100".to_owned()),
                (StoreError::DISK_RESERVE.to_owned(), "100".to_owned()),
                (SNAPSHOT_FAILED.to_owned(), "100".to_owned()),
            ]
        );
        // Below the floor the warning names the floor: nothing is taken.
        safety.free_bytes = DISK_FLOOR_BYTES - 1;
        assert_eq!(
            codes(&safety)[1],
            (
                StoreError::DISK_RESERVE.to_owned(),
                DISK_FLOOR_BYTES.to_string()
            )
        );
        assert!(
            store_safety_warnings(&safety, false)[1]
                .detail
                .contains("nothing is taken")
        );
        assert_eq!(
            crate::findings::health_level(StoreError::STOPPED, &std::collections::BTreeMap::new()),
            tenko_ipam::findings::FindingLevel::Act
        );
    }

    #[test]
    fn a_store_that_stopped_applying_is_a_warning_with_the_entry_and_the_reason() {
        let warning = apply_stopped_warning(&ApplyStopped {
            index: 41,
            term: 3,
            reason: "upgrade this member".to_owned(),
        });
        assert_eq!(warning.code, APPLY_STOPPED);
        assert_eq!(warning.params["index"], "41");
        assert_eq!(warning.params["term"], "3");
        assert!(
            warning
                .detail
                .contains("entry 41 of term 3: upgrade this member"),
            "{}",
            warning.detail
        );
    }

    #[test]
    fn the_status_carries_the_host() {
        let state = AppState::default();
        state.host().set_data_dir(std::env::temp_dir());
        let status = status_of(&state, Timestamp::now());
        let host = status
            .host
            .as_ref()
            .expect("the data directory's file system is read");
        assert!(host.disk_total.is_some_and(|total| total > 0));
        assert!(host.disk_available.is_some());
        let json = serde_json::to_value(&status).expect("json");
        assert!(json["host"]["disk_total"].is_u64());
        assert!(json["host"]["sampled_at"].is_string());
        assert!(
            json["host"].get("cpu_percent").is_none(),
            "no earlier reading"
        );
    }

    /// Holds the clock on this thread; a viewer, a token, an old sign-in and another node id
    /// (of a node with the same host name) are refused and leave it held; an administrator's
    /// fresh session that names this node's id ends it, audited with the node and the jump, and
    /// a second confirm answers the same.
    #[tokio::test]
    async fn confirming_the_clock_needs_a_fresh_session_and_is_audited() {
        use tenko_auth::settings::Profile;
        use tenko_core::clock::{Held, Reason, Release, testing};

        use crate::routes::{auth::testkit::Credential::*, secrets::tests::Harness};

        const PATH: &str = "/system/clock/confirm";
        let mut h = Harness::new(Profile::Home).await;
        let mut state = AppState::with_options(
            h.env.store.clone(),
            crate::state::StateOptions {
                node: NodeStatus {
                    id: Some(tenko_core::NodeId(7)),
                    name: Some("n1".to_owned()),
                    ..NodeStatus::default()
                },
                ..crate::state::StateOptions::default()
            },
        );
        state.auth = Some(h.env.service.clone() as Arc<dyn tenko_core::Authenticator>);
        state.authorizer = Some(h.env.service.authorizer());
        h.router = crate::api(state).0.layer(Extension(h.env.service.clone()));
        h.create_user("vera", &["viewer"]).await;
        let viewer = h.login("vera", h.user_password()).await;
        let token = h
            .call(
                "POST",
                "/auth/tokens",
                Cookie(&h.admin),
                Some(&serde_json::json!({ "name": "ci", "expires_in_days": 30 })),
            )
            .await;
        token.assert_status(201);
        let token = token.body["token"].as_str().expect("token").to_owned();
        let old = h
            .aged_admin_session(std::time::Duration::from_secs(600))
            .await;
        let _hold = testing::hold(Held {
            reason: Reason::Jump,
            jump_ms: 7_200_000,
            since: Timestamp::UNIX_EPOCH,
            release: Release::Wait,
            until: None,
        });
        let this = serde_json::json!({ "node_id": "7" });

        for (who, code) in [
            (Cookie(&viewer), "auth.forbidden"),
            (Bearer(&token), "auth.forbidden"),
            (Cookie(&old), "auth.step_up_required"),
        ] {
            h.call("POST", PATH, who, Some(&this))
                .await
                .assert_problem(403, code);
        }
        let other = h
            .call(
                "POST",
                PATH,
                Cookie(&h.admin),
                Some(&serde_json::json!({ "node_id": "8" })),
            )
            .await;
        other.assert_problem(409, CLOCK_OTHER_NODE);
        assert_eq!(other.body["params"]["node"], "n1");
        assert_eq!(clock::trusted_now().unwrap_err().jump_ms, 7_200_000);

        for _ in 0..2 {
            h.call("POST", PATH, Cookie(&h.admin), Some(&this))
                .await
                .assert_status(204);
            assert!(clock::trusted_now().is_ok(), "the hold ended");
        }
        let confirms: Vec<_> = h
            .audit_of("sys.clock.confirm")
            .await
            .into_iter()
            .map(|record| record["draft"]["details"]["context"].clone())
            .collect();
        assert_eq!(
            confirms,
            vec![
                serde_json::json!({
                    "node": "n1",
                    "node_id": "7",
                    "reason": "jump",
                    "jump_ms": "7200000"
                }),
                serde_json::json!({ "node": "n1", "node_id": "7" }),
            ],
            "every confirm is audited"
        );
    }

    // Issue 152: what the findings cannot read, in the status. The rows are of its contract.

    use tenko_ipam::tables::ALARMS;

    use crate::routes::findings::testkit::{Bench, Fault, ms, pass};

    /// Row L7b: a server whose findings are not loaded serves everything else, so it is ready.
    #[tokio::test(start_paused = true)]
    async fn a_server_whose_findings_are_not_loaded_is_ready() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.start();
        bench.loads_reach(1).await;
        assert_eq!(bench.get("/health/ready").await.status, 200);
    }

    /// Row L8a: the first load fails on the disk.
    #[tokio::test(start_paused = true)]
    async fn the_status_names_the_error_of_the_findings_first_load() {
        let bench = Bench::new().await;
        bench.rig.fail(ALARMS.name(), Fault::Disk);
        bench.start();
        pass(ms(10)).await;
        let status = bench.get("/system/status").await;
        let warnings = status.with_code("warnings", StoreError::STORAGE);
        assert_eq!(warnings.len(), 1, "{}", status.body);
    }

    /// Row L8c: the store is stopped before the first load, and the disk guard says so too.
    #[tokio::test(start_paused = true)]
    async fn the_status_names_a_stopped_store_once() {
        let bench = Bench::new().await;
        bench.rig.stop();
        bench.rig.report(StoreSafety {
            free_bytes: 10,
            reserve_bytes: 100,
            margin_bytes: 200,
            pressure: Pressure::Reserve,
            compacting: false,
            snapshotting: false,
            snapshot_failed: false,
            stopped: Some("a storage failure".to_owned()),
            restartable: true,
            free_unknown: false,
            running_secs: 0,
        });
        bench.start();
        bench
            .get("/findings")
            .await
            .assert_problem(503, StoreError::STOPPED);
        let status = bench.get("/system/status").await;
        let warnings = status.with_code("warnings", StoreError::STOPPED);
        assert_eq!(warnings.len(), 1, "{}", status.body);
    }

    /// Row D8a: an alarm row does not decode.
    #[tokio::test(start_paused = true)]
    async fn the_status_names_a_row_that_the_findings_cannot_read_once() {
        let bench = Bench::new().await;
        bench.spoil(ALARMS.name(), ALARMS.key(&bench.network)).await;
        bench.start();
        pass(ms(10)).await;
        let status = bench.get("/system/status").await;
        let warnings = status.with_code("warnings", StoreError::CODEC);
        assert_eq!(warnings.len(), 1, "{}", status.body);
    }

    // `GET /health/ready?role=dhcp`: whether this node could answer a DHCP request now.

    use tenko_dhcp::{
        role::{CommandResult, DhcpNode, DhcpStatus, Lagging},
        server::ListenerInfo,
        v4::engine::ListenMode,
        v6::server::Listener6Info,
    };

    /// A dhcp role with this report and this fact beside it.
    struct Reports(DhcpStatus, Option<&'static str>);

    #[async_trait::async_trait]
    impl DhcpNode for Reports {
        fn node(&self) -> tenko_core::NodeId {
            self.0.node
        }

        fn status(&self) -> DhcpStatus {
            self.0.clone()
        }

        fn unready(&self) -> Option<&'static str> {
            self.1
        }

        async fn execute(&self, kind: &str, _: &[u8]) -> CommandResult {
            panic!("the probe runs no command, not {kind}")
        }
    }

    /// The report of a role that serves two DHCPv4 scopes on one listener.
    fn serving() -> DhcpStatus {
        use tenko_core::dhcp::BindingState::{
            Abandoned, Active, Backup, Expired, Free, Released, Reset,
        };
        let none =
            [Free, Active, Expired, Released, Abandoned, Reset, Backup].map(|state| (state, 0));
        DhcpStatus {
            node: tenko_core::NodeId(7),
            serving: true,
            accepting: true,
            refusal: None,
            derived: None,
            probe: false,
            probe_expected: false,
            listeners: vec![ListenerInfo {
                address: "192.0.2.10:67".parse().expect("address"),
                mode: ListenMode::Direct,
                interface: Some("eth0".to_owned()),
                workers: 1,
                link_layer: true,
            }],
            scopes: 2,
            leases: none,
            last_commit: None,
            revision: tenko_core::Revision(40),
            lag: 0,
            started: Timestamp::UNIX_EPOCH,
            installs: 0,
            proxies: Vec::new(),
            listeners6: Vec::new(),
            scopes6: 0,
            leases6: none,
            ra: tenko_dhcp::ra::RaReport::default(),
            server_duid: None,
            relays: tenko_dhcp::relay::RelayReport::default(),
            limits: tenko_dhcp::limits::LimitReport::default(),
            lagging: None,
            heard: Vec::new(),
        }
    }

    /// What `/health/ready` with `query` answers on a node whose dhcp role reports `role`,
    /// to a caller without credentials.
    async fn ready_with(
        bench: &Bench,
        role: Option<DhcpStatus>,
        query: &str,
    ) -> (u16, serde_json::Value) {
        ready_as(bench, role.map(|status| Reports(status, None)), query).await
    }

    async fn ready_as(
        bench: &Bench,
        role: Option<Reports>,
        query: &str,
    ) -> (u16, serde_json::Value) {
        let slot = crate::routes::dhcp::DhcpNodeSlot::default();
        if let Some(role) = role {
            slot.set(Arc::new(role));
        }
        let request = Request::get(format!("/api/v1/health/ready{query}"))
            .body(Body::empty())
            .expect("request");
        let response = crate::api(bench.state.clone())
            .0
            .layer(Extension(slot))
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).expect("JSON"))
    }

    /// The whole of what a 503 says beside its fixed members: the reason.
    #[track_caller]
    fn assert_unready((status, body): (u16, serde_json::Value), reason: &str) {
        assert_eq!(status, 503, "{reason}: {body}");
        assert_eq!(body["code"], codes::NOT_READY, "{body}");
        assert_eq!(
            body["params"],
            serde_json::json!({ "reason": reason }),
            "{body}"
        );
        assert_eq!(
            body["detail"],
            format!("the node is not ready: {reason}"),
            "nothing about the node: {body}"
        );
    }

    /// The probe of the load balancer, the image and the installer does not look at DHCP.
    #[tokio::test(start_paused = true)]
    async fn the_bare_probe_answers_the_same_whatever_the_dhcp_role_does() {
        let bench = Bench::new().await;
        let ready = serde_json::json!({
            "status": "ready",
            "revision": bench.state.store().status().revision,
        });
        let stopped = DhcpStatus {
            serving: false,
            listeners: Vec::new(),
            ..serving()
        };
        for role in [None, Some(stopped), Some(serving())] {
            assert_eq!(ready_with(&bench, role, "").await, (200, ready.clone()));
        }
        // A node that serves DHCP gives the same answer to both.
        let served = ready_with(&bench, Some(serving()), "?role=dhcp").await;
        assert_eq!(served, (200, ready));
    }

    #[tokio::test(start_paused = true)]
    async fn the_dhcp_probe_names_what_keeps_the_role_from_answering() {
        let bench = Bench::new().await;
        assert_unready(
            ready_with(&bench, None, "?role=dhcp").await,
            "dhcp_not_running",
        );
        let v6 = Listener6Info {
            address: "[2001:db8::10]:547".parse().expect("address"),
            mode: ListenMode::Relay,
            interface: None,
            workers: 1,
        };
        let cases = [
            (
                "dhcp_no_listener",
                DhcpStatus {
                    serving: false,
                    listeners: Vec::new(),
                    ..serving()
                },
            ),
            (
                "dhcp_no_scope",
                DhcpStatus {
                    scopes: 0,
                    ..serving()
                },
            ),
            // A scope of the family that no listener answers is not served.
            (
                "dhcp_no_scope",
                DhcpStatus {
                    scopes: 0,
                    scopes6: 1,
                    ..serving()
                },
            ),
            (
                "dhcp_no_scope",
                DhcpStatus {
                    listeners: Vec::new(),
                    listeners6: vec![v6.clone()],
                    ..serving()
                },
            ),
            (
                "dhcp_lagging",
                DhcpStatus {
                    lagging: Some(Lagging {
                        behind_secs: 61,
                        scopes: Vec::new(),
                        networks: Vec::new(),
                    }),
                    ..serving()
                },
            ),
            (
                "dhcp_store_refused",
                DhcpStatus {
                    accepting: false,
                    ..serving()
                },
            ),
        ];
        for (reason, role) in cases {
            assert_unready(ready_with(&bench, Some(role), "?role=dhcp").await, reason);
        }
        let only_v6 = DhcpStatus {
            listeners: Vec::new(),
            scopes: 0,
            listeners6: vec![v6],
            scopes6: 1,
            ..serving()
        };
        assert_eq!(ready_with(&bench, Some(only_v6), "?role=dhcp").await.0, 200);
    }

    /// What the role says beside its report turns the probe red, and the bare probe not. An
    /// ended worker comes before a missing scope, which it can be the cause of.
    #[tokio::test(start_paused = true)]
    async fn the_dhcp_probe_names_what_the_role_says_beside_its_report() {
        let bench = Bench::new().await;
        for (reason, row, without_scope) in [
            (
                "dhcp_worker_ended",
                "dhcp.role.worker_ended",
                "dhcp_worker_ended",
            ),
            (
                "dhcp_scope_unreachable",
                "dhcp.role.scope_unreachable",
                "dhcp_no_scope",
            ),
        ] {
            let role = |status| Some(Reports(status, Some(reason)));
            assert_unready(
                ready_as(&bench, role(serving()), "?role=dhcp").await,
                reason,
            );
            assert_eq!(ready_as(&bench, role(serving()), "").await.0, 200);
            // The status says the same, from the same source.
            assert_eq!(
                role_rows(&bench, Reports(serving(), Some(reason))).await,
                [format!("{row} 7 Error")]
            );
            let no_scope = DhcpStatus {
                scopes: 0,
                ..serving()
            };
            assert_unready(
                ready_as(&bench, role(no_scope.clone()), "?role=dhcp").await,
                without_scope,
            );
            // Every scope off is a choice and has no row; another reason that comes first has
            // its own row only.
            let rows = role_rows(&bench, Reports(no_scope, Some(reason))).await;
            assert_eq!(rows.len(), usize::from(without_scope == reason), "{rows:?}");
            let silent = DhcpStatus {
                serving: false,
                listeners: Vec::new(),
                ..serving()
            };
            assert_eq!(
                role_rows(&bench, Reports(silent, Some(reason))).await,
                ["dhcp.role.not_serving 7 Error"]
            );
        }
        let rows = role_rows(&bench, Reports(serving(), None)).await;
        assert_eq!(rows, Vec::<String>::new());
    }

    /// The `dhcp.role.*` rows of `GET /system/status` with this role: the code, the node and
    /// the severity.
    async fn role_rows(bench: &Bench, role: Reports) -> Vec<String> {
        let slot = crate::routes::dhcp::DhcpNodeSlot::default();
        slot.set(Arc::new(role));
        let request = Request::get("/api/v1/system/status")
            .body(Body::empty())
            .expect("request");
        let response = crate::api(bench.state.clone())
            .0
            .layer(Extension(slot))
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status().as_u16(), 200);
        let body = to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("body");
        let status: SystemStatus = serde_json::from_slice(&body).expect("JSON");
        (status.warnings.into_iter())
            .filter(|row| row.code.starts_with("dhcp.role."))
            .map(|row| {
                let severity = diagnostics::warning_severity(&row);
                format!("{} {} {severity:?}", row.code, row.params["node"])
            })
            .collect()
    }

    /// The store takes no new lease before the role has met a refusal: without a quorum, and
    /// below the margin already, not only below the reserve. A node that is starting says so.
    #[tokio::test(start_paused = true)]
    async fn the_dhcp_probe_names_a_store_that_takes_no_new_lease() {
        let bench = Bench::new().await;
        for (pressure, ready) in [
            (Pressure::Normal, true),
            (Pressure::Margin, false),
            (Pressure::Reserve, false),
        ] {
            bench.rig.report(StoreSafety {
                free_bytes: 10,
                reserve_bytes: 100,
                margin_bytes: 200,
                pressure,
                compacting: false,
                snapshotting: false,
                snapshot_failed: false,
                stopped: None,
                restartable: false,
                free_unknown: false,
                running_secs: 0,
            });
            let answer = ready_with(&bench, Some(serving()), "?role=dhcp").await;
            if ready {
                assert_eq!(answer.0, 200, "{pressure:?}: {}", answer.1);
            } else {
                assert_unready(answer, "store_disk_reserve");
            }
            assert_eq!(ready_with(&bench, Some(serving()), "").await.0, 200);
        }

        bench.rig.has_quorum(tenko_store::QuorumState::Electing {
            since: Timestamp::UNIX_EPOCH,
        });
        assert_unready(
            ready_with(&bench, Some(serving()), "?role=dhcp").await,
            "store_read_only",
        );
        assert_eq!(ready_with(&bench, Some(serving()), "").await.0, 200);

        bench.state.set_ready(false);
        for query in ["", "?role=dhcp"] {
            assert_unready(ready_with(&bench, Some(serving()), query).await, "starting");
        }
    }

    /// A mistyped check must not stay green: neither the value nor the name is guessed.
    #[tokio::test(start_paused = true)]
    async fn the_probe_refuses_a_role_it_does_not_know() {
        let bench = Bench::new().await;
        for query in [
            "?role=dns",
            "?role=DHCP",
            "?role=",
            "?role=dhcp&role=dhcp",
            "?roles=dhcp",
        ] {
            let (status, body) = ready_with(&bench, Some(serving()), query).await;
            assert_eq!(status, 400, "{query}: {body}");
            assert_eq!(body["code"], codes::INVALID_QUERY, "{query}: {body}");
        }
    }
}
