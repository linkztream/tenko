//! The DNS module (Phase 2): zones and records, views, forwarders, access lists, TSIG
//! keys, block lists and the DNS role of a node.
//!
//! Area: dns. Owner: WP4.0 (the contracts); the operations are built by WP4.2 (zones,
//! records, zone files, access lists, keys), WP4.3 (the node routes), WP5.1 and WP5.2
//! (forwarders, lists), WP5.4 (the query log), WP6.1 (transfers), WP6.3 (DNSSEC) and WP6.4
//! (views). Requirements: DNS-01, DNS-02, DNS-07, DNS-09, DNS-11, DNS-12, DNS-15, DNS-20,
//! DNS-21, DNS-26, MIG-15, OPS-25.
//!
//! Every operation is declared with its request and answer types so that the OpenAPI
//! document, the typed client of the UI and the mock server have them. The zones, records,
//! zone files, the zone journal, access lists and TSIG keys are built (WP4.2, files
//! `dns/zones.rs`, `dns/records.rs`, `dns/acls.rs`, `dns/keys.rs`), the forwarding
//! rules (WP5.1, `dns/forwarders.rs`), the block lists (WP5.2, `dns/lists.rs`) and the
//! transfer state with its refresh now (WP6.1, `dns/transfer.rs`, on the extension
//! `SecondaryService` of the leader's transfer service), on the zone service, and the views (WP6.4, `dns/views.rs`)
//! (`tenko_dns::zone`), which the server adds as the request extension
//! `Arc<ZoneService>`. Until its package builds it, any other operation checks the
//! caller's scope and answers `501` with `sys.not_implemented`. The routes belong to the
//! DNS module (OPS-25): a server without it registers none of them, so they answer 404
//! `sys.route_not_found`.
//!
//! | Endpoint | Scope | Purpose |
//! |---|---|---|
//! | `GET /dns/zones` | `dns.read` | List DNS zones |
//! | `POST /dns/zones` | `dns.write` | Create a DNS zone |
//! | `GET /dns/zones/{id}` | `dns.read` | Get a DNS zone |
//! | `PATCH /dns/zones/{id}` | `dns.write`; `dns.keys` for a changed `dnssec` | Change a DNS zone |
//! | `DELETE /dns/zones/{id}` | `dns.write` | Delete a DNS zone and its records |
//! | `GET /dns/zones/{id}/journal` | `dns.read` | List the serial steps of a zone scope |
//! | `PUT /dns/zones/{id}/scopes/{scope}/publish` | `dns.write` | Set which IPAM names a zone scope receives |
//! | `DELETE /dns/zones/{id}/scopes/{scope}/publish` | `dns.write` | Clear the IPAM names a zone scope receives |
//! | `GET /dns/zones/{id}/records` | `dns.read` | List the RRsets of a zone |
//! | `POST /dns/zones/{id}/records/batch` | `dns.write` | Change RRsets of a zone in one batch |
//! | `POST /dns/zones/{id}/records/import` | `dns.write` | Import a zone file into a zone |
//! | `GET /dns/zones/{id}/records/export` | `dns.read` | Export a zone as a zone file |
//! | `GET /dns/zones/{id}/dnssec` | `dns.read` | Get the signing state and keys of a zone |
//! | `POST /dns/zones/{id}/dnssec/rollover` | `dns.keys` | Start a DNSSEC key rollover |
//! | `POST /dns/zones/{id}/dnssec/rollover/confirm` | `dns.keys` | Confirm the DS at the parent for a key rollover |
//! | `GET /dns/zones/{id}/transfer` | `dns.read` | Get the transfer state of a zone |
//! | `POST /dns/zones/{id}/transfer` | `dns.write` | Transfer a secondary zone now |
//! | `POST /dns/zones/{id}/flip` | `dns.write`, a session | Flip a zone between secondary and primary in place |
//! | `POST /dns/zones/{id}/release` | `dns.write` | Release the frozen names of a primary zone |
//! | `GET /dns/views` | `dns.read` | List DNS views |
//! | `POST /dns/views` | `dns.write` | Create a DNS view |
//! | `GET /dns/views/{id}` | `dns.read` | Get a DNS view |
//! | `PATCH /dns/views/{id}` | `dns.write` | Change a DNS view |
//! | `DELETE /dns/views/{id}` | `dns.write` | Delete a DNS view |
//! | `GET /dns/forwarders` | `dns.read` | List forwarding rules |
//! | `POST /dns/forwarders` | `dns.write` | Create a forwarding rule |
//! | `GET /dns/forwarders/{id}` | `dns.read` | Get a forwarding rule |
//! | `PATCH /dns/forwarders/{id}` | `dns.write` | Change a forwarding rule |
//! | `DELETE /dns/forwarders/{id}` | `dns.write` | Delete a forwarding rule |
//! | `GET /dns/acls` | `dns.read` | List DNS access lists |
//! | `POST /dns/acls` | `dns.write` | Create a DNS access list |
//! | `GET /dns/acls/{id}` | `dns.read` | Get a DNS access list |
//! | `PATCH /dns/acls/{id}` | `dns.write` | Change a DNS access list |
//! | `DELETE /dns/acls/{id}` | `dns.write` | Delete a DNS access list |
//! | `GET /dns/keys` | `dns.keys` | List TSIG keys |
//! | `POST /dns/keys` | `dns.keys` | Generate or import a TSIG key |
//! | `GET /dns/keys/{key}` | `dns.keys` | Get a TSIG key |
//! | `DELETE /dns/keys/{key}` | `dns.keys` | Delete a TSIG key |
//! | `GET /dns/lists` | `dns.read` | List block lists |
//! | `POST /dns/lists` | `dns.write` | Create a block list |
//! | `GET /dns/lists/{id}` | `dns.read` | Get a block list |
//! | `PATCH /dns/lists/{id}` | `dns.write` | Change a block list |
//! | `DELETE /dns/lists/{id}` | `dns.write` | Delete a block list |
//! | `POST /dns/lists/{id}/fetch` | `dns.write` | Fetch and compile a block list now |
//! | `PUT /dns/lists/{id}/file` | `dns.write` | Upload the file of a block list |
//! | `GET /nodes/{id}/dns` | `dns.read` | Get the DNS role of a node |
//! | `POST /nodes/{id}/dns/cache/flush` | `dns.write` | Flush a node's DNS cache |
//! | `GET /nodes/{id}/dns/cache` | `dns.read` | List what a node's DNS cache holds |
//! | `GET /nodes/{id}/dns/log` | `dns.read` | Read a node's DNS query log |
//! | `POST /nodes/{id}/dns/log/stop` | `dns.write` | Stop a node's DNS query log |
//! | `POST /nodes/{id}/dns/log/start` | `dns.write` | Start a node's DNS query log again |
//!
//! The recursive resolver's routes (WP10.0: trust anchors, negative trust anchors, the
//! node's recursion status, priming and infrastructure cache) are in `dns/recursion.rs`
//! with their own table.
//!
//! # Authorization
//!
//! The scopes are those of ADR 0017 in the roles of ADR 0015 (`tenko_core::dns::DnsScope`):
//! `dns.read` reads, `dns.write` creates, changes, deletes and runs (imports, transfers,
//! fetches, cache flushes), `dns.keys` is every action on TSIG and DNSSEC keys. A route
//! checks the action on the object it names (the zone, view, rule, list), or on the kind
//! when it names none (lists and creates). The node routes need the action on the node as
//! well. The DNS kinds are global-only for grants in Phase 2.

mod acls;
// dns-visibility: the blocking view.
mod blocking;
// WP6.3: the DNSSEC routes.
mod dnssec;
mod forwarders;
mod keys;
mod lists;
mod model;
mod nodes;
mod records;
// WP10.0: the recursive resolver's routes (trust anchors, negative trust anchors, the node's
// recursion status and infrastructure cache).
mod recursion;
// WP13.0: the Kerberos account of secure updates.
mod kerberos;
// WP13.4: the owners of names.
mod owners;
// WP6.1: the two transfer routes.
mod transfer;
// WP14.0: the flip and the release of a zone.
mod flip;
// The scope mappings of IPAM names.
mod publish;
// WP6.4: the view routes.
mod views;
mod zones;

#[cfg(test)]
mod tests;
// WP10.0: the tests of the recursive resolver's routes.
#[cfg(test)]
mod recursion_tests;

use std::sync::Arc;

use axum::{
    Json,
    extract::{DefaultBodyLimit, FromRequestParts},
    http::{HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use tenko_core::Revision;
use tenko_core::{CodedError, NodeId, dns::DnsName, error::codes};
use tenko_dns::zone::ZoneService;
use utoipa_axum::{
    router::{OpenApiRouter, UtoipaMethodRouterExt},
    routes,
};

pub use lists::ListUploadLimit;
pub use nodes::DnsNodeSlot;
pub use zones::{JournalItem, JournalParams};
// cache-browse: the listing of a node's cache.
pub use model::{DnsCacheEntry, DnsCacheParams};
// dns-visibility: the upstreams' figures and the blocking view.
pub use model::{
    BlockingAllowRequest, BlockingAllowed, BlockingClientCount, BlockingHour, BlockingListCount,
    BlockingNameCount, BlockingPause, BlockingPauseRequest, BlockingPauseState, BlockingStats,
    BlockingStatsParams, BlockingWindow, UpstreamFigures, UpstreamGroupItem, UpstreamStateItem,
};

pub use model::{
    AclCreate, AclItem, AclPatch, BlockedCountItem, CacheFlushParams, DnsCommandAccepted,
    DnsJobStarted, DnsNodeStatus, DnssecFinding, DnssecKeyItem, DnssecStatus, DryRunParams,
    ExportParams, ForwarderCreate, ForwarderItem, ForwarderPatch, ImportLoss, ImportTypeCount,
    KeyCreate, KeyCreated, KeyItem, ListCreate, ListItem, ListPatch, ListVersionItem, ListenerItem,
    OriginCount, PrimaryState, QueryLogLine, QueryLogParams, QueryLogState, QueryLogStatus,
    RecordBatch, RecordBatchResult, RecordChange, RecordDiff, RecordFilters, RecordOp,
    RolloverRequest, RrSetItem, TransferStatus, UdpWorkerItem, ViewCreate, ViewItem, ViewPatch,
    ZoneCreate, ZoneFileDialect, ZoneFileImport, ZoneFileImportReport, ZoneItem, ZonePatch,
};

pub use model::{ClaimHeldName, ClaimHeldReason, ClaimableName, ZoneFileClaimable};

// WP10.0: the recursive resolver.
pub use model::{
    AnchorKeyState, InfraAddressItem, InfraCutItem, InfraFlushParams, InfraFlushed, InfraParams,
    InfraServerItem, InfraSizes, NtaCreate, NtaItem, PrimingItem, RecursionCounters,
    RecursionStatus, RootServerItem, TrustAnchorAdd, TrustAnchorItem,
};
// WP10.0: end.

use crate::{problem::ApiError, state::AppState};

/// A 400 `sys.invalid_request` for a malformed path segment.
fn invalid(field: &str, detail: &str) -> ApiError {
    ApiError::from_coded_error(
        CodedError::new(codes::INVALID_REQUEST, 400, detail)
            .with_title("Invalid request")
            .with_param("field", field),
    )
}

/// An identifier from the path.
fn parse_id<T: std::str::FromStr>(raw: &str) -> Result<T, ApiError> {
    raw.parse()
        .map_err(|_| invalid("id", "the identifier is not a UUID"))
}

/// A node id from the path.
fn parse_node(raw: &str) -> Result<NodeId, ApiError> {
    raw.parse::<u64>()
        .ok()
        .filter(|id| *id > 0)
        .map(NodeId)
        .ok_or_else(|| invalid("id", "the node identifier is not a positive number"))
}

/// A TSIG key name from the path.
fn parse_key(raw: &str) -> Result<DnsName, ApiError> {
    DnsName::new(raw).map_err(|_| invalid("key", "the key name is not a DNS name"))
}

/// The largest import request: a zone file of 512 MiB in JSON, room for the most records a
/// file may hold (`tenko_dns::zone::zonefile::MAX_RECORDS`, 10,000,000) at about 50 octets
/// each; the zone file of 6,000,000 records of the M18 measurement is 212 MB.
const MAX_ZONE_FILE_REQUEST: usize = 512 << 20;

/// Zone file import requests read and checked at once on this server: each may hold
/// [`MAX_ZONE_FILE_REQUEST`] in memory, so a second waits until the first has been read
/// and checked (the import's job then runs on its own). The handler takes the permit
/// after the request is authorized and before it reads the body.
pub(crate) static IMPORT_READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// How long the body of an import request may take to arrive once its permit is held.
pub(crate) const IMPORT_BODY_SECS: u64 = 600;

/// The zone service of the request, from the `Arc<ZoneService>` extension the server adds
/// while the DNS module runs. Taken after the path and the scope are checked
/// ([`Zones::get`]), so a malformed path or a missing scope answers first.
pub(crate) struct Zones(Option<Arc<ZoneService>>);

impl Zones {
    /// The service; 409 `dns.module.disabled` when the server runs none.
    pub(crate) fn get(self) -> Result<Arc<ZoneService>, ApiError> {
        self.0.ok_or_else(|| {
            ApiError::from_coded_error(
                CodedError::new(
                    tenko_core::dns::codes::MODULE_DISABLED,
                    409,
                    "the zone service does not run on this server",
                )
                .with_title("DNS module disabled"),
            )
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Zones {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Ok(Zones(
            parts.extensions.get::<Arc<ZoneService>>().cloned(),
        )))
    }
}

/// A JSON answer with the revision as its `ETag`.
fn with_etag(status: StatusCode, body: &impl Serialize, revision: Revision) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", revision.0)) {
        response.headers_mut().insert(header::ETAG, etag);
    }
    response
}

/// The routes of the area.
pub(crate) fn routes() -> OpenApiRouter<AppState> {
    zone_routes()
        .merge(record_routes())
        .merge(view_and_forwarder_routes())
        .merge(acl_key_and_list_routes())
        .merge(node_routes())
        // WP10.0: the recursive resolver.
        .merge(recursion::routes())
        // WP13.0: the Kerberos account.
        .merge(kerberos::routes())
        // WP13.4: the owner view.
        .merge(owners::routes())
}

// The registration is split into small functions that are never inlined: the server builds
// the router while its start-up future runs on the main thread, and one long chain of
// `routes!` keeps every temporary in one stack frame, which overflows the 1 MiB main
// thread stack of a Windows debug build.

#[inline(never)]
fn zone_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(zones::list_dns_zones, zones::create_dns_zone))
        .routes(routes!(
            zones::get_dns_zone,
            zones::update_dns_zone,
            zones::delete_dns_zone
        ))
        .routes(routes!(zones::list_dns_zone_journal))
        .routes(routes!(
            publish::set_dns_scope_publish,
            publish::clear_dns_scope_publish
        ))
        // WP6.3: the DNSSEC routes.
        .routes(routes!(dnssec::get_dns_zone_dnssec))
        .routes(routes!(dnssec::start_dns_key_rollover))
        .routes(routes!(dnssec::confirm_dns_parent_ds))
        // WP6.1: the transfer state and a refresh now.
        .routes(routes!(
            transfer::get_dns_zone_transfer,
            transfer::trigger_dns_zone_transfer
        ))
        // The compare of a takeover zone with its run's domain controllers.
        .routes(routes!(transfer::compare_dns_zone))
        // WP14.0: the flip and the release.
        .routes(routes!(flip::flip_dns_zone))
        .routes(routes!(flip::release_dns_zone))
}

#[inline(never)]
fn record_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(records::list_dns_records))
        .routes(routes!(records::change_dns_records))
        .routes(
            routes!(records::import_dns_zone_file)
                .layer(DefaultBodyLimit::max(MAX_ZONE_FILE_REQUEST)),
        )
        .routes(routes!(records::export_dns_zone_file))
}

#[inline(never)]
fn view_and_forwarder_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(views::list_dns_views, views::create_dns_view))
        .routes(routes!(
            views::get_dns_view,
            views::update_dns_view,
            views::delete_dns_view
        ))
        .routes(routes!(
            forwarders::list_dns_forwarders,
            forwarders::create_dns_forwarder
        ))
        .routes(routes!(
            forwarders::get_dns_forwarder,
            forwarders::update_dns_forwarder,
            forwarders::delete_dns_forwarder
        ))
}

#[inline(never)]
fn acl_key_and_list_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(acls::list_dns_acls, acls::create_dns_acl))
        .routes(routes!(
            acls::get_dns_acl,
            acls::update_dns_acl,
            acls::delete_dns_acl
        ))
        .routes(routes!(keys::list_dns_keys, keys::create_dns_key))
        .routes(routes!(keys::get_dns_key, keys::delete_dns_key))
        .routes(routes!(lists::list_dns_lists, lists::create_dns_list))
        .routes(routes!(
            lists::get_dns_list,
            lists::update_dns_list,
            lists::delete_dns_list
        ))
        .routes(routes!(lists::fetch_dns_list))
        .routes(routes!(lists::upload_dns_list).layer(DefaultBodyLimit::disable()))
}

#[inline(never)]
fn node_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(nodes::get_node_dns_status))
        .routes(routes!(nodes::flush_node_dns_cache))
        .routes(routes!(nodes::read_node_dns_log))
        // cache-browse: the listing of a node's cache.
        .routes(routes!(nodes::list_node_dns_cache))
        .routes(routes!(nodes::stop_node_dns_log))
        .routes(routes!(nodes::start_node_dns_log))
        // dns-visibility: the blocking view.
        .routes(routes!(blocking::get_dns_blocking_stats))
        .routes(routes!(
            blocking::pause_dns_blocking,
            blocking::resume_dns_blocking
        ))
        .routes(routes!(blocking::allow_dns_name))
}
