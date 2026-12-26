//! The route table of the Slice 1 API surface.
//!
//! `ENDPOINTS` lists every endpoint of plan section 4 with its operation id. The tests send
//! each one through the router, and compare the table with the OpenAPI document in both
//! directions, so the routes, the document and the table cannot drift apart.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use serde_json::Value;
use tower::ServiceExt;
use utoipa::openapi::{
    RefOr,
    path::{Operation, ParameterIn, PathItem},
};

const API_BASE: &str = "/api/v1";
const PROBLEM_JSON: &str = "application/problem+json";
const ID: &str = "0190d1c2-0000-7000-8000-000000000001";

/// (method, path template relative to the API base, operation id).
const ENDPOINTS: &[(&str, &str, &str)] = &[
    // setup
    ("GET", "/setup", "get_setup"),
    ("POST", "/setup", "complete_setup"),
    // auth
    ("POST", "/auth/login/password", "login_password"),
    ("POST", "/auth/login/totp", "login_totp"),
    ("POST", "/auth/login/recovery", "login_recovery"),
    ("POST", "/auth/webauthn/login/start", "webauthn_login_start"),
    (
        "POST",
        "/auth/webauthn/login/finish",
        "webauthn_login_finish",
    ),
    ("POST", "/auth/logout", "logout"),
    ("GET", "/auth/session", "get_session"),
    ("GET", "/auth/preferences", "list_preferences"),
    ("PUT", "/auth/preferences/{key}", "put_preference"),
    ("DELETE", "/auth/preferences/{key}", "delete_preference"),
    ("GET", "/auth/sessions", "list_sessions"),
    ("DELETE", "/auth/sessions/{id}", "revoke_session"),
    ("GET", "/auth/known-devices", "list_known_devices"),
    ("DELETE", "/auth/known-devices", "forget_known_devices"),
    ("DELETE", "/auth/known-devices/{id}", "forget_known_device"),
    ("POST", "/auth/password", "change_password"),
    ("POST", "/auth/password/check", "check_password"),
    ("POST", "/auth/totp/enroll/start", "totp_enroll_start"),
    ("POST", "/auth/totp/enroll/finish", "totp_enroll_finish"),
    ("DELETE", "/auth/totp", "remove_totp"),
    (
        "POST",
        "/auth/webauthn/register/start",
        "webauthn_register_start",
    ),
    (
        "POST",
        "/auth/webauthn/register/finish",
        "webauthn_register_finish",
    ),
    (
        "GET",
        "/auth/webauthn/credentials",
        "list_webauthn_credentials",
    ),
    (
        "DELETE",
        "/auth/webauthn/credentials/{id}",
        "delete_webauthn_credential",
    ),
    ("POST", "/auth/recovery-codes", "regenerate_recovery_codes"),
    ("GET", "/auth/tokens", "list_tokens"),
    ("POST", "/auth/tokens", "create_token"),
    ("DELETE", "/auth/tokens/{id}", "revoke_token"),
    // The takeover script's approvals (ADR 0038).
    ("POST", "/auth/approvals", "request_approval"),
    ("POST", "/auth/approvals/lookup", "look_up_approval"),
    ("POST", "/auth/approvals/{id}/approve", "approve_approval"),
    ("POST", "/auth/approvals/{id}/deny", "deny_approval"),
    ("POST", "/auth/approvals/clear", "clear_approvals"),
    ("POST", "/auth/approvals/{id}/collect", "collect_approval"),
    // users
    ("GET", "/users", "list_users"),
    ("POST", "/users", "create_user"),
    ("GET", "/users/{id}", "get_user"),
    ("PATCH", "/users/{id}", "update_user"),
    ("DELETE", "/users/{id}", "delete_user"),
    ("POST", "/users/{id}/unlock", "unlock_user"),
    ("DELETE", "/users/{id}/sessions", "revoke_user_sessions"),
    (
        "GET",
        "/users/{id}/known-devices",
        "list_user_known_devices",
    ),
    (
        "DELETE",
        "/users/{id}/known-devices",
        "forget_user_known_devices",
    ),
    (
        "DELETE",
        "/users/{id}/known-devices/{device}",
        "forget_user_known_device",
    ),
    ("PUT", "/users/{id}/roles", "set_user_roles"),
    ("GET", "/roles", "list_roles"),
    ("PUT", "/system/break-glass", "set_break_glass"),
    // settings
    ("GET", "/settings/security", "get_security_settings"),
    ("PATCH", "/settings/security", "update_security_settings"),
    ("PUT", "/settings/default-language", "set_default_language"),
    // access
    ("GET", "/access/grants", "list_grants"),
    ("POST", "/access/grants", "create_grant"),
    ("DELETE", "/access/grants/{id}", "revoke_grant"),
    ("GET", "/access/subjects", "list_grant_subjects"),
    ("GET", "/access/service-accounts", "list_service_accounts"),
    ("POST", "/access/service-accounts", "create_service_account"),
    (
        "GET",
        "/access/service-accounts/{id}/tokens",
        "list_service_account_tokens",
    ),
    (
        "POST",
        "/access/service-accounts/{id}/tokens",
        "create_service_account_token",
    ),
    (
        "DELETE",
        "/access/service-accounts/{id}/tokens/{token}",
        "revoke_service_account_token",
    ),
    ("GET", "/access/token", "describe_own_token"),
    ("POST", "/access/token/renew", "renew_own_token"),
    ("GET", "/access/role-policies", "list_role_policies"),
    ("PUT", "/access/role-policies/{role}", "set_role_policy"),
    (
        "DELETE",
        "/access/role-policies/{role}",
        "clear_role_policy",
    ),
    // tenancy
    ("GET", "/tenants", "list_tenants"),
    ("POST", "/tenants", "create_tenant"),
    ("GET", "/tenants/{id}", "get_tenant"),
    ("PATCH", "/tenants/{id}", "update_tenant"),
    ("DELETE", "/tenants/{id}", "delete_tenant"),
    ("GET", "/vrfs", "list_vrfs"),
    ("POST", "/vrfs", "create_vrf"),
    ("GET", "/vrfs/{id}", "get_vrf"),
    ("PATCH", "/vrfs/{id}", "update_vrf"),
    ("DELETE", "/vrfs/{id}", "delete_vrf"),
    ("GET", "/sites", "list_sites"),
    ("POST", "/sites", "create_site"),
    ("GET", "/sites/{id}", "get_site"),
    ("PATCH", "/sites/{id}", "update_site"),
    ("DELETE", "/sites/{id}", "delete_site"),
    ("GET", "/vlans", "list_vlans"),
    ("POST", "/vlans", "create_vlan"),
    ("GET", "/vlans/{id}", "get_vlan"),
    ("PATCH", "/vlans/{id}", "update_vlan"),
    ("DELETE", "/vlans/{id}", "delete_vlan"),
    // prefixes
    ("GET", "/prefixes", "list_prefixes"),
    ("POST", "/prefixes", "create_prefix"),
    ("GET", "/prefixes/{id}", "get_prefix"),
    ("PATCH", "/prefixes/{id}", "update_prefix"),
    ("DELETE", "/prefixes/{id}", "delete_prefix"),
    ("GET", "/prefixes/tree", "get_prefix_tree"),
    (
        "POST",
        "/prefixes/{id}/next-free-address",
        "next_free_address",
    ),
    (
        "POST",
        "/prefixes/{id}/next-free-prefix",
        "next_free_prefix",
    ),
    ("GET", "/prefixes/{id}/addresses", "list_prefix_addresses"),
    ("GET", "/prefixes/{id}/ranges", "list_prefix_ranges"),
    ("POST", "/prefixes/{id}/ranges", "create_range"),
    ("GET", "/ranges/{id}", "get_range"),
    ("PATCH", "/ranges/{id}", "update_range"),
    ("DELETE", "/ranges/{id}", "delete_range"),
    // addresses
    ("GET", "/addresses", "list_addresses"),
    ("POST", "/addresses", "create_address"),
    ("GET", "/addresses/{id}", "get_address"),
    ("PATCH", "/addresses/{id}", "update_address"),
    ("DELETE", "/addresses/{id}", "delete_address"),
    // reserving an address in DHCP
    ("POST", "/addresses/{id}/reserve", "reserve_address"),
    ("POST", "/addresses/reserve", "reserve_address_by_value"),
    // hosts
    ("GET", "/hosts", "list_hosts"),
    ("POST", "/hosts", "create_host"),
    ("GET", "/hosts/{id}", "get_host"),
    ("PATCH", "/hosts/{id}", "update_host"),
    ("DELETE", "/hosts/{id}", "delete_host"),
    ("POST", "/hosts/{id}/decommission", "decommission_host"),
    ("POST", "/hosts/{id}/reinstate", "reinstate_host"),
    ("GET", "/hosts/{id}/interfaces", "list_host_interfaces"),
    ("POST", "/hosts/{id}/interfaces", "create_interface"),
    ("GET", "/interfaces/{id}", "get_interface"),
    ("PATCH", "/interfaces/{id}", "update_interface"),
    ("DELETE", "/interfaces/{id}", "delete_interface"),
    // common: history, restore and bulk of every collection
    ("GET", "/tenants/{id}/history", "get_tenant_history"),
    ("POST", "/tenants/{id}/restore", "restore_tenant"),
    ("POST", "/tenants/bulk", "bulk_tenants"),
    ("GET", "/vrfs/{id}/history", "get_vrf_history"),
    ("POST", "/vrfs/{id}/restore", "restore_vrf"),
    ("POST", "/vrfs/bulk", "bulk_vrfs"),
    ("GET", "/sites/{id}/history", "get_site_history"),
    ("POST", "/sites/{id}/restore", "restore_site"),
    ("POST", "/sites/bulk", "bulk_sites"),
    ("GET", "/vlans/{id}/history", "get_vlan_history"),
    ("POST", "/vlans/{id}/restore", "restore_vlan"),
    ("POST", "/vlans/bulk", "bulk_vlans"),
    ("GET", "/prefixes/{id}/history", "get_prefix_history"),
    ("POST", "/prefixes/{id}/restore", "restore_prefix"),
    ("POST", "/prefixes/bulk", "bulk_prefixes"),
    ("GET", "/ranges/{id}/history", "get_range_history"),
    ("POST", "/ranges/{id}/restore", "restore_range"),
    ("POST", "/ranges/bulk", "bulk_ranges"),
    ("GET", "/addresses/{id}/history", "get_address_history"),
    ("POST", "/addresses/{id}/restore", "restore_address"),
    ("POST", "/addresses/bulk", "bulk_addresses"),
    ("GET", "/hosts/{id}/history", "get_host_history"),
    ("POST", "/hosts/{id}/restore", "restore_host"),
    ("POST", "/hosts/bulk", "bulk_hosts"),
    ("GET", "/interfaces/{id}/history", "get_interface_history"),
    ("POST", "/interfaces/{id}/restore", "restore_interface"),
    ("POST", "/interfaces/bulk", "bulk_interfaces"),
    // common: tags, custom fields, search
    ("GET", "/tags", "list_tags"),
    ("GET", "/custom-fields", "list_custom_fields"),
    ("POST", "/custom-fields", "create_custom_field"),
    ("GET", "/custom-fields/{key}", "get_custom_field"),
    ("PATCH", "/custom-fields/{key}", "update_custom_field"),
    ("DELETE", "/custom-fields/{key}", "delete_custom_field"),
    ("GET", "/search", "search"),
    // import
    ("POST", "/imports", "create_import"),
    ("GET", "/imports/{id}", "get_import"),
    ("DELETE", "/imports/{id}", "delete_import"),
    ("PUT", "/imports/{id}/mapping", "set_import_mapping"),
    ("GET", "/imports/{id}/preview", "preview_import"),
    ("GET", "/imports/{id}/rows", "list_import_rows"),
    ("POST", "/imports/{id}/apply", "apply_import"),
    // export
    ("GET", "/exports/prefixes.csv", "export_prefixes_csv"),
    ("GET", "/exports/addresses.csv", "export_addresses_csv"),
    ("GET", "/exports/hosts.csv", "export_hosts_csv"),
    // findings (U1)
    ("GET", "/findings", "list_findings"),
    ("GET", "/findings/counts", "count_findings"),
    ("GET", "/findings/{id}", "get_finding"),
    // jobs
    ("GET", "/jobs", "list_jobs"),
    ("GET", "/jobs/{id}", "get_job"),
    ("POST", "/jobs/{id}/cancel", "cancel_job"),
    (
        "POST",
        "/jobs/{id}/steps/{index}/complete",
        "complete_job_step",
    ),
    // moves
    ("POST", "/moves", "create_move"),
    // audit
    ("GET", "/audit", "list_audit"),
    ("GET", "/audit/{seq}", "get_audit_record"),
    ("GET", "/audit/verify", "verify_audit"),
    // events
    ("GET", "/events", "events"),
    // system
    ("GET", "/system/ca-root", "get_ca_root"),
    ("GET", "/system/diagnostics", "system_diagnostics"),
    ("GET", "/system/updates", "get_updates"),
    ("POST", "/system/updates/check", "check_updates"),
    ("PUT", "/system/updates/manifest", "put_update_manifest"),
    ("POST", "/system/updates/install", "install_update"),
    ("POST", "/system/updates/upload", "upload_update"),
    ("GET", "/system/updates/whats-new", "get_whats_new"),
    (
        "POST",
        "/system/updates/whats-new/seen",
        "mark_whats_new_seen",
    ),
    ("GET", "/system/modules", "get_modules"),
    ("PUT", "/system/modules", "put_modules"),
    ("GET", "/health", "health"),
    ("GET", "/health/ready", "ready"),
    ("GET", "/system/status", "system_status"),
    ("POST", "/system/clock/confirm", "confirm_clock"),
    ("GET", "/system/tls", "get_tls"),
    ("GET", "/openapi.json", "openapi_document"),
    ("GET", "/metrics", "metrics"),
    // nodes
    ("GET", "/nodes", "list_nodes"),
    ("GET", "/nodes/{id}", "get_node"),
    ("DELETE", "/nodes/{id}", "revoke_node"),
    ("GET", "/nodes/enrollments", "list_enrollments"),
    ("POST", "/nodes/enrollments", "create_enrollment"),
    ("DELETE", "/nodes/enrollments/{id}", "delete_enrollment"),
    // node-roles: the stored role set of a node.
    ("GET", "/nodes/{id}/roles", "get_node_roles"),
    ("PUT", "/nodes/{id}/roles", "put_node_roles"),
    // cluster
    ("GET", "/cluster/members", "list_cluster_members"),
    (
        "POST",
        "/cluster/members/{id}/promote",
        "promote_cluster_member",
    ),
    ("DELETE", "/cluster/members/{id}", "remove_cluster_member"),
    ("POST", "/cluster/step-down", "step_down_cluster_leader"),
    ("GET", "/cluster/digests", "get_cluster_digests"),
    // backup
    ("GET", "/system/backups", "get_backups"),
    ("POST", "/system/backups", "create_backup"),
    ("PUT", "/system/backups/settings", "update_backup_settings"),
    // kek
    ("GET", "/system/kek", "get_kek_status"),
    ("POST", "/system/kek/rotate", "rotate_kek"),
    ("POST", "/nodes/enroll", "enroll_node"),
    // integrations (ADR 0035)
    ("GET", "/integrations/enrollments", "list_integration_codes"),
    (
        "POST",
        "/integrations/enrollments",
        "create_integration_code",
    ),
    (
        "DELETE",
        "/integrations/enrollments/{id}",
        "withdraw_integration_code",
    ),
    ("GET", "/integrations/ca", "integration_server_root"),
    ("POST", "/integrations/enroll", "enroll_integration"),
    (
        "POST",
        "/integrations/certificate/renew",
        "renew_integration_certificate",
    ),
    (
        "GET",
        "/integrations/certificates",
        "list_integration_certificates",
    ),
    (
        "DELETE",
        "/integrations/certificates/{serial}",
        "revoke_integration_certificate",
    ),
    // audit_export
    ("GET", "/settings/audit-export", "get_audit_export"),
    ("PUT", "/settings/audit-export", "put_audit_export"),
    ("POST", "/settings/audit-export/test", "test_audit_export"),
    ("GET", "/audit/export", "export_audit"),
    // i18n (WP3.7)
    ("GET", "/i18n/languages", "get_languages"),
    ("GET", "/i18n/packs", "list_packs"),
    ("POST", "/i18n/packs", "upload_pack"),
    ("GET", "/i18n/packs/{tag}", "get_pack"),
    ("DELETE", "/i18n/packs/{tag}", "delete_pack"),
    ("GET", "/i18n/packs/{tag}/report", "get_pack_report"),
    ("GET", "/i18n/packs/{tag}/candidate", "get_pack_candidate"),
    (
        "DELETE",
        "/i18n/packs/{tag}/candidate",
        "discard_pack_candidate",
    ),
    ("POST", "/i18n/packs/{tag}/preview", "preview_pack"),
    ("POST", "/i18n/packs/{tag}/activate", "activate_pack"),
    ("GET", "/i18n/template.xlf", "get_template"),
    // secrets
    ("GET", "/secrets", "list_secrets"),
    ("POST", "/secrets", "create_secret"),
    ("GET", "/secrets/{id}", "get_secret"),
    ("PATCH", "/secrets/{id}", "update_secret"),
    ("DELETE", "/secrets/{id}", "delete_secret"),
    ("GET", "/secrets/{id}/references", "list_secret_references"),
    ("POST", "/secrets/{id}/reveal", "reveal_secret"),
    ("GET", "/hosts/{id}/credentials", "get_host_credentials"),
    ("PUT", "/hosts/{id}/credentials", "update_host_credentials"),
    ("GET", "/hosts/{id}/remote", "get_host_remote"),
    // observations
    ("GET", "/observations", "list_observations"),
    ("GET", "/observations/{subject}", "get_observation"),
    // topology (WP2.7)
    ("GET", "/topology", "get_topology"),
    ("GET", "/topology/nodes/{id}", "get_topology_node"),
    // the root and the SSID view (U7)
    ("GET", "/topology/root", "get_topology_root"),
    ("PUT", "/topology/root", "choose_topology_root"),
    ("DELETE", "/topology/root", "clear_topology_root"),
    ("GET", "/topology/ssids", "list_topology_ssids"),
    ("PUT", "/topology/ssids/{ssid}/policy", "set_wlan_policy"),
    (
        "DELETE",
        "/topology/ssids/{ssid}/policy",
        "clear_wlan_policy",
    ),
    (
        "PUT",
        "/topology/ssids/{ssid}/exceptions/{host}",
        "keep_on_wlan",
    ),
    (
        "DELETE",
        "/topology/ssids/{ssid}/exceptions/{host}",
        "clear_wlan_exception",
    ),
    // VLAN provisioning (WP2.7)
    ("POST", "/vlans/provision", "provision_vlan"),
    ("GET", "/vlans/{id}/prefixes", "list_vlan_prefixes"),
    // proposals
    ("GET", "/proposals", "list_proposals"),
    ("POST", "/proposals/approve", "approve_proposals"),
    ("POST", "/proposals/reject", "reject_proposals"),
    ("POST", "/proposals/reconcile", "reconcile_proposals"),
    ("GET", "/proposals/{id}", "get_proposal"),
    ("POST", "/proposals/{id}/approve", "approve_proposal"),
    ("POST", "/proposals/{id}/reject", "reject_proposal"),
    ("POST", "/proposals/{id}/keep", "keep_proposal"),
    ("GET", "/prefixes/{id}/adoption", "get_adoption_policy"),
    ("PUT", "/prefixes/{id}/adoption", "set_adoption_policy"),
    ("DELETE", "/prefixes/{id}/adoption", "clear_adoption_policy"),
    // reconciler settings
    ("GET", "/settings/reconciler", "get_reconciler_settings"),
    ("PUT", "/settings/reconciler", "update_reconciler_settings"),
    (
        "GET",
        "/settings/reconciler/name-authority",
        "get_name_authority",
    ),
    (
        "PUT",
        "/settings/reconciler/name-authority",
        "set_name_authority",
    ),
    (
        "DELETE",
        "/settings/reconciler/name-authority",
        "clear_name_authority",
    ),
    (
        "PUT",
        "/settings/reconciler/name-authority/sites/{site}",
        "set_site_name_authority",
    ),
    (
        "DELETE",
        "/settings/reconciler/name-authority/sites/{site}",
        "clear_site_name_authority",
    ),
    (
        "DELETE",
        "/settings/reconciler/name-authority/hosts/{host}",
        "clear_name_preference",
    ),
    // guardrails
    ("GET", "/settings/guardrails", "get_guardrails"),
    ("PUT", "/settings/guardrails", "update_guardrails"),
    // connectors
    ("GET", "/connectors/plugins", "list_connector_plugins"),
    ("GET", "/connectors", "list_connectors"),
    ("POST", "/connectors", "create_connector"),
    ("GET", "/connectors/{id}", "get_connector"),
    ("PATCH", "/connectors/{id}", "update_connector"),
    ("DELETE", "/connectors/{id}", "delete_connector"),
    ("POST", "/connectors/{id}/enable", "enable_connector"),
    ("POST", "/connectors/{id}/disable", "disable_connector"),
    ("POST", "/connectors/{id}/run", "run_connector"),
    ("POST", "/connectors/{id}/check", "check_connector"),
    // scans (WP3.10)
    ("GET", "/nodes/{id}/scan-config", "get_scan_config"),
    ("PUT", "/nodes/{id}/scan-config", "update_scan_config"),
    ("POST", "/nodes/{id}/scan/stop", "stop_node_scans"),
    ("POST", "/nodes/{id}/scan/resume", "resume_node_scans"),
    ("GET", "/scans", "list_scans"),
    ("POST", "/scans", "create_scan"),
    ("GET", "/scans/probes", "list_scan_probes"),
    ("POST", "/scans/stop", "stop_scans"),
    ("POST", "/scans/resume", "resume_scans"),
    ("GET", "/scans/{id}", "get_scan"),
    // queue (WP3.9)
    ("GET", "/queue", "list_queue"),
    ("POST", "/queue", "queue_change"),
    ("DELETE", "/queue/{id}", "withdraw_queued_change"),
    ("GET", "/queue/conflicts", "list_queued_changes"),
    (
        "POST",
        "/queue/conflicts/{id}/reapply",
        "reapply_queued_change",
    ),
    ("DELETE", "/queue/conflicts/{id}", "discard_queued_change"),
    // dns (WP4.0 contracts; the DNS module)
    ("GET", "/dns/zones", "list_dns_zones"),
    ("POST", "/dns/zones", "create_dns_zone"),
    ("GET", "/dns/zones/{id}", "get_dns_zone"),
    ("PATCH", "/dns/zones/{id}", "update_dns_zone"),
    ("DELETE", "/dns/zones/{id}", "delete_dns_zone"),
    ("GET", "/dns/zones/{id}/records", "list_dns_records"),
    (
        "POST",
        "/dns/zones/{id}/records/batch",
        "change_dns_records",
    ),
    (
        "POST",
        "/dns/zones/{id}/records/import",
        "import_dns_zone_file",
    ),
    (
        "GET",
        "/dns/zones/{id}/records/export",
        "export_dns_zone_file",
    ),
    ("GET", "/dns/zones/{id}/journal", "list_dns_zone_journal"),
    (
        "PUT",
        "/dns/zones/{id}/scopes/{scope}/publish",
        "set_dns_scope_publish",
    ),
    (
        "DELETE",
        "/dns/zones/{id}/scopes/{scope}/publish",
        "clear_dns_scope_publish",
    ),
    ("GET", "/dns/zones/{id}/dnssec", "get_dns_zone_dnssec"),
    (
        "POST",
        "/dns/zones/{id}/dnssec/rollover",
        "start_dns_key_rollover",
    ),
    ("GET", "/dns/zones/{id}/transfer", "get_dns_zone_transfer"),
    (
        "POST",
        "/dns/zones/{id}/transfer",
        "trigger_dns_zone_transfer",
    ),
    // The compare of a takeover zone with its run's domain controllers.
    ("POST", "/dns/zones/{id}/compare", "compare_dns_zone"),
    // WP14.0: the flip and the release of a zone (stubs).
    ("POST", "/dns/zones/{id}/flip", "flip_dns_zone"),
    ("POST", "/dns/zones/{id}/release", "release_dns_zone"),
    (
        "POST",
        "/dns/zones/{id}/make-static",
        "make_dns_names_static",
    ),
    ("GET", "/dns/views", "list_dns_views"),
    ("POST", "/dns/views", "create_dns_view"),
    ("GET", "/dns/views/{id}", "get_dns_view"),
    ("PATCH", "/dns/views/{id}", "update_dns_view"),
    ("DELETE", "/dns/views/{id}", "delete_dns_view"),
    ("GET", "/dns/forwarders", "list_dns_forwarders"),
    ("POST", "/dns/forwarders", "create_dns_forwarder"),
    ("GET", "/dns/forwarders/{id}", "get_dns_forwarder"),
    ("PATCH", "/dns/forwarders/{id}", "update_dns_forwarder"),
    ("DELETE", "/dns/forwarders/{id}", "delete_dns_forwarder"),
    ("GET", "/dns/acls", "list_dns_acls"),
    ("POST", "/dns/acls", "create_dns_acl"),
    ("GET", "/dns/acls/{id}", "get_dns_acl"),
    ("PATCH", "/dns/acls/{id}", "update_dns_acl"),
    ("DELETE", "/dns/acls/{id}", "delete_dns_acl"),
    ("GET", "/dns/keys", "list_dns_keys"),
    ("POST", "/dns/keys", "create_dns_key"),
    ("GET", "/dns/keys/{key}", "get_dns_key"),
    ("DELETE", "/dns/keys/{key}", "delete_dns_key"),
    ("GET", "/dns/lists", "list_dns_lists"),
    ("POST", "/dns/lists", "create_dns_list"),
    ("GET", "/dns/lists/{id}", "get_dns_list"),
    ("PATCH", "/dns/lists/{id}", "update_dns_list"),
    ("DELETE", "/dns/lists/{id}", "delete_dns_list"),
    ("POST", "/dns/lists/{id}/fetch", "fetch_dns_list"),
    ("PUT", "/dns/lists/{id}/file", "upload_dns_list"),
    ("GET", "/nodes/{id}/dns", "get_node_dns_status"),
    (
        "POST",
        "/nodes/{id}/dns/cache/flush",
        "flush_node_dns_cache",
    ),
    // cache-browse: the listing of a node's cache.
    ("GET", "/nodes/{id}/dns/cache", "list_node_dns_cache"),
    ("GET", "/nodes/{id}/dns/log", "read_node_dns_log"),
    ("POST", "/nodes/{id}/dns/log/stop", "stop_node_dns_log"),
    ("POST", "/nodes/{id}/dns/log/start", "start_node_dns_log"),
    // dns-visibility: the blocking view.
    ("GET", "/dns/blocking/stats", "get_dns_blocking_stats"),
    ("POST", "/dns/blocking/pause", "pause_dns_blocking"),
    ("DELETE", "/dns/blocking/pause", "resume_dns_blocking"),
    ("POST", "/dns/blocking/allow", "allow_dns_name"),
    // WP10.0: the recursive resolver.
    ("GET", "/dns/trust-anchors", "list_dns_trust_anchors"),
    ("POST", "/dns/trust-anchors", "add_dns_trust_anchor"),
    ("GET", "/dns/trust-anchors/{zone}", "get_dns_trust_anchor"),
    (
        "DELETE",
        "/dns/trust-anchors/{zone}",
        "remove_dns_trust_anchor",
    ),
    (
        "POST",
        "/dns/trust-anchors/{zone}/refresh",
        "refresh_dns_trust_anchor",
    ),
    ("GET", "/dns/ntas", "list_dns_ntas"),
    ("POST", "/dns/ntas", "create_dns_nta"),
    ("DELETE", "/dns/ntas/{id}", "delete_dns_nta"),
    ("GET", "/nodes/{id}/dns/recursion", "get_node_dns_recursion"),
    (
        "POST",
        "/nodes/{id}/dns/recursion/prime",
        "prime_node_dns_recursion",
    ),
    ("GET", "/nodes/{id}/dns/infra", "list_node_dns_infra"),
    (
        "POST",
        "/nodes/{id}/dns/infra/flush",
        "flush_node_dns_infra",
    ),
    // WP10.0: end.
    // dhcp (WP7.0 contracts; the DHCP module)
    ("GET", "/dhcp/settings", "get_dhcp_settings"),
    ("PUT", "/dhcp/settings", "update_dhcp_settings"),
    ("GET", "/dhcp/scopes", "list_dhcp_scopes"),
    ("POST", "/dhcp/scopes", "create_dhcp_scope"),
    ("GET", "/dhcp/scopes/{prefix}", "get_dhcp_scope"),
    ("PATCH", "/dhcp/scopes/{prefix}", "update_dhcp_scope"),
    ("DELETE", "/dhcp/scopes/{prefix}", "delete_dhcp_scope"),
    (
        "GET",
        "/dhcp/scopes/{prefix}/utilization",
        "get_dhcp_scope_utilization",
    ),
    (
        "GET",
        "/dhcp/scopes/{prefix}/effective-options",
        "get_dhcp_effective_options",
    ),
    (
        "GET",
        "/dhcp/scopes/{prefix}/exclusions",
        "list_dhcp_exclusions",
    ),
    (
        "POST",
        "/dhcp/scopes/{prefix}/exclusions",
        "create_dhcp_exclusion",
    ),
    (
        "DELETE",
        "/dhcp/scopes/{prefix}/exclusions/{id}",
        "delete_dhcp_exclusion",
    ),
    ("GET", "/dhcp/shared-networks", "list_dhcp_shared_networks"),
    (
        "POST",
        "/dhcp/shared-networks",
        "create_dhcp_shared_network",
    ),
    (
        "GET",
        "/dhcp/shared-networks/{id}",
        "get_dhcp_shared_network",
    ),
    (
        "PATCH",
        "/dhcp/shared-networks/{id}",
        "update_dhcp_shared_network",
    ),
    (
        "DELETE",
        "/dhcp/shared-networks/{id}",
        "delete_dhcp_shared_network",
    ),
    ("GET", "/dhcp/pools", "list_dhcp_pools"),
    ("GET", "/dhcp/pools/{range}", "get_dhcp_pool"),
    ("PUT", "/dhcp/pools/{range}", "set_dhcp_pool"),
    ("DELETE", "/dhcp/pools/{range}", "delete_dhcp_pool"),
    ("GET", "/dhcp/option-catalog", "list_dhcp_option_catalog"),
    ("GET", "/dhcp/option-defs", "list_dhcp_option_defs"),
    ("POST", "/dhcp/option-defs", "create_dhcp_option_def"),
    ("GET", "/dhcp/option-defs/{id}", "get_dhcp_option_def"),
    ("PATCH", "/dhcp/option-defs/{id}", "update_dhcp_option_def"),
    ("DELETE", "/dhcp/option-defs/{id}", "delete_dhcp_option_def"),
    ("GET", "/dhcp/option-sets", "list_dhcp_option_sets"),
    ("GET", "/dhcp/option-sets/{owner}", "get_dhcp_option_set"),
    ("PUT", "/dhcp/option-sets/{owner}", "set_dhcp_option_set"),
    (
        "DELETE",
        "/dhcp/option-sets/{owner}",
        "delete_dhcp_option_set",
    ),
    ("GET", "/dhcp/classes", "list_dhcp_classes"),
    ("POST", "/dhcp/classes", "create_dhcp_class"),
    ("GET", "/dhcp/classes/{id}", "get_dhcp_class"),
    ("PATCH", "/dhcp/classes/{id}", "update_dhcp_class"),
    ("DELETE", "/dhcp/classes/{id}", "delete_dhcp_class"),
    ("GET", "/dhcp/policies", "list_dhcp_policies"),
    ("POST", "/dhcp/policies", "create_dhcp_policy"),
    ("GET", "/dhcp/policies/{id}", "get_dhcp_policy"),
    ("PATCH", "/dhcp/policies/{id}", "update_dhcp_policy"),
    ("DELETE", "/dhcp/policies/{id}", "delete_dhcp_policy"),
    ("GET", "/dhcp/filters", "list_dhcp_filters"),
    ("POST", "/dhcp/filters", "create_dhcp_filter"),
    ("GET", "/dhcp/filters/{id}", "get_dhcp_filter"),
    ("PATCH", "/dhcp/filters/{id}", "update_dhcp_filter"),
    ("DELETE", "/dhcp/filters/{id}", "delete_dhcp_filter"),
    ("GET", "/dhcp/reservations", "list_dhcp_reservations"),
    (
        "GET",
        "/dhcp/reservations/{interface}",
        "get_dhcp_reservation",
    ),
    ("GET", "/dhcp/leases", "list_dhcp_leases"),
    ("GET", "/dhcp/leases/{addr}", "get_dhcp_lease"),
    ("POST", "/dhcp/leases/{addr}/release", "release_dhcp_lease"),
    ("GET", "/dhcp/history", "list_dhcp_history"),
    ("GET", "/dhcp/export", "export_dhcp"),
    ("GET", "/nodes/{id}/dhcp", "get_node_dhcp_status"),
    ("GET", "/nodes/{id}/dhcp/leases", "list_node_dhcp_leases"),
    (
        "POST",
        "/nodes/{id}/dhcp/leases/{addr}/release",
        "release_node_dhcp_lease",
    ),
    ("GET", "/nodes/{id}/dhcp/history", "read_node_dhcp_history"),
    // WP14.0: the mirrored sources and the takeovers of their scopes (stubs).
    (
        "PUT",
        "/migrate/mirrors/{id}/snapshot",
        "push_mirror_snapshot",
    ),
    ("GET", "/migrate/mirrors", "list_mirrors"),
    ("POST", "/migrate/mirrors", "create_mirror"),
    ("GET", "/migrate/mirrors/{id}", "get_mirror"),
    ("PATCH", "/migrate/mirrors/{id}", "update_mirror"),
    ("DELETE", "/migrate/mirrors/{id}", "delete_mirror"),
    (
        "POST",
        "/migrate/mirrors/{id}/delete",
        "delete_mirror_overriding",
    ),
    (
        "POST",
        "/migrate/mirrors/{id}/token",
        "replace_mirror_token",
    ),
    (
        "GET",
        "/migrate/mirrors/{id}/snapshot",
        "get_mirror_snapshot",
    ),
    ("GET", "/migrate/mirrors/{id}/losses", "list_mirror_losses"),
    (
        "POST",
        "/migrate/mirrors/{id}/losses/ack",
        "ack_mirror_losses",
    ),
    (
        "GET",
        "/migrate/mirrors/{id}/scopes/{cidr}/diff",
        "get_mirror_scope_diff",
    ),
    (
        "POST",
        "/migrate/mirrors/{id}/scopes/{cidr}/prepare",
        "prepare_mirror_scope",
    ),
    ("GET", "/migrate/takeovers", "list_takeovers"),
    ("GET", "/migrate/takeovers/{id}", "get_takeover"),
    (
        "GET",
        "/migrate/takeovers/{id}/leases",
        "list_takeover_leases",
    ),
    ("POST", "/migrate/takeovers/{id}/revert", "revert_takeover"),
    ("GET", "/migrate/runs/{id}", "get_run"),
    ("GET", "/migrate/runs/{id}/skipped", "list_run_skipped"),
    ("POST", "/migrate/runs/{id}/takeover", "start_run_takeover"),
    ("POST", "/migrate/runs/{id}/notice", "notice_run_window"),
    ("POST", "/migrate/runs/{id}/silence", "silence_run_window"),
    ("POST", "/migrate/runs/{id}/close", "close_run"),
    ("POST", "/migrate/runs/{id}/window", "start_run_window"),
    (
        "DELETE",
        "/migrate/runs/{id}/scopes/{cidr}",
        "remove_run_scope",
    ),
    ("GET", "/ipam/reconcile", "get_ipam_reconcile"),
    // WP13.0: the Kerberos account, the owners, the sign-in providers, the directory sign-in
    // flows and the directory mappings.
    ("GET", "/dns/kerberos", "get_dns_kerberos"),
    ("DELETE", "/dns/kerberos", "delete_dns_kerberos"),
    ("POST", "/dns/kerberos/adopt", "adopt_dns_kerberos"),
    ("POST", "/dns/kerberos/import", "import_dns_kerberos"),
    ("POST", "/dns/kerberos/check", "check_dns_kerberos"),
    ("POST", "/dns/kerberos/rotate", "rotate_dns_kerberos"),
    ("GET", "/dns/zones/{id}/owners", "list_dns_zone_owners"),
    // WP13.4: the owner view.
    (
        "PUT",
        "/dns/zones/{id}/owners/{name}",
        "assign_dns_zone_owner",
    ),
    (
        "DELETE",
        "/dns/zones/{id}/owners/{name}",
        "release_dns_zone_owner",
    ),
    ("GET", "/auth/providers", "list_auth_providers"),
    ("POST", "/auth/providers", "create_auth_provider"),
    (
        "GET",
        "/auth/providers/public",
        "list_public_auth_providers",
    ),
    ("POST", "/auth/providers/ldap/chain", "fetch_ldap_chain"),
    ("GET", "/auth/providers/{id}", "get_auth_provider"),
    ("PATCH", "/auth/providers/{id}", "update_auth_provider"),
    ("DELETE", "/auth/providers/{id}", "delete_auth_provider"),
    ("POST", "/auth/providers/{id}/test", "test_auth_provider"),
    ("GET", "/auth/oidc/{id}/start", "start_oidc_login"),
    ("GET", "/auth/oidc/{id}/callback", "finish_oidc_login"),
    ("GET", "/auth/negotiate", "negotiate_login"),
    (
        "GET",
        "/access/directory-mappings",
        "list_directory_mappings",
    ),
    (
        "POST",
        "/access/directory-mappings",
        "create_directory_mapping",
    ),
    (
        "DELETE",
        "/access/directory-mappings/{id}",
        "delete_directory_mapping",
    ),
];

/// The only endpoint that is not a stub.
const OPENAPI_PATH: &str = "/openapi.json";

/// Replaces the path parameters of a template with sample values.
fn concrete(template: &str) -> String {
    template
        .replace("{id}", ID)
        .replace("{key}", "owner")
        .replace("{seq}", "1")
        .replace("{index}", "0")
        .replace("{token}", ID)
        .replace("{role}", "viewer")
        .replace("{subject}", "00-00-5E-00-53-01")
        // WP7.0: the DHCP path parameters.
        .replace("{prefix}", ID)
        .replace("{range}", ID)
        .replace("{interface}", ID)
        .replace("{owner}", "server")
        .replace("{addr}", "192.0.2.50")
        // WP10.0: the zone of a trust anchor.
        .replace("{zone}", "example.test")
        // WP14.0: the scope of a mirrored source, its slash percent-encoded.
        .replace("{cidr}", "192.0.2.0%2F24")
}

fn request(method: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("request")
}

async fn body_json(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("JSON body")
}

fn content_type(response: &Response) -> &str {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("content-type header")
        .to_str()
        .expect("content-type is text")
}

/// Every operation of a path item with its upper-case method.
fn operations(item: &PathItem) -> Vec<(&'static str, &Operation)> {
    [
        ("GET", &item.get),
        ("PUT", &item.put),
        ("POST", &item.post),
        ("DELETE", &item.delete),
        ("OPTIONS", &item.options),
        ("HEAD", &item.head),
        ("PATCH", &item.patch),
        ("TRACE", &item.trace),
        ("QUERY", &item.query),
    ]
    .into_iter()
    .filter_map(|(method, operation)| operation.as_ref().map(|operation| (method, operation)))
    .collect()
}

/// The `{name}` segments of a path template.
fn template_params(template: &str) -> BTreeSet<&str> {
    template
        .split('/')
        .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
        .collect()
}

#[tokio::test]
async fn every_endpoint_answers_with_the_expected_status() {
    let router = tenko_api::router();
    for &(method, template, _) in ENDPOINTS {
        let uri = format!("{API_BASE}{}", concrete(template));
        let response = router
            .clone()
            .oneshot(request(method, &uri))
            .await
            .expect("response");
        let label = format!("{method} {uri}");

        if template == OPENAPI_PATH {
            assert_eq!(response.status(), StatusCode::OK, "{label}");
            assert_eq!(content_type(&response), "application/json", "{label}");
            let document = body_json(response).await;
            assert_eq!(document["info"]["title"], "Tenko DDI API", "{label}");
            continue;
        }

        // Every endpoint of the table is routed. An implemented endpoint answers with its own
        // status (the area's tests cover it); a stub answers 501 with the stub body. Without
        // the server's fallbacks an unrouted request gets axum's bare 404 or 405, while an
        // implemented endpoint answers a missing object with a problem document.
        let status = response.status();
        let problem = response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| value == PROBLEM_JSON);
        assert!(
            problem
                || (status != StatusCode::NOT_FOUND && status != StatusCode::METHOD_NOT_ALLOWED),
            "{label}: not routed ({status})"
        );
        if status != StatusCode::NOT_IMPLEMENTED {
            continue;
        }
        assert_eq!(content_type(&response), PROBLEM_JSON, "{label}");
        let body = body_json(response).await;
        assert_eq!(body["type"], "about:blank", "{label}");
        assert_eq!(body["status"], 501, "{label}");
        assert_eq!(body["code"], "sys.not_implemented", "{label}");
        assert_eq!(body["title"], "Not Implemented", "{label}");
        assert_eq!(body["params"]["method"], method, "{label}");
        // The stub names the endpoint (the path template), not the concrete URL.
        assert_eq!(
            body["params"]["path"],
            format!("{API_BASE}{template}"),
            "{label}"
        );
    }
}

#[test]
fn the_document_contains_exactly_the_table() {
    let document = tenko_api::openapi();

    let mut documented: BTreeMap<(String, String), &Operation> = BTreeMap::new();
    for (path, item) in &document.paths.paths {
        assert!(item.additional_operations.is_empty(), "{path}");
        for (method, operation) in operations(item) {
            let key = (method.to_owned(), path.clone());
            assert!(documented.insert(key, operation).is_none());
        }
    }

    let expected: BTreeSet<(String, String)> = ENDPOINTS
        .iter()
        .map(|&(method, template, _)| (method.to_owned(), format!("{API_BASE}{template}")))
        .collect();
    assert_eq!(
        expected.len(),
        ENDPOINTS.len(),
        "the table lists an endpoint twice"
    );
    let documented_keys: BTreeSet<(String, String)> = documented.keys().cloned().collect();

    let missing: Vec<_> = expected.difference(&documented_keys).collect();
    let extra: Vec<_> = documented_keys.difference(&expected).collect();
    assert!(missing.is_empty(), "not in the document: {missing:?}");
    assert!(extra.is_empty(), "not in the table: {extra:?}");

    // Operation ids are unique and agree with the table.
    let mut ids = BTreeSet::new();
    for &(method, template, operation_id) in ENDPOINTS {
        let key = (method.to_owned(), format!("{API_BASE}{template}"));
        let operation = documented[&key];
        assert_eq!(
            operation.operation_id.as_deref(),
            Some(operation_id),
            "{method} {template}"
        );
        assert!(
            ids.insert(operation_id),
            "duplicate operation id {operation_id}"
        );
    }
}

#[test]
fn every_path_parameter_is_declared() {
    let document = tenko_api::openapi();
    for (path, item) in &document.paths.paths {
        for (method, operation) in operations(item) {
            let declared: BTreeSet<&str> = operation
                .parameters
                .iter()
                .flatten()
                .filter_map(|parameter| match parameter {
                    RefOr::T(parameter) if parameter.parameter_in == ParameterIn::Path => {
                        Some(parameter.name.as_str())
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                declared,
                template_params(path),
                "path parameters of {method} {path}"
            );
        }
    }
}

#[test]
fn operations_have_a_declared_tag_and_a_summary() {
    let document = tenko_api::openapi();
    let tags: BTreeSet<&str> = document
        .tags
        .iter()
        .flatten()
        .map(|tag| tag.name.as_str())
        .collect();
    // 22 areas of Slices 1 and 2, nine Slice 3 areas (metrics split from system; cluster,
    // kek, scans, audit_export, backup and queue with their operations; two that start
    // empty: access, i18n), reconciler and guardrails (WP3.12a).
    // dns (WP4.0).
    // dhcp (WP7.0).
    // findings (U1).
    // migrate (WP14.0).
    assert_eq!(tags.len(), 37, "one tag per area");
    for (path, item) in &document.paths.paths {
        for (method, operation) in operations(item) {
            let operation_tags = operation.tags.as_deref().unwrap_or_default();
            assert_eq!(operation_tags.len(), 1, "{method} {path}");
            assert!(tags.contains(operation_tags[0].as_str()), "{method} {path}");
            assert!(
                operation
                    .summary
                    .as_deref()
                    .is_some_and(|summary| !summary.is_empty()),
                "{method} {path}"
            );
        }
    }
}

/// Issue 152, row A1: what the findings routes answer while they cannot answer the findings.
#[test]
fn the_findings_operations_name_each_code_of_an_unread_index() {
    let document = tenko_api::openapi();
    let unread = [
        "findings.unavailable",
        "sys.not_ready",
        "sys.store.shutting_down",
        "sys.store.stopped",
    ];
    let failed = ["sys.store.storage", "sys.internal"];
    let mut missing = Vec::new();
    for (template, one_record) in [
        ("/findings", None),
        ("/findings/counts", None),
        ("/findings/{id}", Some("sys.store.codec")),
    ] {
        let item = &document.paths.paths[&format!("{API_BASE}{template}")];
        let operation = item.get.as_ref().expect("a GET operation");
        let wanted = unread
            .map(|code| ("503", code))
            .into_iter()
            .chain(failed.map(|code| ("500", code)))
            .chain(one_record.map(|code| ("500", code)));
        for (status, code) in wanted {
            let named = match operation.responses.responses.get(status) {
                Some(RefOr::T(response)) => response.description.contains(code),
                _ => false,
            };
            if !named {
                missing.push(format!("{template} {status} {code}"));
            }
        }
    }
    assert!(missing.is_empty(), "not in the document: {missing:#?}");
}

#[test]
fn the_document_has_security_schemes_and_the_problem_schema() {
    let document = tenko_api::openapi();
    let components = document.components.as_ref().expect("components");
    assert!(components.security_schemes.contains_key("session"));
    assert!(components.security_schemes.contains_key("token"));
    assert!(components.schemas.contains_key("ProblemDetails"));
    assert!(components.schemas.contains_key("FieldError"));
    assert_eq!(document.info.title, "Tenko DDI API");
    assert_eq!(document.info.version, tenko_api::version());
}

#[tokio::test]
async fn an_invalid_idempotency_key_is_a_bad_request() {
    let request = Request::builder()
        .method("POST")
        .uri(format!("{API_BASE}/prefixes"))
        .header("Idempotency-Key", "has a space")
        .body(Body::empty())
        .expect("request");
    let response = tenko_api::router()
        .oneshot(request)
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(content_type(&response), PROBLEM_JSON);
    let body = body_json(response).await;
    assert_eq!(body["code"], "sys.invalid_value");
    assert_eq!(body["status"], 400);
    assert_eq!(body["params"]["kind"], "idempotency key");
}

#[tokio::test]
async fn a_valid_idempotency_key_reaches_the_handler() {
    let request = Request::builder()
        .method("POST")
        .uri(format!("{API_BASE}/prefixes"))
        .header("Idempotency-Key", "import-a1b2c3")
        .body(Body::empty())
        .expect("request");
    let response = tenko_api::router()
        .oneshot(request)
        .await
        .expect("response");
    // The key passes the extractor; what the handler answers (a stub's 501, or 503 while
    // the area's service is not wired into the bare router) is the area's business.
    assert_ne!(response.status(), StatusCode::BAD_REQUEST);
    if content_type(&response) == PROBLEM_JSON {
        let body = body_json(response).await;
        assert_ne!(body["code"], "sys.invalid_value");
    }
}

#[tokio::test]
async fn an_unknown_path_has_no_route() {
    for uri in [format!("{API_BASE}/nope"), "/setup".to_owned()] {
        let response = tenko_api::router()
            .oneshot(request("GET", &uri))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        assert_ne!(response.status(), StatusCode::NOT_IMPLEMENTED, "{uri}");
    }
}

#[tokio::test]
async fn the_served_document_is_the_dumped_document() {
    let json = tenko_api::openapi_json();
    assert!(json.ends_with('\n'));
    let dumped: Value = serde_json::from_str(&json).expect("openapi_json is JSON");

    let response = tenko_api::router()
        .oneshot(request("GET", &format!("{API_BASE}{OPENAPI_PATH}")))
        .await
        .expect("response");
    assert_eq!(body_json(response).await, dumped);
}
