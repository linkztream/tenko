//! The DNS model (Phase 2 plan, sections 2 and 3): zones, RRsets, views, forwarders, ACLs,
//! keys and block lists as rows of the replicated store, with their validation, the store
//! tables of the `dns` namespace, the authorization scopes, the error codes and the audit
//! actions.
//!
//! These are plain data and rules. The zone service (WP4.2) writes them through the store;
//! the engine (`tenko-dns`) builds its index from them and never writes (plan section 2.4).
//!
//! | Item | Contents |
//! |---|---|
//! | [`name`] | [`DnsName`], [`ScopeName`], [`Rtype`] |
//! | [`rdata`] | [`Rdata`] (wire form) and [`RecordData`] (typed view), TXT splitting (DNS-24) |
//! | [`rrset`] | [`RrSet`], [`RrSetKey`] and the RRset rules |
//! | this module | [`Zone`] and its policies, [`View`], [`ForwardRule`], [`Acl`], [`KeyMeta`], [`DnssecKeyMeta`], [`BlockList`], [`ListVersion`], [`JournalEntry`], [`SignState`] |
//! | [`tables`] | the tables of section 3.2 and the tables of the `dns` node role |
//! | [`codes`] | the `dns.*` error codes, [`DnsError`] |
//! | [`audit`] | the `dns.*` audit actions |
//! | [`DnsScope`] | the scopes `dns.read`, `dns.write` and `dns.keys` |
//! | [`recursion`] | the recursive resolver's model: [`TrustAnchor`], [`NegativeTrustAnchor`], [`ResolutionMode`], [`RuleMode`], [`SecurityState`], [`ExtendedError`] (WP10.0) |
//! | [`identity`] | the identity of a secure update: [`Realm`], [`PrincipalName`], [`Sid`], [`KerberosUpdate`], [`NameOwner`], [`KrbAccount`] (WP13.0) |
//! | [`findings`] | the health findings of the recursive resolver and of the Kerberos account |

use std::{fmt, net::IpAddr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    Coded, CodedError,
    error::FieldError,
    id::{JobId, PrefixId, Revision, TenantId, VrfId},
    ipam::Stamp,
    object::{ObjectKind, ObjectRef},
    secret::SecretRef,
    serde_util::HexBytes,
    timestamp::Timestamp,
};

pub mod name;
pub mod rdata;
pub mod rrset;
// WP10.0: the recursive resolver's model (recursion plan section 3.1).
pub mod recursion;
// WP10.0: end.
// WP13.0: the identity of a secure update (identity plan section 4.1).
pub mod identity;
// WP13.0: end.

pub use name::{DnsName, Rtype, ScopeName, is_host_label};
pub use rdata::{Rdata, RecordData, SvcParam, TextBytes, split_txt};
pub use rrset::{MAX_TTL, RrSet, RrSetKey, check_apex, check_node};
// WP10.0: the recursive resolver's model.
pub use recursion::{
    AnchorData, AnchorKey, AnchorSource, AnchorState, ClientFlags, ExtendedError,
    NegativeTrustAnchor, NtaId, Rendering, ResolutionMode, RuleMode, SecurityState, TrustAnchor,
};
// WP10.0: end.
// WP13.0: the identity of a secure update.
pub use identity::{
    EncryptionType, KerberosUpdate, KeyVersionMeta, KeyVersionState, KrbAccount, KrbFinding,
    NameOwner, NameOwnerKey, OwnerSource, Ownership, PrincipalName, Realm, Sid,
};
// WP13.0: end.

crate::id_type! {
    /// Identifier of a zone.
    ZoneId,
    /// Identifier of a view (DNS-20).
    ViewId,
    /// Identifier of a forwarding rule (DNS-02).
    ForwardRuleId,
    /// Identifier of a DNS access list.
    AclId,
    /// Identifier of a TSIG or DNSSEC key's metadata.
    DnsKeyId,
    /// Identifier of a block list (DNS-15).
    BlockListId,
}

macro_rules! dns_object_refs {
    ($($id:ident => $kind:ident),+ $(,)?) => {$(
        impl From<$id> for ObjectRef {
            fn from(id: $id) -> Self {
                ObjectRef::new(ObjectKind::$kind, id.0)
            }
        }
    )+};
}

dns_object_refs! {
    ZoneId => Zone,
    ViewId => DnsView,
    ForwardRuleId => DnsForwarder,
    AclId => DnsAcl,
    DnsKeyId => DnsKey,
    BlockListId => DnsList,
}

/// The name of a TSIG key (RFC 8945): a DNS name.
pub type KeyName = DnsName;

/// The secret purpose of TSIG keys in the vault (node sync, `Config.Secrets`).
pub const TSIG_PURPOSE: &str = "tsig";

/// The secret purpose of DNSSEC private keys in the vault; nodes receive public parts
/// only (plan section 3.2).
pub const DNSSEC_PURPOSE: &str = "dnssec";

// WP13.0: the keys of the Kerberos account.
/// The secret purpose of the Kerberos account's keys in the vault (identity plan section
/// 3.2, ADR 0026 point 5): one system secret per account, never revealed, read by the
/// `dns` role through the watcher that loads TSIG keys. Declared by the node-sync purposes
/// (`PURPOSES` of `tenko-cluster`, WP13.3).
pub const KRB_PURPOSE: &str = "krb";
// WP13.0: end.

/// The SSE topic of the DNS module.
pub const TOPIC: &str = "dns";

/// The kinds of the DNS model as objects of authorization and audit.
pub const OBJECT_KINDS: [ObjectKind; 6] = [
    ObjectKind::Zone,
    ObjectKind::DnsView,
    ObjectKind::DnsForwarder,
    ObjectKind::DnsAcl,
    ObjectKind::DnsKey,
    ObjectKind::DnsList,
];

// ---------------------------------------------------------------------------------------
// Errors

/// Stable error codes of the `dns` namespace (API-08). Stable once merged.
pub mod codes {
    /// The zone does not exist (404). Params: `id`.
    pub const ZONE_NOT_FOUND: &str = "dns.zone.not_found";
    /// A zone of this name exists already in the scope (409). Params: `name`.
    pub const ZONE_EXISTS: &str = "dns.zone.exists";
    /// The zone settings are invalid (400). Params: `field`, `reason`.
    pub const ZONE_INVALID: &str = "dns.zone.invalid";
    /// A record or RRset breaks a rule of its type (400). Params: `name`, `type`, `reason`.
    pub const RECORD_INVALID: &str = "dns.record.invalid";
    /// RRsets of one owner name conflict (409): a CNAME beside other data, data beside a
    /// delegation, a type twice. Params: `name`, `type`, `reason`.
    pub const RECORD_CONFLICT: &str = "dns.record.conflict";
    /// The writer may not replace the RRset of another origin (409, plan section 2.5).
    /// Params: `name`, `type`, `origin`.
    pub const RECORD_ORIGIN: &str = "dns.record.origin";
    /// An RRset does not stand at the revision that its change expects (409): it was
    /// changed, made or deleted since the caller read it. Params: `scope`, `name`, `type`.
    pub const RECORD_CHANGED: &str = "dns.record.changed";
    /// A zone file does not parse or holds what the import refuses (422). Params: `line`,
    /// `reason`.
    pub const ZONE_FILE_INVALID: &str = "dns.zonefile.invalid";
    /// The view does not exist (404). Params: `id`.
    pub const VIEW_NOT_FOUND: &str = "dns.view.not_found";
    /// The view settings are invalid (400). Params: `field`, `reason`.
    pub const VIEW_INVALID: &str = "dns.view.invalid";
    /// The forwarding rule does not exist (404). Params: `id`.
    pub const FORWARDER_NOT_FOUND: &str = "dns.forwarder.not_found";
    /// The forwarding rule is invalid (400). Params: `field`, `reason`.
    pub const FORWARDER_INVALID: &str = "dns.forwarder.invalid";
    /// The access list does not exist (404). Params: `id`.
    pub const ACL_NOT_FOUND: &str = "dns.acl.not_found";
    /// The access list is still named by a zone or view (409). Params: `id`, `by`.
    pub const ACL_IN_USE: &str = "dns.acl.in_use";
    /// The key does not exist (404). Params: `name`.
    pub const KEY_NOT_FOUND: &str = "dns.key.not_found";
    /// A key of this name exists already (409). Params: `name`.
    pub const KEY_EXISTS: &str = "dns.key.exists";
    /// The block list does not exist (404). Params: `id`.
    pub const LIST_NOT_FOUND: &str = "dns.list.not_found";
    /// The block list settings are invalid (400). Params: `field`, `reason`.
    pub const LIST_INVALID: &str = "dns.list.invalid";
    /// A dynamic update was refused (403): no or a wrong TSIG key, outside the ACL, or a
    /// prerequisite failed. Params: `zone`, `reason`.
    pub const UPDATE_REFUSED: &str = "dns.update.refused";
    /// A dynamic update was refused because it would change a protected name (a well-known
    /// service name, or one the zone lists: `UpdatePolicy::protects`) that has no owner, and its signer is not privileged (403). The
    /// code of the audit record `dns.update.refuse`. Params: `zone`, `reason`.
    pub const UPDATE_SERVICE_NAME: &str = "dns.update.service_name";
    /// A dynamic update was refused because it would add a record of a type or a size that a
    /// server copying the zone without a TSIG key may not take, and its signer is not privileged
    /// (403). The code of the audit record `dns.update.refuse`. Params: `zone`, `reason`.
    pub const UPDATE_RECORD_TYPE: &str = "dns.update.record_type";
    /// A zone transfer was refused (403): outside the transfer ACL or without the required
    /// TSIG key. Params: `zone`, `reason`.
    pub const TRANSFER_REFUSED: &str = "dns.transfer.refused";
    /// The node does not run the `dns` role (409). Params: `node`.
    pub const NODE_NOT_DNS: &str = "dns.node.not_dns";
    /// The DNS module is switched off in this installation (409, OPS-25).
    pub const MODULE_DISABLED: &str = "dns.module.disabled";
    // WP6.4: the view codes the view service adds.
    /// The view, its zone scope or the zone is still named (409): a view named by a
    /// forwarding rule, a zone scope or a zone named by a view. Params: `id`, `by`.
    pub const VIEW_IN_USE: &str = "dns.view.in_use";

    // WP6.1: the codes of zone transfers.
    /// The zone's records come from a zone transfer and are read-only (409): a secondary
    /// zone, or the generated members of a catalog zone. Params: `zone`.
    pub const ZONE_SECONDARY: &str = "dns.zone.secondary";
    /// A zone transfer in failed: no answer, a refusal, a malformed or incomplete answer;
    /// the last error of a primary in the transfer status. Params: `zone`, `server`,
    /// `reason`.
    pub const TRANSFER_FAILED: &str = "dns.transfer.failed";
    /// The answer of a primary failed TSIG verification (BADKEY, BADSIG, BADTIME or an
    /// unsigned message). Params: `zone`, `server`, `reason`.
    pub const TRANSFER_TSIG: &str = "dns.transfer.tsig";

    // WP6.3: DNSSEC.
    /// The zone is not signed online, so its keys cannot roll (409). Params: `zone`,
    /// `mode`.
    pub const DNSSEC_NOT_ONLINE: &str = "dns.dnssec.not_online";
    /// A key rollover of the zone runs already (409). Params: `zone`, `job`.
    pub const DNSSEC_ROLLOVER_RUNNING: &str = "dns.dnssec.rollover_running";
    /// The zone could not be signed: a key is missing from the vault or does not load
    /// (500). Params: `zone`, `reason`.
    pub const DNSSEC_SIGNING_FAILED: &str = "dns.dnssec.signing_failed";

    // Backlog: the tenant's default zone.
    /// The default zone of a tenant is not one it may have (409): the zone does not
    /// exist, is not a primary zone, is a reverse zone, or belongs to another tenant.
    /// Params: `zone`, `reason` (`missing`, `not_primary`, `reverse`, `other_tenant`).
    pub const DEFAULT_ZONE_INVALID: &str = "dns.default_zone.invalid";
    // dns-visibility: the blocking view.
    /// The node's query log is off, so the blocking view has nothing to count (409).
    /// Params: `node`.
    pub const BLOCKING_LOG_OFF: &str = "dns.blocking.log_off";
    // WP14.0: the flip and the release of a zone (Windows takeover plan sections 2.6 and
    // 3.2, ADR 0034).
    /// A flip to primary was asked of a zone that is not a secondary zone (409). Params:
    /// `zone`, `kind`.
    pub const ZONE_FLIP_NOT_SECONDARY: &str = "dns.zone.flip.not_secondary";
    /// A flip to secondary or a release was asked of a zone that is not a primary zone
    /// (409). Params: `zone`, `kind`.
    pub const ZONE_FLIP_NOT_PRIMARY: &str = "dns.zone.flip.not_primary";
    /// A flip or a release was asked of a catalog zone, which keeps its own rule (409).
    /// Params: `zone`.
    pub const ZONE_FLIP_CATALOG: &str = "dns.zone.flip.catalog";
    /// The names to make static are not the ones the request approved, or an earlier request
    /// used its idempotency key; nothing was written (409). Params: `id`, `digest` (of the
    /// list as it is now).
    pub const ZONE_MAKE_STATIC_CHANGED: &str = "dns.zone.make_static.changed";

    // WP10.0: the recursive resolver (recursion plan section 3.4).
    /// The trust anchor of the zone does not exist (404). Params: `zone`.
    pub const TRUST_ANCHOR_NOT_FOUND: &str = "dns.trust_anchor.not_found";
    /// A trust anchor is invalid (400): a key that does not parse, a key twice, too many
    /// keys. Params: `field`, `reason`.
    pub const TRUST_ANCHOR_INVALID: &str = "dns.trust_anchor.invalid";
    /// The root's trust anchor may not be removed or replaced outside the Lab profile
    /// (409). Params: `zone`.
    pub const TRUST_ANCHOR_ROOT_PROTECTED: &str = "dns.trust_anchor.root_protected";
    /// The negative trust anchor does not exist (404). Params: `id`.
    pub const NTA_NOT_FOUND: &str = "dns.nta.not_found";
    /// A negative trust anchor is invalid (400): the root, no expiry under Hardened, more
    /// than seven days, no reason. Params: `field`, `reason`.
    pub const NTA_INVALID: &str = "dns.nta.invalid";
    /// The node's recursive resolver is off, so the node command has nothing to act on
    /// (409). Params: `node`.
    pub const RECURSION_DISABLED: &str = "dns.recursion.disabled";
    // WP10.0: end.

    // WP13.0: the Kerberos account and GSS-TSIG (identity plan sections 3.10 and 4.3).
    /// No Kerberos account is set up for the realm, or none at all (404). Params: `realm`.
    pub const KRB_ACCOUNT_NOT_FOUND: &str = "dns.krb.account.not_found";
    /// An account exists already for the realm (409): delete it before adopting or
    /// importing another. Params: `realm`.
    pub const KRB_ACCOUNT_EXISTS: &str = "dns.krb.account.exists";
    /// The account settings are invalid (400). Params: `field`, `reason`.
    pub const KRB_ACCOUNT_INVALID: &str = "dns.krb.account.invalid";
    /// The account was imported from a keytab, so Tenko does not own its password and
    /// cannot rotate it (409). Params: `realm`.
    pub const KRB_ACCOUNT_NOT_OWNED: &str = "dns.krb.account.not_owned";
    /// A keytab does not parse, holds no AES entry for the principal, or holds only
    /// entries Tenko refuses (RC4, DES) (422). Params: `reason`.
    pub const KRB_KEYTAB_INVALID: &str = "dns.krb.keytab.invalid";
    /// No KDC of the realm answered (503). Params: `realm`, `reason`.
    pub const KRB_KDC_UNREACHABLE: &str = "dns.krb.kdc.unreachable";
    /// The KDC refused the one-time password or the password change (422). Params:
    /// `realm`, `reason`.
    pub const KRB_PASSWORD_REFUSED: &str = "dns.krb.password.refused";
    /// A TKEY negotiation was refused: no Kerberos mechanism offered, a token that does
    /// not verify, a skewed clock, an unknown key version, the context table full. The
    /// code of the audit record `dns.gss.refuse`. Params: `client`, `reason`, `principal`
    /// when known.
    pub const GSS_REFUSED: &str = "dns.gss.refused";
    // WP13.0: end.

    // WP13.4: the owner view (identity plan section 3.6).
    /// The name has no owner in the zone scope (404). Params: `name`.
    pub const OWNER_NOT_FOUND: &str = "dns.owner.not_found";
    /// The zone keeps no owners: it has no Kerberos settings, or its ownership is `none`
    /// (409).
    pub const OWNER_OFF: &str = "dns.owner.off";
    /// The name keeps no owner: it is a locator name or a wildcard, or it holds a manual,
    /// IPAM or DHCP record (409). Params: `name`.
    pub const OWNER_PROTECTED: &str = "dns.owner.protected";
    /// The owner given is invalid: a realm the zone does not accept, or a malformed
    /// principal or SID (400). Params: `field`, `reason`.
    pub const OWNER_INVALID: &str = "dns.owner.invalid";
    // WP13.4: end.
    /// A zone write would let a takeover run's domain controllers transfer the zone without
    /// TSIG, which only the run's flip does (409). Params: `list`.
    pub const ZONE_RUN_LIST: &str = "dns.zone.run_list";
    /// An edit would add an entry to a takeover run's access list while its run's zones
    /// transfer to it without TSIG (409). Params: `zones`.
    pub const ACL_RUN_LIST: &str = "dns.acl.run_list";

    /// Every code of the namespace, for the contracts document and its test.
    pub const ALL: [&str; 57] = [
        ZONE_NOT_FOUND,
        ZONE_EXISTS,
        ZONE_INVALID,
        RECORD_INVALID,
        RECORD_CONFLICT,
        RECORD_ORIGIN,
        RECORD_CHANGED,
        ZONE_FILE_INVALID,
        VIEW_NOT_FOUND,
        VIEW_INVALID,
        FORWARDER_NOT_FOUND,
        FORWARDER_INVALID,
        ACL_NOT_FOUND,
        ACL_IN_USE,
        KEY_NOT_FOUND,
        KEY_EXISTS,
        LIST_NOT_FOUND,
        LIST_INVALID,
        UPDATE_REFUSED,
        UPDATE_SERVICE_NAME,
        UPDATE_RECORD_TYPE,
        TRANSFER_REFUSED,
        NODE_NOT_DNS,
        MODULE_DISABLED,
        // WP6.4
        VIEW_IN_USE,
        ZONE_SECONDARY,
        TRANSFER_FAILED,
        TRANSFER_TSIG,
        DNSSEC_NOT_ONLINE,
        DNSSEC_ROLLOVER_RUNNING,
        DNSSEC_SIGNING_FAILED,
        // Backlog
        DEFAULT_ZONE_INVALID,
        // dns-visibility
        BLOCKING_LOG_OFF,
        // WP10.0
        TRUST_ANCHOR_NOT_FOUND,
        TRUST_ANCHOR_INVALID,
        TRUST_ANCHOR_ROOT_PROTECTED,
        NTA_NOT_FOUND,
        NTA_INVALID,
        RECURSION_DISABLED,
        // WP14.0
        ZONE_FLIP_NOT_SECONDARY,
        ZONE_FLIP_NOT_PRIMARY,
        ZONE_FLIP_CATALOG,
        ZONE_MAKE_STATIC_CHANGED,
        // WP13.0
        KRB_ACCOUNT_NOT_FOUND,
        KRB_ACCOUNT_EXISTS,
        KRB_ACCOUNT_INVALID,
        KRB_ACCOUNT_NOT_OWNED,
        KRB_KEYTAB_INVALID,
        KRB_KDC_UNREACHABLE,
        KRB_PASSWORD_REFUSED,
        GSS_REFUSED,
        // WP13.4
        OWNER_NOT_FOUND,
        OWNER_OFF,
        OWNER_PROTECTED,
        OWNER_INVALID,
        ZONE_RUN_LIST,
        ACL_RUN_LIST,
    ];
}

/// An error of the DNS model: a stable code, an HTTP status and parameters.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", .0.detail)]
pub struct DnsError(Box<CodedError>);

impl fmt::Debug for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DnsError({}: {})", self.0.code, self.0.detail)
    }
}

impl DnsError {
    /// An error with a code, a status and an English detail.
    pub fn new(code: &'static str, status: u16, detail: impl Into<String>) -> Self {
        Self(Box::new(CodedError::new(code, status, detail)))
    }

    /// Adds a parameter.
    #[must_use]
    pub fn with_param(self, key: &str, value: impl Into<String>) -> Self {
        Self(Box::new(self.0.with_param(key, value)))
    }

    /// Adds a field error.
    #[must_use]
    pub fn with_field(self, field: &str) -> Self {
        let code = self.code();
        Self(Box::new(
            self.0.with_field_error(FieldError::new(field, code)),
        ))
    }

    /// `dns.record.invalid` for an RRset.
    pub fn record_invalid(name: &DnsName, rtype: Rtype, reason: &str) -> Self {
        Self::new(
            codes::RECORD_INVALID,
            400,
            format!("{name} {rtype}: {reason}"),
        )
        .with_param("name", name.as_str())
        .with_param("type", rtype.to_string())
        .with_param("reason", reason)
    }

    /// `dns.record.conflict` between the RRsets of one owner.
    pub fn record_conflict(name: &DnsName, rtype: Rtype, reason: &str) -> Self {
        Self::new(
            codes::RECORD_CONFLICT,
            409,
            format!("{name} {rtype}: {reason}"),
        )
        .with_param("name", name.as_str())
        .with_param("type", rtype.to_string())
        .with_param("reason", reason)
    }

    /// An invalid setting of a zone, view, forwarder or list (`code` is the `*.invalid`
    /// code of the object).
    pub fn invalid(code: &'static str, field: &str, reason: &str) -> Self {
        Self::new(code, 400, format!("{field}: {reason}"))
            .with_param("field", field)
            .with_param("reason", reason)
            .with_field(field)
    }

    /// The captured error.
    pub fn as_coded_error(&self) -> &CodedError {
        &self.0
    }
}

impl Coded for DnsError {
    fn code(&self) -> &'static str {
        match &self.0.code {
            std::borrow::Cow::Borrowed(code) => code,
            std::borrow::Cow::Owned(_) => crate::error::codes::INTERNAL,
        }
    }
    fn http_status(&self) -> u16 {
        self.0.status
    }
    fn params(&self) -> std::collections::BTreeMap<&'static str, String> {
        // Parameter names are owned strings here; `to_coded_error` below carries them.
        std::collections::BTreeMap::new()
    }
    fn field_errors(&self) -> Vec<FieldError> {
        self.0.errors.clone()
    }
    fn to_coded_error(&self) -> CodedError {
        (*self.0).clone()
    }
}

// ---------------------------------------------------------------------------------------
// Authorization scopes

/// The scopes of the DNS module (ADR 0015, ADR 0017): named sets of actions on the DNS
/// object kinds that a role carries. `dns.read` reads zones, records, views, forwarders,
/// access lists and block lists; `dns.write` creates, changes, deletes and runs them
/// (imports, transfers, cache flushes); `dns.keys` is every action on TSIG and DNSSEC keys.
/// The viewer holds `dns.read`, the operator `dns.read` and `dns.write`, the administrator
/// all three; a scoped token reaches them through the roles of its grants.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
pub enum DnsScope {
    /// Read the DNS configuration.
    #[serde(rename = "dns.read")]
    Read,
    /// Change the DNS configuration.
    #[serde(rename = "dns.write")]
    Write,
    /// Manage TSIG and DNSSEC keys.
    #[serde(rename = "dns.keys")]
    Keys,
}

impl DnsScope {
    /// Every scope.
    pub const ALL: [DnsScope; 3] = [DnsScope::Read, DnsScope::Write, DnsScope::Keys];

    /// The stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            DnsScope::Read => "dns.read",
            DnsScope::Write => "dns.write",
            DnsScope::Keys => "dns.keys",
        }
    }

    /// The scope an action on a kind needs; `None` for a kind outside the DNS model and for
    /// approvals, reveals and administration, which no DNS scope grants.
    pub const fn required(action: crate::Action, kind: ObjectKind) -> Option<DnsScope> {
        use crate::Action;
        match kind {
            ObjectKind::DnsKey => match action {
                Action::Read
                | Action::Create
                | Action::Update
                | Action::Delete
                | Action::Execute => Some(DnsScope::Keys),
                Action::Approve | Action::Reveal | Action::Administer => None,
            },
            ObjectKind::Zone
            | ObjectKind::DnsView
            | ObjectKind::DnsForwarder
            | ObjectKind::DnsAcl
            | ObjectKind::DnsList => match action {
                Action::Read => Some(DnsScope::Read),
                Action::Create | Action::Update | Action::Delete | Action::Execute => {
                    Some(DnsScope::Write)
                }
                Action::Approve | Action::Reveal | Action::Administer => None,
            },
            _ => None,
        }
    }
}

impl fmt::Display for DnsScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------------------
// Zones

/// What a zone is (DNS-01, DNS-09, DNS-21).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    /// Tenko holds the data.
    Primary,
    /// Tenko copies the data from primaries by zone transfer.
    Secondary,
    /// Tenko learns the zone's name servers from primaries and refers to them.
    Stub,
    /// Queries for the zone go to the servers of [`Zone::source`].
    Forward,
    /// A response policy zone (DNS-15), local or transferred.
    Rpz,
}

/// A scope of a zone (DNS-20): one version of the zone's data that views choose.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct ZoneScope {
    /// The scope name, unique in the zone.
    pub name: ScopeName,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The IPAM names this scope receives; absent: none. The scope `default` receives every
    /// name and takes no mapping. Set only by `PUT` and `DELETE
    /// /dns/zones/{id}/scopes/{scope}/publish`: a create refuses it, and a `PATCH` keeps the
    /// stored one and refuses another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<Publish>,
}

impl ZoneScope {
    /// The default scope.
    pub fn default_scope() -> Self {
        Self {
            name: ScopeName::DEFAULT,
            description: None,
            publish: None,
        }
    }
}

/// Which IPAM names a scope other than `default` receives. One scope has one mapping; a
/// scope without names has none, so `to` names at least one VRF or tenant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Publish {
    /// Every IPAM name the zone receives.
    All,
    /// The names of addresses in one of the VRFs, or in a VRF of one of the tenants. Each
    /// list is kept sorted, without an id twice. On a zone of a tenant, only that tenant and
    /// its VRFs.
    To {
        /// The VRFs.
        #[serde(default)]
        vrfs: Vec<VrfId>,
        /// The tenants.
        #[serde(default)]
        tenants: Vec<TenantId>,
    },
}

/// How the SOA serial moves on a change (DNS-07).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SerialPolicy {
    /// Seconds since 1970, at least one above the previous serial.
    Unixtime,
    /// The previous serial plus one.
    Counter,
    /// `YYYYMMDDnn`, falling back to plus one when `nn` runs out.
    #[default]
    DateCounter,
}

// Backlog: the tenant's default zone.
/// The DNS settings of a tenant (`dns` on the tenant, `PATCH /tenants/{id}` with
/// `If-Match`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct TenantDns {
    /// The default zone: a primary forward zone of the tenant, or one without a tenant.
    /// The reverse zones IPAM creates for the tenant's prefixes take their SOA values and
    /// name servers from it and follow it when they change (`docs/dns.md` section 7).
    /// Without it, the tenant's first forward zone serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub default_zone: Option<ZoneId>,
}

impl TenantDns {
    /// Whether nothing is set.
    pub fn is_empty(&self) -> bool {
        self.default_zone.is_none()
    }
}

/// The SOA values of a zone apart from the serial.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct SoaDefaults {
    /// The primary name server.
    pub mname: DnsName,
    /// The mailbox of the responsible person as a name (`hostmaster.example.test`).
    pub rname: DnsName,
    /// Refresh interval in seconds.
    #[serde(default = "default_refresh")]
    pub refresh: u32,
    /// Retry interval in seconds.
    #[serde(default = "default_retry")]
    pub retry: u32,
    /// Expiry in seconds.
    #[serde(default = "default_expire")]
    pub expire: u32,
    /// TTL of negative answers in seconds (RFC 2308).
    #[serde(default = "default_minimum")]
    pub minimum: u32,
    /// TTL of the SOA record itself, and the default TTL of new RRsets.
    #[serde(default = "default_ttl")]
    pub ttl: u32,
}

const fn default_refresh() -> u32 {
    3600
}
const fn default_retry() -> u32 {
    900
}
const fn default_expire() -> u32 {
    1_209_600
}
const fn default_minimum() -> u32 {
    300
}
const fn default_ttl() -> u32 {
    3600
}

impl SoaDefaults {
    /// The defaults for a primary server and a responsible mailbox.
    pub fn new(mname: DnsName, rname: DnsName) -> Self {
        Self {
            mname,
            rname,
            refresh: default_refresh(),
            retry: default_retry(),
            expire: default_expire(),
            minimum: default_minimum(),
            ttl: default_ttl(),
        }
    }

    /// Checks the bounds: every value at most 2^31 - 1, refresh and retry above zero, the
    /// expiry at least the refresh interval plus the retry interval.
    ///
    /// # Errors
    ///
    /// `dns.zone.invalid` naming the field.
    pub fn validate(&self) -> Result<(), DnsError> {
        let invalid =
            |field: &str, reason: &str| Err(DnsError::invalid(codes::ZONE_INVALID, field, reason));
        for (field, value) in [
            ("soa.refresh", self.refresh),
            ("soa.retry", self.retry),
            ("soa.expire", self.expire),
            ("soa.minimum", self.minimum),
            ("soa.ttl", self.ttl),
        ] {
            if value > MAX_TTL {
                return invalid(field, "at most 2147483647 seconds");
            }
        }
        if self.refresh == 0 || self.retry == 0 {
            return invalid("soa.refresh", "refresh and retry are above zero");
        }
        if u64::from(self.expire) < u64::from(self.refresh) + u64::from(self.retry) {
            return invalid("soa.expire", "the expiry is at least refresh plus retry");
        }
        if self.mname.is_root() || self.mname.is_wildcard() {
            return invalid("soa.mname", "the primary server is a host name");
        }
        if self.rname.is_root() || self.rname.is_wildcard() {
            return invalid("soa.rname", "the mailbox is a name of two or more labels");
        }
        Ok(())
    }
}

/// A server that receives NOTIFY for a zone (RFC 1996).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct NotifyTarget {
    /// The address.
    #[schema(value_type = String, example = "192.0.2.53")]
    pub address: IpAddr,
    /// The port.
    #[serde(default = "default_dns_port")]
    pub port: u16,
    /// The TSIG key to sign the NOTIFY with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyName>,
}

const fn default_dns_port() -> u16 {
    53
}

const fn yes() -> bool {
    true
}

/// Who may transfer a zone and who is notified (DNS-09, DNS-19, TGL-10).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct TransferPolicy {
    /// The access lists that may transfer; none means nobody.
    #[serde(default)]
    pub allow: Vec<AclId>,
    /// The servers notified when the serial changes.
    #[serde(default)]
    pub notify: Vec<NotifyTarget>,
    /// Transfers need a TSIG key (TGL-10).
    #[serde(default = "yes")]
    pub require_tsig: bool,
    /// Transfers run over TLS (XoT, RFC 9103).
    #[serde(default)]
    pub xot: bool,
}

impl Default for TransferPolicy {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            notify: Vec::new(),
            require_tsig: true,
            xot: false,
        }
    }
}

/// Who may change a zone by dynamic update (DNS-11, TGL-09). Named `DnsUpdatePolicy` in
/// the OpenAPI document, apart from the software-update policy of the system settings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[schema(as = DnsUpdatePolicy)]
pub struct UpdatePolicy {
    /// The access lists that may update; none means nobody.
    #[serde(default)]
    pub allowed: Vec<AclId>,
    /// Updates need a TSIG key (TGL-09).
    #[serde(default = "yes")]
    pub require_tsig: bool,
    /// A dynamic update may replace an RRset whose origin is `ipam` (plan section 2.5).
    #[serde(default)]
    pub may_replace_ipam: bool,
    // WP8.3: whether Tenko DHCP writes names into the zone (ADR 0020 point 6, P3-Q6).
    /// Whether Tenko DHCP may write the names of its clients into the zone (ADR 0020; the
    /// internal path, which TGL-09 does not govern). None follows the security profile:
    /// Home and Lab allow, Standard and Hardened do not until the operator allows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp: Option<bool>,
    // WP13.0: secure updates with GSS-TSIG (identity plan section 3.5).
    /// The Kerberos settings of the zone: the realms whose principals may sign updates
    /// with GSS-TSIG, the ownership rule and the privileged groups. Absent: no GSS-TSIG.
    /// With it set, `require_tsig` means "a signature is required, TSIG or GSS-TSIG"
    /// (the Windows mode "secure only"; with `require_tsig` off, "nonsecure and secure").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kerberos: Option<KerberosUpdate>,
    // WP13.0: end.
    /// First labels the zone protects beside the built-in service names (`wpad`, `isatap`,
    /// `autodiscover` and the others), which are always protected: no client gets such a
    /// name by asking for it. Lowercase host labels, each once, at most 64.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(max_items = 64)]
    pub protected_labels: Vec<String>,
}

/// The first labels of well-known service names that a client finds by name alone: web
/// proxy auto-discovery (`wpad`) and the ISATAP router (`isatap`), which the Windows DNS
/// Server answers for nobody by default (its global query block list), the Exchange and
/// Skype for Business discovery names (`autodiscover`, `lyncdiscover`) and the device
/// registration and enrollment names of Entra ID and Intune (`enterpriseregistration`,
/// `enterpriseenrollment`). Whoever holds such a name in a domain serves that service to
/// every client that looks for it, so no client gets one by asking: a dynamic update
/// changes one without an owner only for a privileged principal, a zone file import never
/// makes one claimable, and DHCP never writes one for a lease. An administrator still
/// creates one through the API.
pub const SERVICE_LABELS: [&str; 6] = [
    "wpad",
    "isatap",
    "autodiscover",
    "lyncdiscover",
    "enterpriseregistration",
    "enterpriseenrollment",
];

/// The most first labels a zone protects beside [`SERVICE_LABELS`].
pub const PROTECTED_LABELS_MAX: usize = 64;

// WP8.3: the effective DHCP switch of a zone.
impl UpdatePolicy {
    /// Whether the first label of `name` is protected in the zone: one of
    /// [`SERVICE_LABELS`] or of the zone's `protected_labels`, in any case.
    pub fn protects(&self, name: &DnsName) -> bool {
        name.labels().next().is_some_and(|first| {
            SERVICE_LABELS
                .iter()
                .copied()
                .chain(self.protected_labels.iter().map(String::as_str))
                .any(|known| first.eq_ignore_ascii_case(known))
        })
    }

    /// Checks `protected_labels`: lowercase host labels, each once, none of
    /// [`SERVICE_LABELS`], at most [`PROTECTED_LABELS_MAX`].
    ///
    /// # Errors
    ///
    /// `dns.zone.invalid` naming `update.protected_labels`.
    pub fn validate(&self) -> Result<(), DnsError> {
        let invalid = |reason: &str| {
            Err(DnsError::invalid(
                codes::ZONE_INVALID,
                "update.protected_labels",
                reason,
            ))
        };
        if self.protected_labels.len() > PROTECTED_LABELS_MAX {
            return invalid(&format!("at most {PROTECTED_LABELS_MAX} labels"));
        }
        for (index, label) in self.protected_labels.iter().enumerate() {
            if !is_host_label(label) || label.bytes().any(|b| b.is_ascii_uppercase()) {
                return invalid(&format!(
                    "{label} is not a lowercase host label (letters, digits and hyphens)"
                ));
            }
            if SERVICE_LABELS.contains(&label.as_str()) {
                return invalid(&format!("{label} is always protected"));
            }
            if self.protected_labels[..index].contains(label) {
                return invalid(&format!("{label} appears twice"));
            }
        }
        Ok(())
    }

    /// Whether Tenko DHCP may write into the zone; `profile_allows` is the profile's
    /// default (true under Home and Lab).
    pub fn dhcp_allowed(&self, profile_allows: bool) -> bool {
        self.dhcp.unwrap_or(profile_allows)
    }

    // WP13.0: the Windows zone modes (identity plan section 3.5).
    /// The zone's mode in Windows terms: `none` without access lists, `secure_only` with
    /// Kerberos settings and a required signature, `nonsecure_and_secure` with Kerberos
    /// settings and the signature optional; a zone without Kerberos settings that takes
    /// updates is `tsig` (Tenko's own mode, not a Windows one).
    pub fn windows_mode(&self) -> WindowsUpdateMode {
        if self.allowed.is_empty() {
            WindowsUpdateMode::None
        } else if self.kerberos.is_none() {
            WindowsUpdateMode::Tsig
        } else if self.require_tsig {
            WindowsUpdateMode::SecureOnly
        } else {
            WindowsUpdateMode::NonsecureAndSecure
        }
    }
    // WP13.0: end.
}

// WP13.0: the Windows zone modes.
/// The mode of a zone's dynamic updates in the terms of Windows DNS (MS-DNSP
/// `fAllowUpdate`), derived from the policy ([`UpdatePolicy::windows_mode`]).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WindowsUpdateMode {
    /// No dynamic updates (`ZONE_UPDATE_OFF`).
    None,
    /// Unsigned and GSS-TSIG updates (`ZONE_UPDATE_UNSECURE`).
    NonsecureAndSecure,
    /// GSS-TSIG (or TSIG) updates only (`ZONE_UPDATE_SECURE`).
    SecureOnly,
    /// Updates with TSIG keys or from addresses, without Kerberos: Tenko's own mode.
    Tsig,
}
// WP13.0: end.

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            allowed: Vec::new(),
            require_tsig: true,
            may_replace_ipam: false,
            dhcp: None,
            // WP13.0
            kerberos: None,
            protected_labels: Vec::new(),
        }
    }
}

/// Whether and how a zone is signed (DNS-12, plan section 2.7).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DnssecMode {
    /// Not signed.
    #[default]
    Off,
    /// Signed by the controllers with keys in the vault.
    Online,
    /// Served as imported, already signed; the expiry is watched.
    Imported,
}

/// A DNSSEC signing algorithm Tenko signs with.
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DnssecAlgorithm {
    /// ECDSA P-256 with SHA-256, algorithm 13 (the default).
    #[default]
    EcdsaP256Sha256,
    /// Ed25519, algorithm 15.
    Ed25519,
}

impl DnssecAlgorithm {
    /// The algorithm number (RFC 8624).
    pub const fn number(self) -> u8 {
        match self {
            DnssecAlgorithm::EcdsaP256Sha256 => 13,
            DnssecAlgorithm::Ed25519 => 15,
        }
    }
}

/// How a signed zone proves non-existence.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Denial {
    /// NSEC (RFC 4034).
    #[default]
    Nsec,
    /// NSEC3 without opt-out (RFC 5155, RFC 9276).
    Nsec3 {
        /// Extra hash iterations; RFC 9276 recommends 0, at most 150.
        #[serde(default)]
        iterations: u16,
        /// The salt; RFC 9276 recommends none.
        #[serde(default)]
        salt: HexBytes,
    },
}

/// The networks that count as the site for the Hardened rule of zone transfers (TGL-10):
/// private (RFC 1918), shared (RFC 6598), loopback, link-local and unique-local (RFC 4193).
/// The default of the security setting `transfer_site`; a transfer to an address outside
/// the site needs XoT under Hardened.
pub const TRANSFER_SITE_DEFAULT: [&str; 9] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "fc00::/7",
    "::1/128",
    "fe80::/10",
];

/// Networks the site list holds at most.
pub const TRANSFER_SITE_MAX: usize = 256;

/// Reads a site list (`transfer_site`): each entry a network in CIDR notation, at most
/// [`TRANSFER_SITE_MAX`]. An empty list is a site with no network, so that under Hardened
/// every transfer needs XoT.
///
/// # Errors
///
/// What is wrong with the first entry that does not read, or the count.
pub fn parse_transfer_site(entries: &[String]) -> Result<Vec<IpNet>, String> {
    if entries.len() > TRANSFER_SITE_MAX {
        return Err(format!(
            "the site list holds at most {TRANSFER_SITE_MAX} networks"
        ));
    }
    entries
        .iter()
        .map(|entry| {
            entry
                .trim()
                .parse::<IpNet>()
                .map(|network| network.trunc())
                .map_err(|_| {
                    format!("{entry} is not a network in CIDR notation, such as 10.0.0.0/8")
                })
        })
        .collect()
}

/// Whether `address` is inside the site `site` (a list [`parse_transfer_site`] read); an
/// IPv4-mapped IPv6 address counts as its IPv4 address.
pub fn in_site(site: &[IpNet], address: IpAddr) -> bool {
    let address = address.to_canonical();
    site.iter().any(|network| network.contains(&address))
}

/// The most extra NSEC3 iterations a zone may be signed with, and the most the
/// authoritative path hashes with for any zone: a validator treats a zone with more as
/// insecure (RFC 9276 section 3.2), which recommends 0.
pub const NSEC3_ITERATIONS_MAX: u16 = 150;

/// The longest signature validity in days: the times of an RRSIG are 32-bit serial numbers
/// (RFC 4034, section 3.1.5), so an expiration lies less than 2^31 seconds ahead.
pub const SIGNATURE_VALIDITY_DAYS_MAX: u16 = 24_855;

/// The signing settings of a zone.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct DnssecPolicy {
    /// Off, online or imported.
    #[serde(default)]
    pub mode: DnssecMode,
    /// The algorithm of new keys.
    #[serde(default)]
    pub algorithm: DnssecAlgorithm,
    /// NSEC or NSEC3.
    #[serde(default)]
    pub denial: Denial,
    /// How long a signature is valid, in days.
    #[serde(default = "default_validity")]
    pub signature_validity_days: u16,
    /// How long before the expiry a signature is renewed, in days.
    #[serde(default = "default_resign")]
    pub resign_before_days: u16,
    // WP6.3: the combined signing key and the rollover schedule.
    /// One combined signing key (CSK) instead of a KSK and a ZSK.
    #[serde(default)]
    pub csk: bool,
    /// Days between scheduled ZSK rollovers; none rolls only when asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zsk_rollover_days: Option<u16>,
}

const fn default_validity() -> u16 {
    14
}
const fn default_resign() -> u16 {
    7
}

impl DnssecPolicy {
    /// The validity and the re-sign time in days that signing uses: the validity from 1 to
    /// [`SIGNATURE_VALIDITY_DAYS_MAX`], the re-sign time at most what leaves the validity at
    /// least one and a half times it and a day (up to half of the re-sign time comes off a
    /// new signature's expiration at random, and a new signature must not be due at once).
    /// [`Zone::validate`] refuses a policy this changes; one stored before is clamped here.
    pub fn bounded(&self) -> (u16, u16) {
        let validity = self
            .signature_validity_days
            .clamp(1, SIGNATURE_VALIDITY_DAYS_MAX);
        // The largest r with 1.5 r + 1 <= validity: a fresh signature has more than
        // validity - r / 2 left, and the timer renews what has less than r and a day left.
        (
            validity,
            self.resign_before_days.min(2 * (validity - 1) / 3),
        )
    }
}

impl Default for DnssecPolicy {
    fn default() -> Self {
        Self {
            mode: DnssecMode::Off,
            algorithm: DnssecAlgorithm::default(),
            denial: Denial::Nsec,
            signature_validity_days: default_validity(),
            resign_before_days: default_resign(),
            csk: false,
            zsk_rollover_days: None,
        }
    }
}

/// A server Tenko transfers a secondary zone from, or sends the queries of a forward or
/// stub zone to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct PrimaryServer {
    /// The address.
    #[schema(value_type = String, example = "192.0.2.53")]
    pub address: IpAddr,
    /// The port.
    #[serde(default = "default_dns_port")]
    pub port: u16,
    /// The TSIG key of transfers and NOTIFY.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyName>,
    /// Transfers run over TLS (XoT); `tls_name` is then the server's certificate name.
    #[serde(default)]
    pub xot: bool,
    /// The name in the server's certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
}

/// Where the data of a secondary, stub, forward or transferred RPZ zone comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct SecondarySource {
    /// The servers, tried in order.
    pub primaries: Vec<PrimaryServer>,
}

/// A zone (DNS-01): its name, kind, scopes and policies. The records are rows of
/// `dns.rrsets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Zone {
    /// Identifier.
    pub id: ZoneId,
    /// The apex name.
    pub name: DnsName,
    /// What the zone is.
    pub kind: ZoneKind,
    /// The owning tenant; none for an installation-wide zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantId>,
    /// The scopes; always holds `default`.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<ZoneScope>,
    /// How the serial moves.
    #[serde(default)]
    pub serial: SerialPolicy,
    /// The SOA values.
    pub soa: SoaDefaults,
    /// Zone transfers and NOTIFY.
    #[serde(default)]
    pub transfer: TransferPolicy,
    /// Dynamic updates.
    #[serde(default)]
    pub update: UpdatePolicy,
    /// Signing.
    #[serde(default)]
    pub dnssec: DnssecPolicy,
    /// The servers of a secondary, stub, forward or transferred RPZ zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SecondarySource>,
    /// The IPAM prefix whose reverse zone this is (plan section 2.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_of: Option<PrefixId>,
    // WP6.1: catalog zones (RFC 9432).
    /// A catalog zone (RFC 9432). On a secondary zone: its members become secondary zones
    /// of this installation with the catalog's primaries and leave with it. On a primary
    /// zone: Tenko writes its members, every primary zone of the same tenant (or without a
    /// tenant) whose `transfer.allow` is not empty, catalog zones excepted.
    #[serde(default)]
    pub catalog: bool,
    /// Whether this node answers for the zone. An unserved zone is a secondary that a takeover
    /// run created (ADR 0038): it refreshes from its primaries and takes NOTIFY, and gives no
    /// answer, transfer, NOTIFY or update until a flip to primary serves it. True when absent.
    #[serde(default = "yes")]
    #[schema(default = true)]
    pub served: bool,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Creation.
    pub created: Stamp,
    /// Last change.
    pub updated: Stamp,
}

fn default_scopes() -> Vec<ZoneScope> {
    vec![ZoneScope::default_scope()]
}

impl Zone {
    /// The mapping rules of one scope ([`Publish`]). Whether a VRF exists and whose it is
    /// lives in IPAM, which this crate does not read: the publish route checks that.
    fn check_publish(&self, scope: &ZoneScope) -> Result<(), DnsError> {
        let invalid = |reason: &str| {
            Err(DnsError::invalid(
                codes::ZONE_INVALID,
                "scopes.publish",
                reason,
            ))
        };
        let Some(publish) = &scope.publish else {
            return Ok(());
        };
        if scope.name == ScopeName::DEFAULT {
            return invalid("the scope `default` receives every IPAM name and takes no mapping");
        }
        if self.kind != ZoneKind::Primary {
            return invalid("only a scope of a primary zone receives IPAM names");
        }
        let Publish::To { vrfs, tenants } = publish else {
            return Ok(());
        };
        if vrfs.is_empty() && tenants.is_empty() {
            return invalid(
                "a mapping names a VRF or a tenant; a scope without IPAM names has none",
            );
        }
        // The zone service sorts the lists it writes, so a list out of order holds an id twice.
        if !vrfs.is_sorted_by(|a, b| a < b) || !tenants.is_sorted_by(|a, b| a < b) {
            return invalid("an id appears twice");
        }
        if let Some(own) = self.tenant
            && tenants.iter().any(|tenant| *tenant != own)
        {
            return invalid("a zone of a tenant receives the names of that tenant only");
        }
        Ok(())
    }

    /// Checks a zone: the name is not a wildcard; the scopes hold `default` and no name
    /// twice; the SOA values are in bounds; a secondary, stub or forward zone names at
    /// least one server and a primary zone none; `reverse_of` only on a name under
    /// `in-addr.arpa` or `ip6.arpa`; online signing only for a primary zone; the update
    /// policy's protected labels ([`UpdatePolicy::validate`]); an unserved zone is a secondary
    /// and no catalog zone; a scope mapping ([`Publish`]) only on a scope other than `default`
    /// of a primary zone, never empty, its lists sorted without an id twice, and on a zone of a
    /// tenant naming no other tenant.
    ///
    /// # Errors
    ///
    /// `dns.zone.invalid` naming the field.
    pub fn validate(&self) -> Result<(), DnsError> {
        let invalid =
            |field: &str, reason: &str| Err(DnsError::invalid(codes::ZONE_INVALID, field, reason));
        if !self.served && (self.kind != ZoneKind::Secondary || self.catalog) {
            return invalid(
                "served",
                "only a secondary zone that is no catalog zone is unserved",
            );
        }
        if self.name.is_wildcard() {
            return invalid("name", "a zone apex is not a wildcard");
        }
        if !self
            .scopes
            .iter()
            .any(|scope| scope.name == ScopeName::DEFAULT)
        {
            return invalid("scopes", "every zone has the scope `default`");
        }
        for (index, scope) in self.scopes.iter().enumerate() {
            if self.scopes[..index]
                .iter()
                .any(|other| other.name == scope.name)
            {
                return invalid("scopes", "a scope name appears twice");
            }
            self.check_publish(scope)?;
        }
        self.soa.validate()?;
        self.update.validate()?;
        let servers = self
            .source
            .as_ref()
            .map_or(0, |source| source.primaries.len());
        match self.kind {
            ZoneKind::Secondary | ZoneKind::Stub | ZoneKind::Forward if servers == 0 => {
                return invalid("source", "this kind of zone needs at least one server");
            }
            ZoneKind::Primary if servers > 0 => {
                return invalid("source", "a primary zone has no source servers");
            }
            _ => {}
        }
        if self.reverse_of.is_some() {
            let in_addr = DnsName::new("in-addr.arpa").ok();
            let ip6 = DnsName::new("ip6.arpa").ok();
            let reverse = [in_addr, ip6]
                .iter()
                .flatten()
                .any(|suffix| self.name.is_subdomain_of(suffix) && &self.name != suffix);
            if !reverse {
                return invalid("reverse_of", "only a reverse zone belongs to a prefix");
            }
        }
        if self.dnssec.mode == DnssecMode::Online && self.kind != ZoneKind::Primary {
            return invalid("dnssec.mode", "only a primary zone is signed online");
        }
        // WP6.1: a catalog zone is a primary or a secondary zone.
        if self.catalog && !matches!(self.kind, ZoneKind::Primary | ZoneKind::Secondary) {
            return invalid(
                "catalog",
                "only a primary or a secondary zone is a catalog zone",
            );
        }
        if let Denial::Nsec3 { iterations, salt } = &self.dnssec.denial {
            if *iterations > NSEC3_ITERATIONS_MAX {
                return invalid(
                    "dnssec.denial.iterations",
                    "at most 150 extra NSEC3 iterations; RFC 9276 recommends 0",
                );
            }
            if salt.0.len() > 255 {
                return invalid("dnssec.denial.salt", "an NSEC3 salt has at most 255 octets");
            }
        }
        let (validity, resign) = self.dnssec.bounded();
        if validity != self.dnssec.signature_validity_days {
            return invalid(
                "dnssec.signature_validity_days",
                &format!("a signature is valid for 1 to {SIGNATURE_VALIDITY_DAYS_MAX} days"),
            );
        }
        if resign != self.dnssec.resign_before_days {
            return invalid(
                "dnssec.resign_before_days",
                &format!(
                    "at most {resign} days for a signature validity of {validity} days: the \
                     validity is at least one and a half times the re-sign time and a day"
                ),
            );
        }
        // WP13.0: the Kerberos settings of a primary zone.
        if let Some(kerberos) = &self.update.kerberos {
            if self.kind != ZoneKind::Primary {
                return invalid(
                    "update.kerberos",
                    "only a primary zone takes secure updates",
                );
            }
            kerberos.validate()?;
        }
        // WP13.0: end.
        Ok(())
    }

    /// Whether the zone has a scope.
    pub fn has_scope(&self, scope: &ScopeName) -> bool {
        self.scopes.iter().any(|candidate| &candidate.name == scope)
    }
}

/// Who owns an RRset (plan section 2.5, P2-Q12).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The API, the UI or a zone file.
    #[default]
    Manual,
    /// The DNS actuator of IPAM.
    Ipam,
    /// An RFC 2136 update; [`RrSet::key`] names its TSIG key.
    Dynamic,
    /// Tenko DHCP (Phase 3).
    Dhcp,
    /// Active Directory (Phase 4).
    Ad,
    /// A zone transfer in (WP6.1): the records of a secondary zone, and the members Tenko
    /// writes into a primary catalog zone; read-only for every other writer.
    Transfer,
    // WP6.3: the rows of the signer.
    /// The DNSSEC signer (DNSKEY, CDS, CDNSKEY, NSEC, NSEC3, NSEC3PARAM, RRSIG): written
    /// only by the signing service, refused for every other writer.
    Dnssec,
}

impl Origin {
    /// Whether a writer of this origin may replace an RRset of `existing` origin in a zone
    /// with `policy`. A person (manual) may replace anything; the reconciler restores an
    /// `ipam` RRset that a person changed. The actuator touches `ipam` RRsets only. Dynamic
    /// updates, DHCP and AD replace `ipam` RRsets only when the zone policy allows. The
    /// signer replaces only its own rows, and no other writer replaces them.
    pub fn may_replace(self, existing: Origin, policy: &UpdatePolicy) -> bool {
        // WP6.1: what a transfer wrote only a transfer replaces, and it replaces anything.
        if self == Origin::Transfer {
            return true;
        }
        if existing == Origin::Transfer {
            return false;
        }
        match self {
            Origin::Manual | Origin::Transfer => existing != Origin::Dnssec,
            Origin::Ipam => existing == Origin::Ipam,
            Origin::Dynamic | Origin::Dhcp | Origin::Ad => match existing {
                Origin::Ipam => policy.may_replace_ipam,
                Origin::Dnssec => false,
                _ => true,
            },
            // WP6.3: the signer owns its rows only.
            Origin::Dnssec => existing == Origin::Dnssec,
        }
    }
}

/// Addresses and prefixes inside internally tagged enums, written as text in every format.
///
/// Serde reads an internally tagged enum through a buffer that reports a human-readable
/// format, while CBOR writes `IpAddr` and `IpNet` in their binary form, so such a value
/// written to the store did not read back. As text it reads back in CBOR and JSON alike.
mod text {
    use std::{fmt::Display, str::FromStr};

    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub(super) fn serialize<T: Display, S: Serializer>(
        value: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub(super) fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
    where
        T: FromStr,
        T::Err: Display,
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(D::Error::custom)
    }

    // WP13.0: an optional value, for the `from` prefix of a Kerberos entry.
    /// The same for an optional value.
    pub(super) mod option {
        use std::{fmt::Display, str::FromStr};

        use serde::{Deserialize, Deserializer, Serializer, de::Error};

        #[allow(
            clippy::ref_option,
            reason = "serde's `with` hands the field as `&Option<T>`"
        )]
        pub(in super::super) fn serialize<T: Display, S: Serializer>(
            value: &Option<T>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match value {
                Some(value) => serializer.serialize_some(&value.to_string()),
                None => serializer.serialize_none(),
            }
        }

        pub(in super::super) fn deserialize<'de, T, D>(
            deserializer: D,
        ) -> Result<Option<T>, D::Error>
        where
            T: FromStr,
            T::Err: Display,
            D: Deserializer<'de>,
        {
            Option::<String>::deserialize(deserializer)?
                .map(|text| text.parse().map_err(D::Error::custom))
                .transpose()
        }
    }
    // WP13.0: end.

    /// The same for a list.
    pub(super) mod list {
        use std::{fmt::Display, str::FromStr};

        use serde::{Deserialize, Deserializer, Serializer, de::Error, ser::SerializeSeq};

        pub(in super::super) fn serialize<T: Display, S: Serializer>(
            values: &[T],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(values.len()))?;
            for value in values {
                seq.serialize_element(&value.to_string())?;
            }
            seq.end()
        }

        pub(in super::super) fn deserialize<'de, T, D>(deserializer: D) -> Result<Vec<T>, D::Error>
        where
            T: FromStr,
            T::Err: Display,
            D: Deserializer<'de>,
        {
            Vec::<String>::deserialize(deserializer)?
                .iter()
                .map(|text| text.parse().map_err(D::Error::custom))
                .collect()
        }
    }
}

// ---------------------------------------------------------------------------------------
// Views

/// A transport a query arrives on.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum QueryTransport {
    /// UDP on port 53.
    Udp,
    /// TCP on port 53.
    Tcp,
    /// DNS over TLS (RFC 7858).
    Dot,
    /// DNS over HTTPS (RFC 8484).
    Doh,
}

/// One test of a view (DNS-20). A view matches a query when all its rules match.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "test", rename_all = "snake_case")]
pub enum MatchRule {
    /// The client address is in one of the prefixes.
    ClientSubnet {
        /// The prefixes.
        #[schema(value_type = Vec<String>, example = json!(["192.0.2.0/24"]))]
        #[serde(with = "text::list")]
        prefixes: Vec<IpNet>,
    },
    /// The query arrived on one of the transports.
    Transport {
        /// The transports.
        transports: Vec<QueryTransport>,
    },
    /// The query arrived on one of the server's addresses.
    Interface {
        /// The local addresses.
        #[schema(value_type = Vec<String>, example = json!(["192.0.2.53"]))]
        #[serde(with = "text::list")]
        addresses: Vec<IpAddr>,
    },
    /// The query type is one of these.
    Qtype {
        /// The types.
        types: Vec<Rtype>,
    },
    /// The time of day (UTC) is within the window; a window whose start is after its end
    /// wraps midnight.
    TimeOfDay {
        /// The first minute of the day, 0 to 1439.
        from_minute: u16,
        /// The last minute of the day, 0 to 1439.
        to_minute: u16,
    },
    /// The query name is at or below one of these names.
    Qname {
        /// The suffixes.
        suffixes: Vec<DnsName>,
    },
}

impl MatchRule {
    /// Checks the rule: a list is not empty, minutes are below 1440.
    ///
    /// # Errors
    ///
    /// `dns.view.invalid` naming the rule.
    pub fn validate(&self) -> Result<(), DnsError> {
        let empty = match self {
            MatchRule::ClientSubnet { prefixes } => prefixes.is_empty(),
            MatchRule::Transport { transports } => transports.is_empty(),
            MatchRule::Interface { addresses } => addresses.is_empty(),
            MatchRule::Qtype { types } => types.is_empty(),
            MatchRule::Qname { suffixes } => suffixes.is_empty(),
            MatchRule::TimeOfDay {
                from_minute,
                to_minute,
            } => {
                if *from_minute >= 1440 || *to_minute >= 1440 {
                    return Err(DnsError::invalid(
                        codes::VIEW_INVALID,
                        "rules",
                        "minutes of the day are 0 to 1439",
                    ));
                }
                false
            }
        };
        if empty {
            return Err(DnsError::invalid(
                codes::VIEW_INVALID,
                "rules",
                "a rule lists at least one value",
            ));
        }
        Ok(())
    }

    /// Whether the minute of the day (UTC) is in a time window.
    pub fn minute_in_window(minute: u16, from: u16, to: u16) -> bool {
        if from <= to {
            (from..=to).contains(&minute)
        } else {
            minute >= from || minute <= to
        }
    }
}

/// The weight of one zone scope in a view (DNS-20): among the scopes a view maps for one
/// zone, a query picks one in proportion to the weights.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct ScopeWeight {
    /// The zone.
    pub zone: ZoneId,
    /// The scope of the zone.
    pub scope: ScopeName,
    /// The weight, 1 to 1000.
    pub weight: u16,
}

/// A view (DNS-20): rules that select queries, and the zone scopes they see. Views are
/// tried in `order`; the first match wins; a query no view matches uses the default scope
/// of every zone (the implicit default view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct View {
    /// Identifier.
    pub id: ViewId,
    /// A unique name, 1 to 64 characters.
    pub name: String,
    /// The tests; none matches every query.
    #[serde(default)]
    pub rules: Vec<MatchRule>,
    /// The scopes this view sees per zone; a zone not listed is seen in its default scope.
    #[serde(default)]
    pub scope_map: Vec<ScopeWeight>,
    /// The position among the views, lower first.
    pub order: u32,
    /// The access list that decides which clients of this view may recurse (DNS-02,
    /// TGL-22): names outside the zones go to the forwarder only for the clients it allows.
    /// Absent: the profile's default (Home and Standard: the prefixes IPAM knows and
    /// loopback; Hardened: no client; Lab: every client).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursion: Option<AclId>,
    // WP10.0: the view's resolution (recursion plan section 2.7).
    /// How names outside the zones and the forwarding rules are resolved for this view's
    /// clients; absent: the profile's default (recurse in every profile, REC-Q2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<ResolutionMode>,
    // WP10.0: end.
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl View {
    /// Checks a view: the name, each rule, weights from 1 to 1000 and no zone scope twice.
    ///
    /// # Errors
    ///
    /// `dns.view.invalid` naming the field.
    pub fn validate(&self) -> Result<(), DnsError> {
        check_object_name(codes::VIEW_INVALID, &self.name)?;
        for rule in &self.rules {
            rule.validate()?;
        }
        for (index, entry) in self.scope_map.iter().enumerate() {
            if !(1..=1000).contains(&entry.weight) {
                return Err(DnsError::invalid(
                    codes::VIEW_INVALID,
                    "scope_map",
                    "weights are 1 to 1000",
                ));
            }
            if self.scope_map[..index]
                .iter()
                .any(|other| other.zone == entry.zone && other.scope == entry.scope)
            {
                return Err(DnsError::invalid(
                    codes::VIEW_INVALID,
                    "scope_map",
                    "a zone scope appears twice",
                ));
            }
        }
        Ok(())
    }
}

fn check_object_name(code: &'static str, name: &str) -> Result<(), DnsError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 || trimmed != name {
        return Err(DnsError::invalid(
            code,
            "name",
            "1 to 64 characters without surrounding spaces",
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(DnsError::invalid(
            code,
            "name",
            "control characters are not allowed",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Forwarders

/// How queries reach an upstream resolver (TGL-14).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ForwardTransport {
    /// UDP with TCP fallback, port 53.
    #[default]
    Plain,
    /// DNS over TLS, port 853.
    Dot,
    /// DNS over HTTPS, port 443.
    Doh,
}

impl ForwardTransport {
    /// The default port.
    pub const fn default_port(self) -> u16 {
        match self {
            ForwardTransport::Plain => 53,
            ForwardTransport::Dot => 853,
            ForwardTransport::Doh => 443,
        }
    }
}

/// An upstream resolver of a forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct Upstream {
    /// The address.
    #[schema(value_type = String, example = "192.0.2.1")]
    pub address: IpAddr,
    /// The port; the transport's default when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The URL path of a DoH upstream; `/dns-query` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// A forwarding rule (DNS-02, DNS-21): queries at or below `suffix` go to the upstreams.
/// The longest matching suffix wins; the root suffix `.` is the default forwarder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ForwardRule {
    /// Identifier.
    pub id: ForwardRuleId,
    /// The names the rule covers.
    pub suffix: DnsName,
    /// The upstreams, 1 to 16; none for a rule of mode `recurse`.
    #[serde(default)]
    pub upstreams: Vec<Upstream>,
    /// How they are reached.
    #[serde(default)]
    pub transport: ForwardTransport,
    /// The name in the upstreams' certificates, for DoT and DoH.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    /// The view the rule applies in; all views when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<ViewId>,
    // WP10.0: the rule's mode and validation (recursion plan sections 2.3 and 2.7).
    /// Forward to the upstreams, or resolve the names under the suffix iteratively.
    #[serde(default)]
    pub mode: RuleMode,
    /// Validate the upstreams' answers with DNSSEC (REC-Q3); `false` trusts them as Phase 2
    /// did. Only a `forward` rule may switch it off.
    #[serde(default = "validate_default")]
    pub validate: bool,
    // WP10.0: end.
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

// WP10.0: the default of `ForwardRule.validate`.
const fn validate_default() -> bool {
    true
}
// WP10.0: end.

impl ForwardRule {
    /// Checks a rule: a `forward` rule has 1 to 16 upstreams, a `recurse` rule none and
    /// neither a transport other than plain, a TLS name nor `validate = false`; the root
    /// rule never has `validate = false`; DoT and DoH name the TLS name; a path only for
    /// DoH, starting with `/`.
    ///
    /// # Errors
    ///
    /// `dns.forwarder.invalid` naming the field.
    pub fn validate(&self) -> Result<(), DnsError> {
        let invalid = |field: &str, reason: &str| {
            Err(DnsError::invalid(codes::FORWARDER_INVALID, field, reason))
        };
        // WP10.0: the rules of a recurse rule.
        if self.mode == RuleMode::Recurse {
            if !self.upstreams.is_empty() {
                return invalid("upstreams", "a recurse rule names no upstream");
            }
            if self.transport != ForwardTransport::Plain {
                return invalid("transport", "a recurse rule asks the authorities directly");
            }
            if self.tls_name.is_some() {
                return invalid("tls_name", "a recurse rule names no certificate");
            }
            if !self.validate {
                return invalid("validate", "a recurse rule always validates");
            }
            return Ok(());
        }
        // WP10.0: end.
        // The root rule is the default forwarder of every name: it never relays answers
        // unvalidated, so that no single rule turns validation off for the whole tree
        // (TGL-12, DNS-13).
        if !self.validate && self.suffix.is_root() {
            return invalid("validate", "the root rule always validates");
        }
        if self.upstreams.is_empty() || self.upstreams.len() > 16 {
            return invalid("upstreams", "a rule has 1 to 16 upstreams");
        }
        if self.transport != ForwardTransport::Plain
            && self
                .tls_name
                .as_deref()
                .is_none_or(|name| name.trim().is_empty())
        {
            return invalid(
                "tls_name",
                "DoT and DoH upstreams need the certificate name",
            );
        }
        for upstream in &self.upstreams {
            match (&upstream.path, self.transport) {
                (Some(path), ForwardTransport::Doh) if !path.starts_with('/') => {
                    return invalid("upstreams", "a DoH path starts with `/`");
                }
                (Some(_), ForwardTransport::Plain | ForwardTransport::Dot) => {
                    return invalid("upstreams", "only a DoH upstream has a path");
                }
                _ => {}
            }
            if upstream.port == Some(0) {
                return invalid("upstreams", "port 0 is not a port");
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Access lists and keys

/// One entry of an access list; the first entry that matches decides.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AclEntry {
    /// Clients in a prefix.
    Prefix {
        /// The prefix.
        #[schema(value_type = String, example = "192.0.2.0/24")]
        #[serde(with = "text")]
        prefix: IpNet,
        /// The entry refuses instead of allowing.
        #[serde(default)]
        deny: bool,
    },
    /// Requests signed with a TSIG key.
    Key {
        /// The key.
        name: KeyName,
        /// The entry refuses instead of allowing.
        #[serde(default)]
        deny: bool,
    },
    /// Every request.
    Any {
        /// The entry refuses instead of allowing.
        #[serde(default)]
        deny: bool,
    },
    // WP13.0: principals of a realm, for updates signed with GSS-TSIG (identity plan
    // section 3.5). Matched by WP13.2's signer; until then no request carries a principal,
    // so the entry matches nothing.
    /// Requests signed with GSS-TSIG by a principal of a realm.
    Kerberos {
        /// The realm.
        realm: Realm,
        /// A pattern the principal's name (without the realm) must match: `*` is any run
        /// of characters, so `*$` is every computer account. Absent: every principal of
        /// the realm.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        principal: Option<String>,
        /// Only clients in this prefix.
        #[schema(value_type = Option<String>, example = "192.0.2.0/24")]
        #[serde(
            default,
            with = "text::option",
            skip_serializing_if = "Option::is_none"
        )]
        from: Option<IpNet>,
        /// The entry refuses instead of allowing.
        #[serde(default)]
        deny: bool,
    },
    // WP13.0: end.
}

// WP13.0: the rules of an entry.
impl AclEntry {
    /// Checks an entry: a Kerberos entry's principal pattern is 1 to 256 characters
    /// without `@` or control characters.
    ///
    /// # Errors
    ///
    /// [`crate::error::InvalidValue`] naming the rule broken.
    pub fn validate(&self) -> Result<(), crate::error::InvalidValue> {
        if let AclEntry::Kerberos {
            principal: Some(pattern),
            ..
        } = self
        {
            identity::check_principal_pattern(pattern)?;
        }
        Ok(())
    }
}
// WP13.0: end.

/// A named access list for transfers, updates, recursion and queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Acl {
    /// Identifier.
    pub id: AclId,
    /// A unique name, 1 to 64 characters.
    pub name: String,
    /// The entries, in order.
    pub entries: Vec<AclEntry>,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Acl {
    /// Whether a request from `client`, signed with `key` if any, is allowed: the first
    /// matching entry decides; no match refuses. A Kerberos entry matches a request signed
    /// with GSS-TSIG only ([`Acl::allows_principal`]); a request without a principal passes
    /// it by.
    pub fn allows(&self, client: IpAddr, key: Option<&KeyName>) -> bool {
        for entry in &self.entries {
            match entry {
                AclEntry::Prefix { prefix, deny } if prefix.contains(&client) => return !deny,
                AclEntry::Key { name, deny } if key == Some(name) => return !deny,
                AclEntry::Any { deny } => return !deny,
                _ => {}
            }
        }
        false
    }

    // WP13.0: the decision for a request signed with GSS-TSIG (identity plan section 3.5).
    /// Whether a request from `client` signed with GSS-TSIG by `principal` is allowed: the
    /// first matching entry decides (a prefix entry by the address, a Kerberos entry by
    /// the realm, the pattern and the prefix, `any` always; a key entry never matches a
    /// GSS-TSIG request); no match refuses.
    pub fn allows_principal(&self, client: IpAddr, principal: &PrincipalName) -> bool {
        for entry in &self.entries {
            match entry {
                AclEntry::Prefix { prefix, deny } if prefix.contains(&client) => return !deny,
                AclEntry::Kerberos {
                    realm,
                    principal: pattern,
                    from,
                    deny,
                } if realm == principal.realm()
                    && pattern
                        .as_deref()
                        .is_none_or(|pattern| identity::principal_matches(pattern, principal))
                    && from.is_none_or(|from| from.contains(&client)) =>
                {
                    return !deny;
                }
                AclEntry::Any { deny } => return !deny,
                _ => {}
            }
        }
        false
    }
    // WP13.0: end.

    /// What the list says of a request from `client`, signed with `key` if any: `Some(true)`
    /// when its first matching entry allows, `Some(false)` when it is a `deny`, `None` when
    /// no entry matches. [`Acl::allows`] is `decide(..) == Some(true)`.
    pub fn decide(&self, client: IpAddr, key: Option<&KeyName>) -> Option<bool> {
        self.entries.iter().find_map(|entry| match entry {
            AclEntry::Prefix { prefix, deny } if prefix.contains(&client) => Some(!deny),
            AclEntry::Key { name, deny } if key == Some(name) => Some(!deny),
            AclEntry::Any { deny } => Some(!deny),
            _ => None,
        })
    }

    /// What the list says of a request from `client` signed with GSS-TSIG by `principal`,
    /// as [`Acl::decide`] does for TSIG; [`Acl::allows_principal`] is
    /// `decide_principal(..) == Some(true)`.
    pub fn decide_principal(&self, client: IpAddr, principal: &PrincipalName) -> Option<bool> {
        self.entries.iter().find_map(|entry| match entry {
            AclEntry::Prefix { prefix, deny } if prefix.contains(&client) => Some(!deny),
            AclEntry::Kerberos {
                realm,
                principal: pattern,
                from,
                deny,
            } if realm == principal.realm()
                && pattern
                    .as_deref()
                    .is_none_or(|pattern| identity::principal_matches(pattern, principal))
                && from.is_none_or(|from| from.contains(&client)) =>
            {
                Some(!deny)
            }
            AclEntry::Any { deny } => Some(!deny),
            _ => None,
        })
    }
}

/// Whether several access lists together allow a request, "deny wins": a list whose first
/// matching entry is a `deny` refuses whatever the others say; otherwise one list that
/// allows is enough, and no match anywhere refuses. `decide` is [`Acl::decide`] or
/// [`Acl::decide_principal`] bound to the request. Zone transfers and dynamic updates
/// combine their lists this way.
pub fn lists_allow<'a>(
    lists: impl IntoIterator<Item = &'a Acl>,
    decide: impl Fn(&Acl) -> Option<bool>,
) -> bool {
    let mut allowed = false;
    for list in lists {
        match decide(list) {
            Some(false) => return false,
            Some(true) => allowed = true,
            None => {}
        }
    }
    allowed
}

/// A TSIG algorithm (RFC 8945). HMAC-SHA256 is the default; HMAC-SHA1 is accepted for
/// Windows DNS (risk R51).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum TsigAlgorithm {
    /// `hmac-sha256`.
    #[default]
    HmacSha256,
    /// `hmac-sha384`.
    HmacSha384,
    /// `hmac-sha512`.
    HmacSha512,
    /// `hmac-sha1`, for peers that know nothing better.
    HmacSha1,
}

impl TsigAlgorithm {
    /// The algorithm's name as it appears on the wire.
    pub const fn wire_name(self) -> &'static str {
        match self {
            TsigAlgorithm::HmacSha256 => "hmac-sha256",
            TsigAlgorithm::HmacSha384 => "hmac-sha384",
            TsigAlgorithm::HmacSha512 => "hmac-sha512",
            TsigAlgorithm::HmacSha1 => "hmac-sha1",
        }
    }
}

/// The metadata of a TSIG key; the secret is an operator secret in the vault with the
/// purpose [`TSIG_PURPOSE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct KeyMeta {
    /// Identifier.
    pub id: DnsKeyId,
    /// The key name, unique.
    pub name: KeyName,
    /// The algorithm.
    pub algorithm: TsigAlgorithm,
    /// The secret in the vault.
    pub secret: SecretRef,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Creation.
    pub created: Stamp,
}

/// The role of a DNSSEC key.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    /// Key-signing key: signs the DNSKEY set; its DS stands in the parent.
    Ksk,
    /// Zone-signing key: signs everything else.
    Zsk,
    /// Combined signing key.
    Csk,
}

/// Where a DNSSEC key stands in its life (RFC 6781, RFC 7583).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    /// Generated, not published.
    Generated,
    /// The DNSKEY is published, nothing is signed with it yet.
    Published,
    /// It signs.
    Active,
    /// It no longer signs; the DNSKEY stays until caches have forgotten its signatures.
    Retired,
    /// Withdrawn.
    Removed,
}

/// The metadata of one DNSSEC key of a zone; the private key is a system secret in the
/// vault with the purpose [`DNSSEC_PURPOSE`] and never leaves the controllers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnssecKeyMeta {
    /// Identifier.
    pub id: DnsKeyId,
    /// The zone.
    pub zone: ZoneId,
    /// KSK, ZSK or CSK.
    pub role: KeyRole,
    /// The algorithm.
    pub algorithm: DnssecAlgorithm,
    /// The key tag (RFC 4034, appendix B).
    pub key_tag: u16,
    /// The public key as in the DNSKEY record.
    pub public_key: HexBytes,
    /// The private key in the vault.
    pub secret: SecretRef,
    /// The state.
    pub state: KeyState,
    /// Creation.
    pub created: Stamp,
    /// When the DNSKEY was published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<Timestamp>,
    /// When it started to sign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated: Option<Timestamp>,
    /// When it stopped signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired: Option<Timestamp>,
}

/// The signing state of one zone (`dns.sign_state`), kept by the signing service on the
/// controllers and never sent to nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SignState {
    /// The zone.
    pub zone: ZoneId,
    /// The keys.
    pub keys: Vec<DnssecKeyMeta>,
    /// The serial last signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_serial: Option<u32>,
    /// When the zone was last signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_signed: Option<Timestamp>,
    /// When the next re-signing is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_resign: Option<Timestamp>,
    // WP6.3: where the signer stands and what runs.
    /// The store revision whose changes the signed data includes: the signer watches the
    /// store from here after a restart or a change of leader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_revision: Option<Revision>,
    /// When the earliest signature of the zone expires (online and imported zones).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Timestamp>,
    /// The key rollover that runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollover_job: Option<JobId>,
}

// ---------------------------------------------------------------------------------------
// Block lists

/// Where a block list comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ListSource {
    /// Fetched by a controller from a URL the operator entered (P2-Q6).
    Url {
        /// The URL, `https://` or `http://`.
        url: String,
    },
    /// Uploaded by the operator.
    Upload,
}

/// The file format of a block list.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ListFormat {
    /// A hosts file (`0.0.0.0 ads.example.test`).
    Hosts,
    /// One domain per line.
    Domains,
}

/// What a blocked name answers (DNS-15); every blocked answer carries the extended error of
/// RFC 8914.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlockAction {
    /// NXDOMAIN.
    Nxdomain,
    /// NOERROR without data.
    Nodata,
    /// An address record of this address.
    Redirect {
        /// The address answered.
        #[schema(value_type = String, example = "192.0.2.80")]
        #[serde(with = "text")]
        address: IpAddr,
    },
}

/// What a list does with the names it holds.
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    /// The names and the names under them are blocked with the list's action.
    #[default]
    Block,
    /// The names and the names under them are never blocked, by any list or RPZ zone;
    /// the clients of its `exempt` prefixes are never blocked at all.
    Allow,
}

/// A block list (DNS-15, DNS-23).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BlockList {
    /// Identifier.
    pub id: BlockListId,
    /// A unique name, 1 to 64 characters.
    pub name: String,
    /// A block list or an allow list.
    #[serde(default)]
    pub kind: ListKind,
    /// Where it comes from.
    pub source: ListSource,
    /// The file format.
    pub format: ListFormat,
    /// How often a URL list is fetched, in hours (1 to 168).
    #[serde(default = "default_interval")]
    pub interval_hours: u16,
    /// What a blocked name answers.
    pub action: BlockAction,
    /// Whether the list is applied.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Clients exempt from the list (at most 1,000 prefixes): a block list does not block
    /// them; an allow list exempts them from every list and RPZ zone.
    #[schema(value_type = Vec<String>, example = json!(["192.0.2.10/32"]))]
    #[serde(default, with = "text::list", skip_serializing_if = "Vec::is_empty")]
    pub exempt: Vec<IpNet>,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

const fn default_interval() -> u16 {
    24
}

impl BlockList {
    /// Checks a list: the name, an `http` or `https` URL that names a host and carries no
    /// credentials (the secret of a fetch is never stored in a row; see
    /// [`crate::egress`]), an interval of 1 to 168 hours, at most 1,000 exempt prefixes.
    ///
    /// # Errors
    ///
    /// `dns.list.invalid` naming the field.
    pub fn validate(&self) -> Result<(), DnsError> {
        check_object_name(codes::LIST_INVALID, &self.name)?;
        if let ListSource::Url { url } = &self.source
            && let Err(refusal) = crate::egress::url_host(url)
        {
            return Err(DnsError::invalid(
                codes::LIST_INVALID,
                "source.url",
                &refusal.reason(),
            ));
        }
        if !(1..=168).contains(&self.interval_hours) {
            return Err(DnsError::invalid(
                codes::LIST_INVALID,
                "interval_hours",
                "1 to 168 hours",
            ));
        }
        if self.exempt.len() > 1_000 {
            return Err(DnsError::invalid(
                codes::LIST_INVALID,
                "exempt",
                "at most 1000 prefixes",
            ));
        }
        Ok(())
    }
}

/// One compiled version of a block list (`dns.list_versions`), distributed to the nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ListVersion {
    /// The list.
    pub list: BlockListId,
    /// The version, counting up from 1 per list.
    pub revision: u64,
    /// The compiled matcher (the format belongs to the policy engine, WP5.2).
    pub compiled: HexBytes,
    /// How many names it blocks.
    pub entries: u64,
    /// When the source was read.
    pub fetched: Timestamp,
    /// The HTTP entity tag of the fetched source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

// ---------------------------------------------------------------------------------------
// Journal

/// One record of a journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JournalRecord {
    /// The owner name.
    pub name: DnsName,
    /// The type.
    pub rtype: Rtype,
    /// The TTL.
    pub ttl: u32,
    /// The data.
    pub rdata: Rdata,
}

/// One serial step of a zone scope (`dns.journal`): what IXFR sends (RFC 1995). The journal
/// is bounded by entries and days; a request older than its first entry gets AXFR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JournalEntry {
    /// The zone.
    pub zone: ZoneId,
    /// The scope.
    pub scope: ScopeName,
    /// The serial before.
    pub from_serial: u32,
    /// The serial after.
    pub to_serial: u32,
    /// The store revision the step was planned against: the revision of the read view
    /// whose SOA the change replaced. A batch is committed only while that SOA is
    /// unchanged, so the value is strictly increasing per zone scope and below the
    /// revision that committed the step (which a batch cannot know before it commits).
    pub revision: Revision,
    /// When.
    pub at: Timestamp,
    /// Records removed.
    pub removed: Vec<JournalRecord>,
    /// Records added.
    pub added: Vec<JournalRecord>,
}

/// The last successful refresh of one secondary zone (`dns.transfer_state`), kept by the
/// leader's transfer service and never sent to nodes. The copy's expiry counts from
/// `refreshed` (RFC 1035 section 3.3.13), so it survives a restart and a change of leader;
/// it holds for the copy whose SOA has `serial`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStamp {
    /// The zone.
    pub zone: ZoneId,
    /// The serial of the copy the refresh confirmed or wrote.
    pub serial: u32,
    /// When the refresh succeeded.
    pub refreshed: Timestamp,
}

// ---------------------------------------------------------------------------------------
// Store tables

/// The tables of the `dns` namespace (plan section 3.2).
///
/// | Table | Key | Value |
/// |---|---|---|
/// | `dns.zones` | [`ZoneId`] | [`Zone`] |
/// | `dns.rrsets` | [`RrSetKey`] (zone, scope, name, type) | [`RrSet`] |
/// | `dns.views` | [`ViewId`] | [`View`] |
/// | `dns.forwarders` | [`ForwardRuleId`] | [`ForwardRule`] |
/// | `dns.acls` | [`AclId`] | [`Acl`] |
/// | `dns.keys.meta` | [`KeyName`] | [`KeyMeta`] |
/// | `dns.lists` | [`BlockListId`] | [`BlockList`] |
/// | `dns.list_versions` | ([`BlockListId`], version) | [`ListVersion`] |
/// | `dns.journal` | ([`ZoneId`], [`ScopeName`], [`Revision`]) | [`JournalEntry`] |
/// | `dns.sign_state` | [`ZoneId`] | [`SignState`] |
/// | `dns.trust_anchors` | [`DnsName`] (the zone) | [`TrustAnchor`] |
/// | `dns.ntas` | [`NtaId`] | [`NegativeTrustAnchor`] |
/// | `dns.ntas.by_zone` | ([`DnsName`], [`NtaId`]) | `()` |
/// | `dns.name_owners` | [`NameOwnerKey`] (zone, scope, name) | [`NameOwner`] |
/// | `dns.krb_accounts` | [`Realm`] | [`KrbAccount`] |
/// | `dns.transfer_state` | [`ZoneId`] | [`TransferStamp`] |
/// | `dns.journal_bytes` | ([`ZoneId`], [`ScopeName`]) | the bytes of the scope's journal entries |
pub mod tables {
    use super::{
        Acl, AclId, BlockList, BlockListId, DnsName, ForwardRule, ForwardRuleId, JournalEntry,
        KeyMeta, KeyName, KrbAccount, ListVersion, NameOwner, NameOwnerKey, NegativeTrustAnchor,
        NtaId, Realm, RrSet, RrSetKey, ScopeName, SignState, TransferStamp, TrustAnchor, View,
        ViewId, Zone, ZoneId,
    };
    use crate::{id::Revision, names::TableName, table::TableDef};

    /// Zones.
    pub static ZONES: TableDef<ZoneId, Zone> = TableDef::new("dns.zones");
    /// RRsets.
    pub static RRSETS: TableDef<RrSetKey, RrSet> = TableDef::new("dns.rrsets");
    /// Views.
    pub static VIEWS: TableDef<ViewId, View> = TableDef::new("dns.views");
    /// Forwarding rules.
    pub static FORWARDERS: TableDef<ForwardRuleId, ForwardRule> = TableDef::new("dns.forwarders");
    /// Access lists.
    pub static ACLS: TableDef<AclId, Acl> = TableDef::new("dns.acls");
    /// TSIG key metadata.
    pub static KEYS_META: TableDef<KeyName, KeyMeta> = TableDef::new("dns.keys.meta");
    /// Block lists.
    pub static LISTS: TableDef<BlockListId, BlockList> = TableDef::new("dns.lists");
    /// Compiled block list versions.
    pub static LIST_VERSIONS: TableDef<(BlockListId, u64), ListVersion> =
        TableDef::new("dns.list_versions");
    /// The serial history of each zone scope, for IXFR.
    pub static JOURNAL: TableDef<(ZoneId, ScopeName, Revision), JournalEntry> =
        TableDef::new("dns.journal");
    /// The signing state of each signed zone (controllers only).
    pub static SIGN_STATE: TableDef<ZoneId, SignState> = TableDef::new("dns.sign_state");
    // WP10.0: the recursive resolver's tables (recursion plan section 3.2).
    /// The trust anchors, one row per zone (DNS-13).
    pub static TRUST_ANCHORS: TableDef<DnsName, TrustAnchor> = TableDef::new("dns.trust_anchors");
    /// The negative trust anchors (RFC 7646).
    pub static NTAS: TableDef<NtaId, NegativeTrustAnchor> = TableDef::new("dns.ntas");
    /// The negative trust anchors by zone.
    pub static NTAS_BY_ZONE: TableDef<(DnsName, NtaId), ()> = TableDef::new("dns.ntas.by_zone");
    // WP10.0: end.
    // WP13.0: the owners of names and the Kerberos accounts (identity plan section 4.1).
    /// The owner of each name in a zone with ownership on, beside the RRsets it governs
    /// (section 3.6); written by the update path (WP13.2) and the Windows adapter (MIG-06).
    pub static NAME_OWNERS: TableDef<NameOwnerKey, NameOwner> = TableDef::new("dns.name_owners");
    /// The Kerberos account of each realm, metadata only (section 3.1); written by the
    /// controller's account service (WP13.3).
    pub static KRB_ACCOUNTS: TableDef<Realm, KrbAccount> = TableDef::new("dns.krb_accounts");
    // WP13.0: end.
    /// The last successful refresh of each secondary zone (controllers only).
    pub static TRANSFER_STATE: TableDef<ZoneId, TransferStamp> =
        TableDef::new("dns.transfer_state");

    /// The bytes of the journal entries of each zone scope, kept with every append and drop
    /// so that the journal is bounded by bytes without reading it (controllers only).
    pub static JOURNAL_BYTES: TableDef<(ZoneId, ScopeName), u64> =
        TableDef::new("dns.journal_bytes");

    /// The tables a node with the `dns` role receives through node sync: every table of the
    /// namespace except `dns.sign_state`, `dns.transfer_state` and `dns.journal_bytes`, which
    /// only the controllers read (plan section 3.2). Declared now and consumed by no
    /// node in Phase 2: the one node of Phase 2 runs the role in the controller's process
    /// and reads the store directly (plan section 2.10); the node-file feed is Phase 5. The
    /// trust anchors and
    /// the negative trust anchors are in it (recursion plan section 3.2), so a Phase 5 node
    /// validates with the same anchors. The name owners and the account metadata are in it
    /// (identity plan section 3.20): a Phase 5 `dns` node applies the ownership rules and
    /// accepts with the key versions the metadata names.
    pub static NODE_TABLES: [TableName; 14] = [
        TableName::from_static("dns.zones"),
        TableName::from_static("dns.rrsets"),
        TableName::from_static("dns.views"),
        TableName::from_static("dns.forwarders"),
        TableName::from_static("dns.acls"),
        TableName::from_static("dns.keys.meta"),
        TableName::from_static("dns.lists"),
        TableName::from_static("dns.list_versions"),
        TableName::from_static("dns.journal"),
        // WP10.0
        TableName::from_static("dns.trust_anchors"),
        TableName::from_static("dns.ntas"),
        TableName::from_static("dns.ntas.by_zone"),
        // WP13.0
        TableName::from_static("dns.name_owners"),
        TableName::from_static("dns.krb_accounts"),
    ];

    /// Every table of the namespace.
    pub fn all() -> [&'static TableName; 17] {
        [
            ZONES.name(),
            RRSETS.name(),
            VIEWS.name(),
            FORWARDERS.name(),
            ACLS.name(),
            KEYS_META.name(),
            LISTS.name(),
            LIST_VERSIONS.name(),
            JOURNAL.name(),
            SIGN_STATE.name(),
            // WP10.0
            TRUST_ANCHORS.name(),
            NTAS.name(),
            NTAS_BY_ZONE.name(),
            // WP13.0
            NAME_OWNERS.name(),
            KRB_ACCOUNTS.name(),
            TRANSFER_STATE.name(),
            JOURNAL_BYTES.name(),
        ]
    }
}

// ---------------------------------------------------------------------------------------
// Audit actions and events

/// The audit actions of the DNS module. Each change of the DNS configuration writes one in
/// the same batch as the change (IAM-18).
pub mod audit {
    use crate::audit::AuditAction;

    /// A zone was created.
    pub const ZONE_CREATE: AuditAction = AuditAction::from_static("dns.zone.create");
    /// A zone's settings changed.
    pub const ZONE_UPDATE: AuditAction = AuditAction::from_static("dns.zone.update");
    /// A zone was deleted.
    pub const ZONE_DELETE: AuditAction = AuditAction::from_static("dns.zone.delete");
    /// A zone file was exported (MIG-15).
    pub const ZONE_EXPORT: AuditAction = AuditAction::from_static("dns.zone.export");
    // WP14.0: the flip and the release of a zone (ADR 0034).
    /// A zone flipped between secondary and primary in place, with the counts by origin.
    pub const ZONE_FLIP: AuditAction = AuditAction::from_static("dns.zone.flip");
    /// The remaining frozen (`transfer`) names of a primary zone were released to `manual`
    /// or deleted, with the counts.
    pub const ZONE_RELEASE: AuditAction = AuditAction::from_static("dns.zone.release");
    /// Names that an account could take were made static, with the counts and the names.
    pub const ZONE_MAKE_STATIC: AuditAction = AuditAction::from_static("dns.zone.make_static");
    /// A takeover zone was compared with its run's domain controllers, with each one's state.
    pub const ZONE_COMPARE: AuditAction = AuditAction::from_static("dns.zone.compare");
    /// RRsets changed through the API or the UI (one batch).
    pub const RECORD_CHANGE: AuditAction = AuditAction::from_static("dns.record.change");
    /// RRsets were imported from a zone file.
    pub const RECORD_IMPORT: AuditAction = AuditAction::from_static("dns.record.import");
    /// The DNS actuator of IPAM changed RRsets.
    pub const RECORD_ACTUATE: AuditAction = AuditAction::from_static("dns.record.actuate");
    /// A TSIG key was created or imported.
    pub const KEY_CREATE: AuditAction = AuditAction::from_static("dns.key.create");
    /// A TSIG key was deleted.
    pub const KEY_DELETE: AuditAction = AuditAction::from_static("dns.key.delete");
    /// A DNSSEC key rollover started or moved on.
    pub const KEY_ROLLOVER: AuditAction = AuditAction::from_static("dns.key.rollover");
    /// A dynamic update was applied.
    pub const UPDATE_APPLY: AuditAction = AuditAction::from_static("dns.update.apply");
    /// A dynamic update was refused.
    pub const UPDATE_REFUSE: AuditAction = AuditAction::from_static("dns.update.refuse");
    /// A view was created.
    pub const VIEW_CREATE: AuditAction = AuditAction::from_static("dns.view.create");
    /// A view changed.
    pub const VIEW_UPDATE: AuditAction = AuditAction::from_static("dns.view.update");
    /// A view was deleted.
    pub const VIEW_DELETE: AuditAction = AuditAction::from_static("dns.view.delete");
    /// A forwarding rule was created.
    pub const FORWARDER_CREATE: AuditAction = AuditAction::from_static("dns.forwarder.create");
    /// A forwarding rule changed.
    pub const FORWARDER_UPDATE: AuditAction = AuditAction::from_static("dns.forwarder.update");
    /// A forwarding rule was deleted.
    pub const FORWARDER_DELETE: AuditAction = AuditAction::from_static("dns.forwarder.delete");
    /// An access list was created.
    pub const ACL_CREATE: AuditAction = AuditAction::from_static("dns.acl.create");
    /// An access list changed.
    pub const ACL_UPDATE: AuditAction = AuditAction::from_static("dns.acl.update");
    /// An access list was deleted.
    pub const ACL_DELETE: AuditAction = AuditAction::from_static("dns.acl.delete");
    /// A block list was created.
    pub const LIST_CREATE: AuditAction = AuditAction::from_static("dns.list.create");
    /// A block list changed.
    pub const LIST_UPDATE: AuditAction = AuditAction::from_static("dns.list.update");
    /// A block list was deleted.
    pub const LIST_DELETE: AuditAction = AuditAction::from_static("dns.list.delete");
    /// A new version of a block list was compiled.
    pub const LIST_COMPILE: AuditAction = AuditAction::from_static("dns.list.compile");
    /// A fetch of a block list was started by hand.
    pub const LIST_FETCH: AuditAction = AuditAction::from_static("dns.list.fetch");
    /// The file of an uploaded block list was handed in.
    pub const LIST_UPLOAD: AuditAction = AuditAction::from_static("dns.list.upload");
    /// A zone transfer in was started by hand.
    pub const TRANSFER_TRIGGER: AuditAction = AuditAction::from_static("dns.transfer.trigger");
    /// A node's cache was flushed.
    pub const CACHE_FLUSH: AuditAction = AuditAction::from_static("dns.cache.flush");
    /// A page of a node's query log was read (personal data, P2-Q7).
    pub const LOG_READ: AuditAction = AuditAction::from_static("dns.log.read");
    /// A node's query log was stopped (the kill switch).
    pub const LOG_STOP: AuditAction = AuditAction::from_static("dns.log.stop");
    /// A node's query log was started again.
    pub const LOG_START: AuditAction = AuditAction::from_static("dns.log.start");
    // WP6.1: zone transfers.
    /// A zone was transferred out (AXFR or IXFR) to a client: the client, the key and the
    /// serials.
    pub const ZONE_TRANSFER_OUT: AuditAction = AuditAction::from_static("dns.zone.transfer_out");
    /// A zone transfer in was written (secondary zones, the members of a catalog zone).
    pub const ZONE_TRANSFER_IN: AuditAction = AuditAction::from_static("dns.zone.transfer_in");

    // cache-browse: the listing of a node's cache.
    /// A page of a node's cache was read (the names clients asked, personal data, P2-Q7).
    pub const CACHE_READ: AuditAction = AuditAction::from_static("dns.cache.read");

    // WP6.3: the state changes of the signer and of rollovers.
    /// The signer started to sign a zone (its keys generated or taken up again).
    pub const DNSSEC_ENABLE: AuditAction = AuditAction::from_static("dns.dnssec.enable");
    /// The signer removed the rows it generated (the zone is unsigned or imported).
    pub const DNSSEC_DISABLE: AuditAction = AuditAction::from_static("dns.dnssec.disable");
    /// A DNSSEC key was generated, its private key in the vault.
    pub const DNSSEC_KEY_CREATE: AuditAction = AuditAction::from_static("dns.dnssec.key_create");
    /// A DNSSEC key changed its state (published, active, retired, removed).
    pub const DNSSEC_KEY_STATE: AuditAction = AuditAction::from_static("dns.dnssec.key_state");
    /// A step of a key rollover ran (started, waiting, finished).
    pub const DNSSEC_ROLLOVER: AuditAction = AuditAction::from_static("dns.dnssec.rollover");

    // dns-visibility: the blocking view.
    /// The figures of the blocking view were read from a node's query log (the names and
    /// the clients, personal data like the log).
    pub const BLOCKING_STATS: AuditAction = AuditAction::from_static("dns.blocking.stats");
    /// A node's block lists were paused (for some minutes or until resumed).
    pub const BLOCKING_PAUSE: AuditAction = AuditAction::from_static("dns.blocking.pause");
    /// The pause of a node's block lists was ended.
    pub const BLOCKING_RESUME: AuditAction = AuditAction::from_static("dns.blocking.resume");
    /// A name was added to an allow list from the blocking view.
    pub const BLOCKING_ALLOW: AuditAction = AuditAction::from_static("dns.blocking.allow");

    // WP10.0: the recursive resolver (recursion plan section 3.4).
    /// A trust anchor key was added by an operator.
    pub const TRUST_ANCHOR_ADD: AuditAction = AuditAction::from_static("dns.trust_anchor.add");
    /// A zone's trust anchor was removed by an operator.
    pub const TRUST_ANCHOR_REMOVE: AuditAction =
        AuditAction::from_static("dns.trust_anchor.remove");
    /// A trust anchor key changed its RFC 5011 state (by the trust anchor service,
    /// component `dns`).
    pub const TRUST_ANCHOR_STATE: AuditAction = AuditAction::from_static("dns.trust_anchor.state");
    /// An RFC 5011 refresh of a zone's trust anchor was started by hand.
    pub const TRUST_ANCHOR_REFRESH: AuditAction =
        AuditAction::from_static("dns.trust_anchor.refresh");
    /// A negative trust anchor was created.
    pub const NTA_CREATE: AuditAction = AuditAction::from_static("dns.nta.create");
    /// A negative trust anchor was deleted before its expiry.
    pub const NTA_DELETE: AuditAction = AuditAction::from_static("dns.nta.delete");
    /// A negative trust anchor expired (by the leader service).
    pub const NTA_EXPIRE: AuditAction = AuditAction::from_static("dns.nta.expire");
    /// A node's resolver was primed by hand.
    pub const RECURSION_PRIME: AuditAction = AuditAction::from_static("dns.recursion.prime");
    /// A node's infrastructure cache was flushed.
    pub const INFRA_FLUSH: AuditAction = AuditAction::from_static("dns.infra.flush");
    /// A node flushed its answer cache after a flood of unwanted answers (recursion plan
    /// section 2.1).
    pub const RECURSION_UNWANTED_FLUSH: AuditAction =
        AuditAction::from_static("dns.recursion.unwanted_flush");
    // WP10.0: end.

    // WP13.0: the Kerberos account and GSS-TSIG (identity plan section 3.11).
    /// A pre-staged computer account was taken over: its password changed, its keys
    /// derived and stored.
    pub const KRB_ACCOUNT_ADOPT: AuditAction = AuditAction::from_static("dns.krb.account.adopt");
    /// A keytab was imported: its AES keys stored, the file not kept.
    pub const KRB_ACCOUNT_IMPORT: AuditAction = AuditAction::from_static("dns.krb.account.import");
    /// The account's password was rotated (a new key version).
    pub const KRB_ACCOUNT_ROTATE: AuditAction = AuditAction::from_static("dns.krb.account.rotate");
    /// The self-test ran and failed, or its findings changed.
    pub const KRB_ACCOUNT_CHECK: AuditAction = AuditAction::from_static("dns.krb.account.check");
    /// The account and its keys were deleted from Tenko.
    pub const KRB_ACCOUNT_DELETE: AuditAction = AuditAction::from_static("dns.krb.account.delete");
    /// A TKEY negotiation was refused (the client, the reason, the principal when known;
    /// a client's first in the hour, the rest summarized, like `dns.update.refuse`).
    pub const GSS_REFUSE: AuditAction = AuditAction::from_static("dns.gss.refuse");
    // WP13.0: end.

    // WP13.4: the owner view (identity plan section 3.6).
    /// An administrator (or a migration adapter) gave a name of a zone an owner.
    pub const OWNER_ASSIGN: AuditAction = AuditAction::from_static("dns.owner.assign");
    /// An administrator released a name from its owner: the name is claimable again.
    pub const OWNER_RELEASE: AuditAction = AuditAction::from_static("dns.owner.release");
    // WP13.4: end.
    /// A takeover run's zone started to let the run's domain controllers transfer it without
    /// TSIG: the run, the list, the zone, the addresses.
    pub const TRANSFER_EXCEPTION_START: AuditAction =
        AuditAction::from_static("dns.transfer.exception_start");
    /// A takeover run's zone stopped letting the run's domain controllers transfer it without
    /// TSIG: the run, the list, the zone, the addresses.
    pub const TRANSFER_EXCEPTION_END: AuditAction =
        AuditAction::from_static("dns.transfer.exception_end");

    /// Every action of the module, for the contracts document and its test.
    pub const ALL: [&AuditAction; 68] = [
        &ZONE_CREATE,
        &ZONE_UPDATE,
        &ZONE_DELETE,
        &ZONE_EXPORT,
        // WP14.0
        &ZONE_FLIP,
        &ZONE_RELEASE,
        &ZONE_MAKE_STATIC,
        &ZONE_COMPARE,
        &RECORD_CHANGE,
        &RECORD_IMPORT,
        &RECORD_ACTUATE,
        &KEY_CREATE,
        &KEY_DELETE,
        &KEY_ROLLOVER,
        &UPDATE_APPLY,
        &UPDATE_REFUSE,
        &VIEW_CREATE,
        &VIEW_UPDATE,
        &VIEW_DELETE,
        &FORWARDER_CREATE,
        &FORWARDER_UPDATE,
        &FORWARDER_DELETE,
        &ACL_CREATE,
        &ACL_UPDATE,
        &ACL_DELETE,
        &LIST_CREATE,
        &LIST_UPDATE,
        &LIST_DELETE,
        &LIST_COMPILE,
        &LIST_FETCH,
        &LIST_UPLOAD,
        &TRANSFER_TRIGGER,
        &CACHE_FLUSH,
        &LOG_READ,
        &LOG_STOP,
        &LOG_START,
        &ZONE_TRANSFER_OUT,
        &ZONE_TRANSFER_IN,
        // cache-browse: the listing of a node's cache.
        &CACHE_READ,
        &DNSSEC_ENABLE,
        &DNSSEC_DISABLE,
        &DNSSEC_KEY_CREATE,
        &DNSSEC_KEY_STATE,
        &DNSSEC_ROLLOVER,
        // dns-visibility
        &BLOCKING_STATS,
        &BLOCKING_PAUSE,
        &BLOCKING_RESUME,
        &BLOCKING_ALLOW,
        // WP10.0
        &TRUST_ANCHOR_ADD,
        &TRUST_ANCHOR_REMOVE,
        &TRUST_ANCHOR_STATE,
        &TRUST_ANCHOR_REFRESH,
        &NTA_CREATE,
        &NTA_DELETE,
        &NTA_EXPIRE,
        &RECURSION_PRIME,
        &INFRA_FLUSH,
        &RECURSION_UNWANTED_FLUSH,
        // WP13.0
        &KRB_ACCOUNT_ADOPT,
        &KRB_ACCOUNT_IMPORT,
        &KRB_ACCOUNT_ROTATE,
        &KRB_ACCOUNT_CHECK,
        &KRB_ACCOUNT_DELETE,
        &GSS_REFUSE,
        // WP13.4
        &OWNER_ASSIGN,
        &OWNER_RELEASE,
        &TRANSFER_EXCEPTION_START,
        &TRANSFER_EXCEPTION_END,
    ];
}

/// The `kind` values of events on the [`TOPIC`] topic.
pub mod events {
    /// A zone or its records changed (data: the zone reference).
    pub const ZONE_CHANGED: &str = "dns.zone.changed";
    /// A zone's serial moved (data: the zone reference and the serial).
    pub const ZONE_SERIAL: &str = "dns.zone.serial";
    /// A zone transfer started, ended or failed.
    pub const TRANSFER: &str = "dns.transfer";
    /// A zone was signed, or signing failed.
    pub const SIGNING: &str = "dns.signing";
    // WP10.0: the recursive resolver (recursion plan section 3.4).
    /// A trust anchor key changed its state, or a trust anchor was added or removed (data:
    /// the zone, the key tag and the state).
    pub const TRUST_ANCHOR: &str = "dns.trust_anchor";
    /// A negative trust anchor was created, deleted or expired (data: the id and the zone).
    pub const NTA: &str = "dns.nta";
    // WP10.0: end.
}

// WP10.0: the health findings of the recursive resolver (recursion plan section 3.4).
/// The names of the health findings the recursive resolver adds to `GET /system/status`.
pub mod findings {
    /// Priming failed: no server of the root hints answered.
    pub const PRIMING_FAILED: &str = "dns.recursion.priming_failed";
    /// The root's DNSKEY set fails as expired or not yet valid: the clock is probably
    /// wrong (OPS-09).
    pub const VALIDATION_CLOCK: &str = "dns.validation.clock";
    /// Every root anchor is revoked or removed: the node cannot validate the root.
    pub const TRUST_ANCHOR_STALE: &str = "dns.trust_anchor.stale";
    /// A key waits for its add hold-down (informational).
    pub const TRUST_ANCHOR_PENDING: &str = "dns.trust_anchor.pending";
    /// A negative trust anchor is active (one finding each).
    pub const NTA_ACTIVE: &str = "dns.nta.active";
    /// A forwarding rule's upstream strips the DNSSEC records, so its answers are bogus.
    pub const FORWARDER_STRIPS_DNSSEC: &str = "dns.forwarder.strips_dnssec";

    // WP13.0: the findings of the Kerberos account and the acceptor (identity plan
    // section 3.10), raised by the self-test and the TKEY handler of later packages.
    /// The clock skew between the node and the KDC is above 60 s (OPS-09).
    pub const GSS_CLOCK_SKEW: &str = "dns.gss.clock_skew";
    /// A ticket named a key version Tenko does not hold: someone reset the password.
    pub const GSS_KVNO_UNKNOWN: &str = "dns.gss.kvno_unknown";
    /// The rotation of the account's password failed; alarms after two failures.
    pub const GSS_ROTATION_FAILED: &str = "dns.gss.rotation_failed";
    /// The self-test's AS exchange failed: the account is disabled, deleted or its
    /// password changed.
    pub const GSS_SELF_TEST_FAILED: &str = "dns.gss.self_test_failed";
    /// A service principal name of a node is missing from the account.
    pub const GSS_SPN_MISSING: &str = "dns.gss.spn_missing";
    /// A service principal name is held by another account as well.
    pub const GSS_SPN_DUPLICATE: &str = "dns.gss.spn_duplicate";
    /// The account's tickets come with RC4: `msDS-SupportedEncryptionTypes` is not 24.
    pub const GSS_WEAK_ETYPE: &str = "dns.gss.weak_etype";
    /// The context table of a node stays full: negotiations are refused.
    pub const GSS_CONTEXT_LIMIT: &str = "dns.gss.context_limit";
    // WP13.0: end.

    /// Every finding.
    pub const ALL: [&str; 14] = [
        PRIMING_FAILED,
        VALIDATION_CLOCK,
        TRUST_ANCHOR_STALE,
        TRUST_ANCHOR_PENDING,
        NTA_ACTIVE,
        FORWARDER_STRIPS_DNSSEC,
        // WP13.0
        GSS_CLOCK_SKEW,
        GSS_KVNO_UNKNOWN,
        GSS_ROTATION_FAILED,
        GSS_SELF_TEST_FAILED,
        GSS_SPN_MISSING,
        GSS_SPN_DUPLICATE,
        GSS_WEAK_ETYPE,
        GSS_CONTEXT_LIMIT,
    ];
}
// WP10.0: end.

// ---------------------------------------------------------------------------------------
// WP14.0: the flip and the release of a zone (Windows takeover plan section 2.6, ADR 0034)

/// `POST /dns/zones/{id}/flip`: turn a secondary zone into a primary zone in place, or a
/// primary zone back into a secondary of the named primaries (WP14.0 declares it; WP14.2
/// builds it). The body carries `to` and the values of the target kind:
/// `{"to": "primary", "soa": {...}, "ns": [...]}` or
/// `{"to": "secondary", "primaries": [...]}`.
///
/// A flip to primary keeps every record: the A, AAAA and DHCID RRsets at a name that holds
/// a DHCID RRset, and a PTR whose target is such a name, stay `transfer` (frozen for the
/// takeover); the apex SOA and NS become the operator's values; every other RRset becomes
/// `manual`, a static record that no computer account can claim. A flip to secondary makes
/// the next transfer replace every record with the copy's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "to", rename_all = "snake_case")]
pub enum ZoneFlip {
    /// To a primary zone.
    Primary {
        /// The SOA values of the primary zone: `mname` and `rname` are the operator's; the
        /// serial continues from the copy's.
        soa: SoaDefaults,
        /// The apex NS set of the primary zone, at least one name.
        ns: Vec<DnsName>,
    },
    /// To a secondary zone of these primaries.
    Secondary {
        /// The primaries, at least one.
        primaries: Vec<PrimaryServer>,
    },
}

impl ZoneFlip {
    /// The kind the zone has after the flip.
    pub const fn target(&self) -> ZoneKind {
        match self {
            Self::Primary { .. } => ZoneKind::Primary,
            Self::Secondary { .. } => ZoneKind::Secondary,
        }
    }

    /// Checks the request: a flip to primary names at least one NS and valid SOA values; a
    /// flip to secondary names at least one primary.
    ///
    /// # Errors
    ///
    /// `dns.zone.invalid` naming the field.
    pub fn validate(&self) -> Result<(), DnsError> {
        match self {
            Self::Primary { soa, ns } => {
                soa.validate()?;
                if ns.is_empty() {
                    return Err(DnsError::invalid(
                        codes::ZONE_INVALID,
                        "ns",
                        "a primary zone names at least one name server",
                    ));
                }
                for (index, name) in ns.iter().enumerate() {
                    if ns[..index].contains(name) {
                        return Err(DnsError::invalid(
                            codes::ZONE_INVALID,
                            "ns",
                            "a name server appears twice",
                        ));
                    }
                }
                Ok(())
            }
            Self::Secondary { primaries } => {
                if primaries.is_empty() {
                    return Err(DnsError::invalid(
                        codes::ZONE_INVALID,
                        "primaries",
                        "a secondary zone names at least one primary",
                    ));
                }
                Ok(())
            }
        }
    }
}

/// How many RRsets of a zone one origin owns after a flip, for the report and the audit
/// record `dns.zone.flip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FlipOriginCount {
    /// The origin.
    pub origin: Origin,
    /// Its RRsets in every scope of the zone.
    pub rrsets: u32,
}

/// The answer of a flip: the zone's kind afterwards, the serial it continues at, and the
/// RRsets by origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ZoneFlipReport {
    /// The zone.
    pub zone: ZoneId,
    /// The kind after the flip.
    pub kind: ZoneKind,
    /// The serial after the flip.
    pub serial: u32,
    /// The RRsets by origin after the flip.
    #[serde(default)]
    pub origins: Vec<FlipOriginCount>,
    /// The revision that committed the flip.
    pub revision: Revision,
}

/// `POST /dns/zones/{id}/release`: turn every remaining `transfer` RRset of a primary zone
/// into `manual`, or delete them, after listing them in a dry run (plan section 2.6). For
/// the names a takeover did not adopt because no mirrored lease or reservation stands
/// behind them. A catalog zone is refused (`dns.zone.flip.catalog`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ZoneRelease {
    /// Delete the frozen RRsets instead of releasing them to `manual`.
    #[serde(default)]
    pub delete: bool,
    /// List what would change and change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// The answer of a release: the names that were (or, in a dry run, would be) released or
/// deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ZoneReleaseReport {
    /// The zone.
    pub zone: ZoneId,
    /// Whether the RRsets were deleted rather than released to `manual`.
    pub deleted: bool,
    /// Whether nothing was changed.
    pub dry_run: bool,
    /// The owner names whose frozen RRsets the release touches.
    #[serde(default)]
    pub names: Vec<DnsName>,
    /// How many RRsets the release touches.
    pub rrsets: u32,
    /// The revision that committed the change; none for a dry run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<Revision>,
}

/// `POST /dns/zones/{id}/make-static`: make the names static that a flip of 0.0.12 or
/// 0.0.13, an approved Windows import or a released owner left open.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneMakeStatic {
    /// List what would change and change nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Also the `dynamic` RRsets at names without an owner.
    #[serde(default)]
    pub dynamic: bool,
    /// The digest of the list that the write closes; a dry run needs none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approve: Option<String>,
}

/// One RRset that [`ZoneMakeStatic`] changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeStatic {
    /// The RRset as it was read, before the change.
    pub rrset: RrSet,
    /// Its revision as it was read.
    pub revision: Revision,
    /// The owner that gets it; none for an RRset that becomes `manual`.
    pub owner: Option<PrincipalName>,
}

/// What [`ZoneMakeStatic`] did, or would do. Every count is a number of RRsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneMakeStaticReport {
    /// The zone.
    pub zone: ZoneId,
    /// Whether nothing was changed.
    pub dry_run: bool,
    /// The RRsets that become `manual`.
    pub rrsets: u32,
    /// The RRsets that become the `dynamic` ones of their name's owner.
    pub to_owner: u32,
    /// How many of both came from an approved Windows import.
    pub imported: u32,
    /// The `dynamic` RRsets at names without an owner that stay.
    pub left: u32,
    /// The open RRsets past one write, for the next one.
    pub more: u32,
    /// The digest of the list, for `approve`.
    pub digest: String,
    /// The RRsets that change.
    pub sets: Vec<MadeStatic>,
    /// The revision that committed the change; none when nothing was written.
    pub revision: Option<Revision>,
}

/// How a domain controller's zone compares with Tenko's copy (`POST .../compare`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompareState {
    /// The same records, by the compare's rules.
    Equal,
    /// Other records: the counts and the first differences say which.
    Differs,
    /// The controller refused the transfer: its transfer list does not name Tenko.
    Refused,
    /// No transfer from any of its addresses; `detail` says why.
    Failed,
    /// The compare's deadline ended before the controller was tried.
    #[default]
    NotTried,
}

/// The side that holds a record the other side does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompareSide {
    /// The domain controller.
    Controller,
    /// Tenko's copy.
    Tenko,
}

/// A record one side holds and the other does not, or holds with another TTL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompareDifference {
    /// The owner.
    pub name: DnsName,
    /// The type, as the zone file names it.
    #[serde(rename = "type")]
    pub rtype: String,
    /// The side that holds it.
    pub side: CompareSide,
    /// Its RRset's TTL on that side.
    pub ttl: u32,
    /// The data in presentation format, at most 255 characters.
    pub data: String,
}

/// One domain controller's result in a compare.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ControllerCompare {
    /// Its name in the run's plan.
    pub name: String,
    /// The address last tried: the one that answered, unless `failed`.
    #[schema(value_type = Option<String>)]
    pub address: Option<IpAddr>,
    /// The result.
    pub state: CompareState,
    /// The serial of its zone, when a transfer arrived.
    pub serial: Option<u32>,
    /// Why it is `refused` or `failed`.
    pub detail: Option<String>,
    /// Records only the controller holds.
    pub only_controller: u32,
    /// Records only Tenko's copy holds.
    pub only_tenko: u32,
    /// The first 50 differences, in name order.
    pub differences: Vec<CompareDifference>,
}

/// The answer of a compare: Tenko's copy against each domain controller of the zone's run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ZoneCompareReport {
    /// The zone.
    pub zone: ZoneId,
    /// The serial of Tenko's copy as compared.
    pub serial: Option<u32>,
    /// The store revision Tenko's copy was read at.
    pub revision: Revision,
    /// Whether every controller is `equal`.
    pub equal: bool,
    /// The controllers in the plan's order.
    pub controllers: Vec<ControllerCompare>,
}

#[cfg(test)]
mod tests;
