//! Scopes (`dhcp.scopes`, keyed by the IPAM prefix they serve), their explicit exclusion
//! ranges (`dhcp.exclusions`) and how full a scope is.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use tenko_core::{
    Action, ObjectKind, PrefixId, RequestCtx, Revision, Timestamp,
    audit::AuditDraft,
    codec::key::encode_key,
    dhcp::{
        BindingState, ClassId, DdnsPolicy, ExclusionId, ExclusionRange, Lease, LeaseTimes,
        OptionOwner, Scope, SharedNetworkId, audit, codes, scope_object,
        tables::{CLASSES, EXCLUSIONS, LEASES, POLICIES, POOLS, SCOPES, SHARED_NETWORKS},
    },
    ipam::{Prefix, RangeRole},
};
use tenko_ipam::tables::PREFIXES;
use tenko_store::{KeyRange, ReadView, ReadViewExt, WriteBatch};

use super::{
    ConfigError, ConfigResult, ConfigService, Planned, Written, check_expect, delete_option_set,
    image::build,
    live_prefix,
    load::{address_range, ranges_of, scope_data},
    refuse_held, refuse_overlapping, stamp, text,
};
use crate::image::ScopeImage;

/// A scope as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeRow {
    /// The scope.
    pub scope: Scope,
    /// The prefix it serves.
    pub prefix: Prefix,
    /// Its pools (live ranges of role `dhcp_pool`).
    pub pools: u32,
    /// Its active leases.
    pub leases: u64,
    /// The revision of the row.
    pub revision: Revision,
}

/// A new scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewScope {
    /// The prefix to serve.
    pub prefix: PrefixId,
    /// Whether it serves clients; true when none.
    pub enabled: Option<bool>,
    /// Lease times; the server's when none.
    pub lease: Option<LeaseTimes>,
    /// Authoritative; the server's setting when none.
    pub authoritative: Option<bool>,
    /// The server identifier.
    pub server_id: Option<IpAddr>,
    /// DDNS; the server's DDNS settings when none.
    pub ddns: Option<DdnsPolicy>,
    /// The shared network.
    pub shared_network: Option<SharedNetworkId>,
    /// Only clients an allow filter matches are served.
    pub restricted: bool,
    /// The classes it admits.
    pub classes: Vec<ClassId>,
    /// Free text.
    pub description: Option<String>,
    // WP9.1: the DHCPv6 settings of a scope on an IPv6 prefix.
    /// The DHCPv6 settings; none: the defaults.
    pub v6: Option<tenko_core::dhcp::Scope6Settings>,
}

/// Changes to a scope; the prefix does not change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeChange {
    /// Whether it serves clients.
    pub enabled: Option<bool>,
    /// Lease times.
    pub lease: Option<LeaseTimes>,
    /// Drop the scope's lease times (the server's apply).
    pub clear_lease: bool,
    /// Authoritative.
    pub authoritative: Option<bool>,
    /// The server identifier.
    pub server_id: Option<IpAddr>,
    /// DDNS.
    pub ddns: Option<DdnsPolicy>,
    /// The shared network; `Some(None)` leaves it.
    pub shared_network: Option<Option<SharedNetworkId>>,
    /// Only allowed clients are served.
    pub restricted: Option<bool>,
    /// The classes it admits.
    pub classes: Option<Vec<ClassId>>,
    /// Free text; an empty string clears it.
    pub description: Option<String>,
    // WP9.1: the DHCPv6 settings; `Some(None)` clears them.
    /// The DHCPv6 settings of a scope on an IPv6 prefix; `Some(None)` drops them.
    pub v6: Option<Option<tenko_core::dhcp::Scope6Settings>>,
}

/// An exclusion range as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionRow {
    /// The range.
    pub exclusion: ExclusionRange,
    /// The revision of the row.
    pub revision: Revision,
}

/// How full a scope is (IPAM-10).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Utilization {
    /// Pool addresses a client can hold: the dynamic ones (in a pool, not excluded) and the
    /// reserved ones.
    pub pool_size: u64,
    /// Dynamic pool addresses with an active lease.
    pub leased: u64,
    /// Pool addresses held by a reservation.
    pub reserved: u64,
    /// Dynamic pool addresses abandoned after a DECLINE or a conflict.
    pub abandoned: u64,
    /// Pool addresses free now.
    pub free: u64,
    /// `(pool_size - free) / pool_size`, 0 for an empty pool.
    pub utilization: f64,
}

pub(crate) fn scope_not_found(prefix: PrefixId) -> ConfigError {
    ConfigError::new(
        codes::SCOPE_NOT_FOUND,
        404,
        format!("prefix {prefix} has no DHCP scope"),
    )
    .param("prefix", prefix.to_string())
}

/// The detail of the refusal of a write that only a caller with the DHCP right over every
/// network may make: the server picks a scope by address alone, whatever VRF the caller's
/// grants cover, and writes its DDNS names into the zone the scope names.
pub(crate) const NEEDS_EVERYWHERE: &str = "switching a scope or its DDNS on, its shared \
     network, Interface-Id, DDNS zone or conflict rule, options 15/24, and resizing its \
     network need the DHCP right over all networks";

/// Refuses, for a caller without the DHCP right over every network, a change from `before`
/// to `after` that switches the scope or its DDNS on, or changes what selects the scope or
/// where its names go; the same value passes. Checked before validation and lookups, so the
/// refusal tells nothing of other objects.
fn refuse_limited(
    everywhere: bool,
    action: Action,
    before: &Scope,
    after: &Scope,
) -> ConfigResult<()> {
    let interface_id = |scope: &Scope| scope.v6.as_ref().and_then(|v6| v6.interface_id.clone());
    let changed = (after.enabled && !before.enabled)
        || after.shared_network != before.shared_network
        || interface_id(after) != interface_id(before)
        || after.ddns.forward_zone != before.ddns.forward_zone
        || after.ddns.conflict != before.ddns.conflict
        || (after.ddns.enabled && !before.ddns.enabled)
        || (after.ddns.reverse && !before.ddns.reverse);
    if everywhere || !changed {
        return Ok(());
    }
    Err(ConfigError::new("auth.out_of_scope", 403, NEEDS_EVERYWHERE)
        .param("action", action.as_str())
        .param("kind", ObjectKind::DhcpScope.as_str()))
}

/// The scope of a prefix with its revision.
pub(crate) fn scope_of(view: &dyn ReadView, prefix: PrefixId) -> ConfigResult<(Scope, Revision)> {
    view.get_typed(&SCOPES, &prefix)?
        .ok_or_else(|| scope_not_found(prefix))
}

/// Stages the scope of `prefix` at its revision with `cx` as its last change: a change of an
/// exclusion range is a change of the scope.
fn stamp_scope(
    view: &dyn ReadView,
    batch: &mut WriteBatch,
    cx: &RequestCtx,
    prefix: PrefixId,
) -> ConfigResult<()> {
    let (mut scope, revision) = scope_of(view, prefix)?;
    refuse_held(view, prefix, false)?;
    scope.updated = stamp(cx);
    batch.expect_typed(&SCOPES, &prefix, Some(revision));
    batch.put_typed(&SCOPES, &prefix, &scope)?;
    Ok(())
}

/// Stages the new exclusion range `first`-`last` of the scope of `cidr_row` with its audit
/// record.
fn stage_exclusion(
    batch: &mut WriteBatch,
    cx: &RequestCtx,
    cidr_row: &Prefix,
    (first, last): (IpAddr, IpAddr),
    id: ExclusionId,
    description: Option<String>,
) -> ConfigResult<ExclusionRange> {
    let exclusion = ExclusionRange {
        id,
        scope: cidr_row.id,
        first,
        last,
        description,
        created: stamp(cx),
    };
    exclusion.validate(cidr_row)?;
    let key = (cidr_row.id, id);
    batch.expect_typed(&EXCLUSIONS, &key, None);
    batch.put_typed(&EXCLUSIONS, &key, &exclusion)?;
    batch.audit(
        AuditDraft::success(audit::EXCLUSION_CREATE, vec![scope_object(cidr_row.id)])
            .with_source_ip(cx.source_ip)
            .with_context("exclusion", id.to_string())
            .with_context("range", format!("{first}-{last}")),
    );
    Ok(exclusion)
}

/// Checks that the shared network exists and stages the expectation of its version.
pub(crate) fn expect_shared_network(
    view: &dyn ReadView,
    batch: &mut WriteBatch,
    id: SharedNetworkId,
) -> ConfigResult<()> {
    let (_, revision) = view.get_typed(&SHARED_NETWORKS, &id)?.ok_or_else(|| {
        ConfigError::not_found(codes::SHARED_NETWORK_NOT_FOUND, "shared network", id)
    })?;
    batch.expect_typed(&SHARED_NETWORKS, &id, Some(revision));
    Ok(())
}

/// Checks that the classes exist and stages the expectation of their versions, so a class
/// deleted meanwhile makes the batch stale.
pub(crate) fn expect_classes(
    view: &dyn ReadView,
    batch: &mut WriteBatch,
    classes: &[ClassId],
) -> ConfigResult<()> {
    for id in classes {
        let (_, revision) = view
            .get_typed(&CLASSES, id)?
            .ok_or_else(|| ConfigError::not_found(codes::CLASS_NOT_FOUND, "class", id))?;
        batch.expect_typed(&CLASSES, id, Some(revision));
    }
    Ok(())
}

/// The active leases per scope.
fn active_leases(view: &dyn ReadView, range: KeyRange) -> ConfigResult<BTreeMap<PrefixId, u64>> {
    let mut counts = BTreeMap::new();
    for (_, lease, _) in view.scan_typed(&LEASES, range, usize::MAX, false)? {
        let lease: Lease = lease;
        if lease.state == BindingState::Active {
            *counts.entry(lease.scope).or_default() += 1;
        }
    }
    Ok(counts)
}

// WP9.4: the DHCPv6 leases per scope.
/// Adds the active DHCPv6 leases per scope to `counts`.
fn active_leases6(view: &dyn ReadView, counts: &mut BTreeMap<PrefixId, u64>) -> ConfigResult<()> {
    for (_, lease, _) in view.scan_typed(
        &tenko_core::dhcp::tables::LEASES6,
        KeyRange::all(),
        usize::MAX,
        false,
    )? {
        let lease: tenko_core::dhcp::Lease6 = lease;
        if lease.state == BindingState::Active {
            *counts.entry(lease.scope).or_default() += 1;
        }
    }
    Ok(())
}

/// The active DHCPv6 leases of a scope's network; none for an IPv4 network.
fn active_leases6_of(view: &dyn ReadView, prefix: &Prefix) -> ConfigResult<usize> {
    let ipnet::IpNet::V6(net) = prefix.cidr else {
        return Ok(0);
    };
    Ok(view
        .scan_typed(
            &tenko_core::dhcp::tables::LEASES6,
            address_range(prefix.vrf, net.network(), net.broadcast()),
            usize::MAX,
            false,
        )?
        .into_iter()
        .filter(|(_, lease, _)| {
            let lease: &tenko_core::dhcp::Lease6 = lease;
            lease.scope == prefix.id && lease.state == BindingState::Active
        })
        .count())
}

/// The leases of a scope's network.
pub(crate) fn leases_of(view: &dyn ReadView, prefix: &Prefix) -> ConfigResult<Vec<Lease>> {
    let ipnet::IpNet::V4(net) = prefix.cidr else {
        return Ok(Vec::new());
    };
    Ok(view
        .scan_typed(
            &LEASES,
            address_range(prefix.vrf, net.network(), net.broadcast()),
            usize::MAX,
            false,
        )?
        .into_iter()
        .map(|(_, lease, _)| lease)
        .filter(|lease: &Lease| lease.scope == prefix.id)
        .collect())
}

fn pool_count(view: &dyn ReadView, prefix: PrefixId) -> ConfigResult<u32> {
    let count = ranges_of(view, prefix)?
        .iter()
        .filter(|(range, _)| range.role == RangeRole::DhcpPool)
        .count();
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

fn row(
    view: &dyn ReadView,
    scope: Scope,
    revision: Revision,
    leases: u64,
) -> ConfigResult<Option<ScopeRow>> {
    let Some((prefix, _)) = view.get_typed(&PREFIXES, &scope.prefix)? else {
        return Ok(None);
    };
    Ok(Some(ScopeRow {
        pools: pool_count(view, scope.prefix)?,
        prefix,
        scope,
        leases,
        revision,
    }))
}

/// The number of addresses from `first` to `last`.
fn span(first: Ipv4Addr, last: Ipv4Addr) -> u64 {
    u64::from(u32::from(last)).saturating_sub(u64::from(u32::from(first))) + 1
}

/// The dynamic addresses of a pool: neither excluded nor the network or broadcast address.
pub(crate) fn dynamic_size(scope: &ScopeImage, first: Ipv4Addr, last: Ipv4Addr) -> u64 {
    let mut size = span(first, last);
    for (from, to) in &scope.excluded {
        let low = (*from).max(first);
        let high = (*to).min(last);
        if low <= high {
            size -= span(low, high);
        }
    }
    for edge in [scope.network.network(), scope.network.broadcast()] {
        if first <= edge
            && edge <= last
            && !scope.excluded.iter().any(|(a, b)| *a <= edge && edge <= *b)
        {
            size -= 1;
        }
    }
    size
}

impl ConfigService {
    /// Every scope, by network, with its pools and active leases.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn scopes(view: &dyn ReadView) -> ConfigResult<Vec<ScopeRow>> {
        let mut leases = active_leases(view, KeyRange::all())?;
        // WP9.4: a DHCPv6 scope counts its DHCPv6 leases.
        active_leases6(view, &mut leases)?;
        let mut rows = Vec::new();
        for (prefix, scope, revision) in
            view.scan_typed(&SCOPES, KeyRange::all(), usize::MAX, false)?
        {
            if let Some(row) = row(
                view,
                scope,
                revision,
                leases.get(&prefix).copied().unwrap_or(0),
            )? {
                rows.push(row);
            }
        }
        rows.sort_by_key(|row| {
            (
                row.prefix.cidr.network(),
                row.prefix.cidr.prefix_len(),
                row.scope.prefix,
            )
        });
        Ok(rows)
    }

    /// One scope.
    ///
    /// # Errors
    ///
    /// `dhcp.scope.not_found`, or the store's error.
    pub fn scope(view: &dyn ReadView, prefix: PrefixId) -> ConfigResult<ScopeRow> {
        let (scope, revision) = scope_of(view, prefix)?;
        let Some((cidr_row, _)) = view.get_typed(&PREFIXES, &prefix)? else {
            return Err(scope_not_found(prefix));
        };
        let leases = leases_of(view, &cidr_row)?
            .iter()
            .filter(|lease| lease.state == BindingState::Active)
            .count()
            // WP9.4: and the DHCPv6 leases of an IPv6 network.
            + active_leases6_of(view, &cidr_row)?;
        row(
            view,
            scope,
            revision,
            u64::try_from(leases).unwrap_or(u64::MAX),
        )?
        .ok_or_else(|| scope_not_found(prefix))
    }

    /// Creates the scope of a prefix. `everywhere`: as for
    /// [`ConfigService::create_scope_with`].
    ///
    /// # Errors
    ///
    /// `ipam.not_found` for a missing prefix, `dhcp.scope.exists`, `dhcp.scope.not_network`,
    /// `dhcp.scope.invalid`, `dhcp.lease_times.invalid`, `dhcp.ddns.invalid`,
    /// `dhcp.shared_network.not_found`, `dhcp.class.not_found`, 403 `auth.out_of_scope` for
    /// a scope only a caller `everywhere` may create, or a store or job error.
    pub async fn create_scope(
        &self,
        cx: &RequestCtx,
        new: NewScope,
        everywhere: bool,
    ) -> ConfigResult<(Scope, Written)> {
        self.create_scope_with(cx, new, &[], everywhere).await
    }

    /// Creates the scope of a prefix with its exclusion ranges (`first`, `last`) in one
    /// batch: the checks and audit records of [`ConfigService::create_scope`] and of
    /// [`ConfigService::create_exclusion`] for each range, so that the scope never exists
    /// without them. `everywhere`: the caller holds the DHCP right over every network; a
    /// caller without it creates a scope switched off, outside a shared network, with no
    /// Interface-Id and with the server's DDNS zone, conflict rule and switches.
    ///
    /// # Errors
    ///
    /// The codes of [`ConfigService::create_scope`], `dhcp.exclusion.invalid`, and 403
    /// `auth.out_of_scope` for a scope only a caller `everywhere` may create.
    pub async fn create_scope_with(
        &self,
        cx: &RequestCtx,
        new: NewScope,
        exclusions: &[(IpAddr, IpAddr)],
        everywhere: bool,
    ) -> ConfigResult<(Scope, Written)> {
        self.execute_write(cx, |view| {
            let (prefix, prefix_revision) = live_prefix(view, new.prefix)?;
            refuse_held(view, new.prefix, true)?;
            if view.get_typed(&SCOPES, &new.prefix)?.is_some() {
                return Err(ConfigError::new(
                    codes::SCOPE_EXISTS,
                    409,
                    format!("{} has a DHCP scope already", prefix.cidr),
                )
                .param("prefix", prefix.cidr.to_string()));
            }
            let settings = Self::settings(view)?.settings;
            let now = stamp(cx);
            let scope = Scope {
                prefix: new.prefix,
                enabled: new.enabled.unwrap_or(true),
                lease: new.lease,
                authoritative: new.authoritative,
                server_id: new.server_id,
                ddns: new.ddns.clone().unwrap_or_else(|| settings.ddns.clone()),
                shared_network: new.shared_network,
                restricted: new.restricted,
                classes: new.classes.clone(),
                description: text(new.description.as_deref()),
                // WP9.1: the DHCPv6 settings.
                v6: new.v6.clone(),
                created: now.clone(),
                updated: now,
            };
            let default = Scope {
                enabled: false,
                ddns: settings.ddns,
                shared_network: None,
                v6: None,
                ..scope.clone()
            };
            refuse_limited(everywhere, Action::Create, &default, &scope)?;
            // After the rights refusal: a limited caller learns nothing of another network's job.
            if scope.enabled {
                refuse_overlapping(view, prefix.cidr)?;
            }
            scope.validate(&prefix)?;
            // Slice 8 follow-ups: no `replace` under Hardened, the server's default included.
            self.refuse_replace(view, Some(&scope.ddns), "ddns")?;
            let mut batch = WriteBatch::for_request(cx);
            batch.expect_typed(&PREFIXES, &new.prefix, Some(prefix_revision));
            batch.expect_typed(&SCOPES, &new.prefix, None);
            if let Some(network) = scope.shared_network {
                expect_shared_network(view, &mut batch, network)?;
            }
            expect_classes(view, &mut batch, &scope.classes)?;
            batch.put_typed(&SCOPES, &new.prefix, &scope)?;
            batch.audit(
                AuditDraft::success(audit::SCOPE_CREATE, vec![scope_object(new.prefix)])
                    .with_source_ip(cx.source_ip)
                    .with_context("cidr", prefix.cidr.to_string()),
            );
            for &range in exclusions {
                stage_exclusion(
                    &mut batch,
                    cx,
                    &prefix,
                    range,
                    ExclusionId::generate(),
                    None,
                )?;
            }
            Ok(Planned::write(
                scope.clone(),
                batch,
                format!("create the DHCP scope of {}", prefix.cidr),
                vec![scope_object(new.prefix)],
            ))
        })
        .await
    }

    /// Changes a scope; with `expect`, only the row at that revision. `everywhere`: as for
    /// [`ConfigService::create_scope_with`].
    ///
    /// # Errors
    ///
    /// `dhcp.scope.not_found`, the validation codes of [`ConfigService::create_scope`],
    /// 412 when `expect` is stale, 403 `auth.out_of_scope` for a change only a caller
    /// `everywhere` may make, or a store or job error.
    pub async fn update_scope(
        &self,
        cx: &RequestCtx,
        prefix: PrefixId,
        change: ScopeChange,
        expect: Option<Revision>,
        everywhere: bool,
    ) -> ConfigResult<(Scope, Option<Written>)> {
        self.execute(cx, |view| {
            let (before, revision) = scope_of(view, prefix)?;
            check_expect(expect, revision)?;
            let (cidr_row, prefix_revision) = live_prefix(view, prefix)?;
            let on = change.enabled == Some(true) || change.authoritative == Some(true);
            refuse_held(view, prefix, on)?;
            let mut after = before.clone();
            if let Some(enabled) = change.enabled {
                after.enabled = enabled;
            }
            if change.clear_lease {
                after.lease = None;
            }
            if let Some(lease) = change.lease {
                after.lease = Some(lease);
            }
            if let Some(authoritative) = change.authoritative {
                after.authoritative = Some(authoritative);
            }
            if let Some(server_id) = change.server_id {
                after.server_id = Some(server_id);
            }
            if let Some(ddns) = &change.ddns {
                after.ddns.clone_from(ddns);
            }
            if let Some(network) = change.shared_network {
                after.shared_network = network;
            }
            if let Some(restricted) = change.restricted {
                after.restricted = restricted;
            }
            if let Some(classes) = &change.classes {
                after.classes.clone_from(classes);
            }
            if let Some(description) = &change.description {
                after.description = text(Some(description));
            }
            // WP9.1: the DHCPv6 settings.
            if let Some(v6) = &change.v6 {
                after.v6.clone_from(v6);
            }
            refuse_limited(everywhere, Action::Update, &before, &after)?;
            // After the rights refusal, as in `create_scope_with`.
            if !before.enabled && after.enabled {
                refuse_overlapping(view, cidr_row.cidr)?;
            }
            if let Some(ddns) = &change.ddns {
                // Slice 8 follow-ups: no `replace` under Hardened.
                self.refuse_replace(view, Some(ddns), "ddns")?;
            }
            after.validate(&cidr_row)?;
            if after == before {
                return Ok(Planned::nothing(after));
            }
            after.updated = stamp(cx);
            let mut batch = WriteBatch::for_request(cx);
            batch.expect_typed(&SCOPES, &prefix, Some(revision));
            batch.expect_typed(&PREFIXES, &prefix, Some(prefix_revision));
            if let Some(network) = after.shared_network {
                expect_shared_network(view, &mut batch, network)?;
            }
            expect_classes(view, &mut batch, &after.classes)?;
            batch.put_typed(&SCOPES, &prefix, &after)?;
            batch.audit(
                AuditDraft::success(audit::SCOPE_UPDATE, vec![scope_object(prefix)])
                    .with_source_ip(cx.source_ip)
                    .with_context("cidr", cidr_row.cidr.to_string()),
            );
            Ok(Planned::write(
                after.clone(),
                batch,
                format!("change the DHCP scope of {}", cidr_row.cidr),
                vec![scope_object(prefix)],
            ))
        })
        .await
    }

    /// Deletes a scope with its exclusions, the settings and option sets of its pools, its
    /// policies and their option sets, and its own option set; the prefix and its ranges
    /// stay.
    ///
    /// # Errors
    ///
    /// `dhcp.scope.not_found`, 412 when `expect` is stale, or a store or job error.
    pub async fn delete_scope(
        &self,
        cx: &RequestCtx,
        prefix: PrefixId,
        expect: Option<Revision>,
    ) -> ConfigResult<Written> {
        let ((), written) = self
            .execute_write(cx, |view| {
                let (_, revision) = scope_of(view, prefix)?;
                check_expect(expect, revision)?;
                refuse_held(view, prefix, true)?;
                let cidr = view
                    .get_typed(&PREFIXES, &prefix)?
                    .map_or_else(|| prefix.to_string(), |(row, _)| row.cidr.to_string());
                let mut batch = WriteBatch::for_request(cx);
                batch.expect_typed(&SCOPES, &prefix, Some(revision));
                batch.delete_typed(&SCOPES, &prefix);
                delete_option_set(view, &mut batch, OptionOwner::Scope(prefix))?;
                for (key, _, revision) in view.scan_typed(
                    &EXCLUSIONS,
                    KeyRange::prefix(encode_key(&prefix)),
                    usize::MAX,
                    false,
                )? {
                    batch.expect_typed(&EXCLUSIONS, &key, Some(revision));
                    batch.delete_typed(&EXCLUSIONS, &key);
                }
                for (range, _) in ranges_of(view, prefix)? {
                    if let Some((_, revision)) = view.get_typed(&POOLS, &range.id)? {
                        batch.expect_typed(&POOLS, &range.id, Some(revision));
                        batch.delete_typed(&POOLS, &range.id);
                    }
                    delete_option_set(view, &mut batch, OptionOwner::Pool(range.id))?;
                }
                for (id, policy, revision) in
                    view.scan_typed(&POLICIES, KeyRange::all(), usize::MAX, false)?
                {
                    if policy.scope == Some(prefix) {
                        batch.expect_typed(&POLICIES, &id, Some(revision));
                        batch.delete_typed(&POLICIES, &id);
                        delete_option_set(view, &mut batch, OptionOwner::Policy(id))?;
                    }
                }
                batch.audit(
                    AuditDraft::success(audit::SCOPE_DELETE, vec![scope_object(prefix)])
                        .with_source_ip(cx.source_ip)
                        .with_context("cidr", cidr.clone()),
                );
                Ok(Planned::write(
                    (),
                    batch,
                    format!("delete the DHCP scope of {cidr}"),
                    vec![scope_object(prefix)],
                ))
            })
            .await?;
        Ok(written)
    }

    /// The explicit exclusion ranges of a scope, by first address.
    ///
    /// # Errors
    ///
    /// `dhcp.scope.not_found`, or the store's error.
    pub fn exclusions(view: &dyn ReadView, prefix: PrefixId) -> ConfigResult<Vec<ExclusionRow>> {
        scope_of(view, prefix)?;
        let mut rows: Vec<ExclusionRow> = view
            .scan_typed(
                &EXCLUSIONS,
                KeyRange::prefix(encode_key(&prefix)),
                usize::MAX,
                false,
            )?
            .into_iter()
            .map(|(_, exclusion, revision)| ExclusionRow {
                exclusion,
                revision,
            })
            .collect();
        rows.sort_by_key(|row| (row.exclusion.first, row.exclusion.last, row.exclusion.id));
        Ok(rows)
    }

    /// Adds an exclusion range to a scope, which records the change on the scope.
    ///
    /// # Errors
    ///
    /// `dhcp.scope.not_found`, `dhcp.exclusion.invalid`, or a store or job error.
    pub async fn create_exclusion(
        &self,
        cx: &RequestCtx,
        prefix: PrefixId,
        first: IpAddr,
        last: IpAddr,
        description: Option<String>,
    ) -> ConfigResult<(ExclusionRange, Written)> {
        let id = ExclusionId::generate();
        self.execute_write(cx, |view| {
            let mut batch = WriteBatch::for_request(cx);
            stamp_scope(view, &mut batch, cx, prefix)?;
            let (cidr_row, _) = live_prefix(view, prefix)?;
            let description = text(description.as_deref());
            let exclusion =
                stage_exclusion(&mut batch, cx, &cidr_row, (first, last), id, description)?;
            Ok(Planned::write(
                exclusion.clone(),
                batch,
                format!(
                    "exclude {first}-{last} from the DHCP scope of {}",
                    cidr_row.cidr
                ),
                vec![scope_object(prefix)],
            ))
        })
        .await
    }

    /// Deletes an exclusion range, which records the change on its scope.
    ///
    /// # Errors
    ///
    /// `dhcp.scope.not_found`, `dhcp.exclusion.not_found`, 412 when `expect` is stale, or a
    /// store or job error.
    pub async fn delete_exclusion(
        &self,
        cx: &RequestCtx,
        prefix: PrefixId,
        id: ExclusionId,
        expect: Option<Revision>,
    ) -> ConfigResult<Written> {
        let ((), written) = self
            .execute_write(cx, |view| {
                let mut batch = WriteBatch::for_request(cx);
                stamp_scope(view, &mut batch, cx, prefix)?;
                let (exclusion, revision) =
                    view.get_typed(&EXCLUSIONS, &(prefix, id))?.ok_or_else(|| {
                        ConfigError::not_found(codes::EXCLUSION_NOT_FOUND, "exclusion range", id)
                    })?;
                check_expect(expect, revision)?;
                batch.expect_typed(&EXCLUSIONS, &(prefix, id), Some(revision));
                batch.delete_typed(&EXCLUSIONS, &(prefix, id));
                batch.audit(
                    AuditDraft::success(audit::EXCLUSION_DELETE, vec![scope_object(prefix)])
                        .with_source_ip(cx.source_ip)
                        .with_context("exclusion", id.to_string())
                        .with_context("range", format!("{}-{}", exclusion.first, exclusion.last)),
                );
                Ok(Planned::write(
                    (),
                    batch,
                    format!(
                        "delete the exclusion {}-{}",
                        exclusion.first, exclusion.last
                    ),
                    vec![scope_object(prefix)],
                ))
            })
            .await?;
        Ok(written)
    }

    /// How full a scope is now, from its image (built as if the scope were enabled) and the
    /// leases of its network.
    ///
    /// # Errors
    ///
    /// `dhcp.scope.not_found`, or the store's error.
    pub fn utilization(
        view: &dyn ReadView,
        prefix: PrefixId,
        now: Timestamp,
    ) -> ConfigResult<Utilization> {
        let mut data = scope_data(view, prefix)?;
        let Some(scope) = data.scopes.get_mut(&prefix) else {
            return Err(scope_not_found(prefix));
        };
        scope.enabled = true;
        let built = build(&data);
        let Some(image) = built.image.scope(prefix) else {
            // A prefix that is not an IPv4 network has no pools to count.
            return Ok(Utilization {
                pool_size: 0,
                leased: 0,
                reserved: 0,
                abandoned: 0,
                free: 0,
                utilization: 0.0,
            });
        };
        let reserved_at = |addr: Ipv4Addr| built.image.reserved_at(prefix, addr).is_some();
        let mut pool_size = 0;
        let mut reserved = 0;
        for pool in &image.pools {
            pool_size += dynamic_size(image, pool.first, pool.last);
        }
        for reservation in built
            .image
            .reservations()
            .iter()
            .filter(|r| r.scope == prefix)
        {
            if image.pool_of(reservation.addr).is_some() {
                reserved += 1;
                if image.is_excluded(reservation.addr) {
                    pool_size += 1;
                }
            }
        }
        let (mut leased, mut abandoned) = (0, 0);
        let row = data.prefixes.get(&prefix).cloned();
        if let Some(row) = row {
            for lease in leases_of(view, &row)? {
                if !image.is_dynamic(lease.addr) || reserved_at(lease.addr) {
                    continue;
                }
                match lease.state {
                    BindingState::Active if lease.ends > now => leased += 1,
                    BindingState::Abandoned => abandoned += 1,
                    _ => {}
                }
            }
        }
        let used = leased + reserved + abandoned;
        let free = pool_size.saturating_sub(used);
        #[allow(clippy::cast_precision_loss, reason = "a ratio for display")]
        let utilization = if pool_size == 0 {
            0.0
        } else {
            (pool_size - free) as f64 / pool_size as f64
        };
        Ok(Utilization {
            pool_size,
            leased,
            reserved,
            abandoned,
            free,
            utilization,
        })
    }
}

// WP9.4: how full a DHCPv6 scope is.
/// How full a DHCPv6 scope is: the figures of [`Utilization`] over addresses of 128 bits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Utilization6 {
    /// Pool addresses a client can hold: the dynamic ones and the reserved ones.
    pub pool_size: u128,
    /// Dynamic pool addresses with an active lease.
    pub leased: u64,
    /// Pool addresses held by a reservation.
    pub reserved: u64,
    /// Dynamic pool addresses abandoned after a DECLINE.
    pub abandoned: u64,
    /// Pool addresses free now.
    pub free: u128,
    /// `(pool_size - free) / pool_size`, 0 for an empty pool.
    pub utilization: f64,
    /// The scope's delegation pools, when it has any (WP9.4).
    pub pd: Option<PdUtilization>,
}

// WP9.4: the delegation pools of a DHCPv6 scope.
/// How full the delegation pools of a DHCPv6 scope are, counted in prefixes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PdUtilization {
    /// The delegation pools.
    pub pools: u32,
    /// The prefixes they may delegate (those an exclusion touches taken out).
    pub pool_size: u128,
    /// The prefixes bound now.
    pub leased: u64,
    /// The prefixes free now.
    pub free: u128,
    /// `leased / pool_size`, 0 without a prefix.
    pub utilization: f64,
}

/// The dynamic addresses of a DHCPv6 pool: neither excluded nor the Subnet-Router anycast
/// address.
fn dynamic_size6(scope: &crate::v6::image::Scope6Image, first: Ipv6Addr, last: Ipv6Addr) -> u128 {
    let span = |first: Ipv6Addr, last: Ipv6Addr| {
        u128::from(last)
            .saturating_sub(u128::from(first))
            .saturating_add(1)
    };
    let mut size = span(first, last);
    for (from, to) in &scope.excluded {
        let low = (*from).max(first);
        let high = (*to).min(last);
        if low <= high {
            size = size.saturating_sub(span(low, high));
        }
    }
    let anycast = scope.network.network();
    if first <= anycast
        && anycast <= last
        && !scope
            .excluded
            .iter()
            .any(|(a, b)| *a <= anycast && anycast <= *b)
    {
        size = size.saturating_sub(1);
    }
    size
}

impl ConfigService {
    /// How full a DHCPv6 scope is now, from its image (built as if the scope were enabled)
    /// and the DHCPv6 leases of its network; none for a scope on an IPv4 prefix.
    ///
    /// # Errors
    ///
    /// `dhcp.scope.not_found`, or the store's error.
    pub fn utilization6(
        view: &dyn ReadView,
        prefix: PrefixId,
        now: Timestamp,
    ) -> ConfigResult<Option<Utilization6>> {
        let mut data = scope_data(view, prefix)?;
        let Some(scope) = data.scopes.get_mut(&prefix) else {
            return Err(scope_not_found(prefix));
        };
        scope.enabled = true;
        let Some(row) = data.prefixes.get(&prefix).cloned() else {
            return Ok(None);
        };
        let ipnet::IpNet::V6(net) = row.cidr else {
            return Ok(None);
        };
        let built = build(&data);
        let image6 = built.image.v6();
        let Some(image) = image6.scope(prefix) else {
            return Ok(Some(Utilization6 {
                pool_size: 0,
                leased: 0,
                reserved: 0,
                abandoned: 0,
                free: 0,
                utilization: 0.0,
                pd: None,
            }));
        };
        let mut pool_size: u128 = image
            .pools
            .iter()
            .map(|pool| dynamic_size6(image, pool.first, pool.last))
            .fold(0, u128::saturating_add);
        let mut reserved = 0u64;
        for reservation in image6.reservations().iter().filter(|r| r.scope == prefix) {
            if image.pool_of(reservation.addr).is_some() {
                reserved += 1;
                if image.is_excluded(reservation.addr) {
                    pool_size = pool_size.saturating_add(1);
                }
            }
        }
        let (mut leased, mut abandoned, mut delegated) = (0u64, 0u64, 0u64);
        for (_, lease, _) in view.scan_typed(
            &tenko_core::dhcp::tables::LEASES6,
            address_range(row.vrf, net.network(), net.broadcast()),
            usize::MAX,
            false,
        )? {
            let lease: tenko_core::dhcp::Lease6 = lease;
            let addr = lease.addr6();
            if lease.kind == tenko_core::dhcp::Lease6Kind::Pd {
                if lease.scope == prefix
                    && lease.is_bound(now)
                    && image.pd_pool_of(addr, lease.prefix_len).is_some()
                {
                    delegated += 1;
                }
                continue;
            }
            if lease.scope != prefix
                || !image.is_dynamic(addr)
                || image6.reserved_at(prefix, addr).is_some()
            {
                continue;
            }
            match lease.state {
                BindingState::Active if lease.ends > now => leased += 1,
                BindingState::Abandoned => abandoned += 1,
                _ => {}
            }
        }
        let used = u128::from(leased) + u128::from(reserved) + u128::from(abandoned);
        let free = pool_size.saturating_sub(used);
        #[allow(clippy::cast_precision_loss, reason = "a ratio for display")]
        let utilization = if pool_size == 0 {
            0.0
        } else {
            (pool_size - free) as f64 / pool_size as f64
        };
        Ok(Some(Utilization6 {
            pool_size,
            leased,
            reserved,
            abandoned,
            free,
            utilization,
            pd: pd_figures(image, delegated),
        }))
    }
}

/// The figures of a DHCPv6 scope's delegation pools with `delegated` prefixes bound; none
/// without a delegation pool.
fn pd_figures(image: &crate::v6::image::Scope6Image, delegated: u64) -> Option<PdUtilization> {
    if image.pd_pools.is_empty() {
        return None;
    }
    let pool_size = image
        .pd_pools
        .iter()
        .map(|pool| image.delegable_count(pool))
        .fold(0, u128::saturating_add);
    let free = pool_size.saturating_sub(u128::from(delegated));
    #[allow(clippy::cast_precision_loss, reason = "a ratio for display")]
    let utilization = if pool_size == 0 {
        0.0
    } else {
        ((pool_size - free) as f64 / pool_size as f64).min(1.0)
    };
    Some(PdUtilization {
        pools: u32::try_from(image.pd_pools.len()).unwrap_or(u32::MAX),
        pool_size,
        leased: delegated,
        free,
        utilization,
    })
}
