//! Step 1 of the takeover job (`migrate.takeover.check`): what must hold for a scope before
//! anything is written. It reads and refuses; it writes nothing, so a restart runs it again.
//! The adoption step and the commit consume what it returns, [`Checked`], and expect its
//! revisions in every batch they write, so a change of the scope or of a zone the job writes
//! (a flip back to secondary, a signing change) fails them instead of being written over.
//!
//! | Refused | Code |
//! |---|---|
//! | an IPv6 scope | `migrate.takeover.diff` (`family`) |
//! | open loss entries, a row to decide | `migrate.takeover.losses`, `migrate.takeover.diff` |
//! | a reservation row to create or update (the prepare has not written it) | `migrate.takeover.diff` (the count and the first 20 addresses) |
//! | an option row under which a client of the scope gets another value from Tenko than from Windows, or a value from one side alone, each client's most specific level winning; not a value Tenko holds and cannot compare (octets, routes), whose row stays | `migrate.takeover.diff` (the count and the first 20 rows, as `scope:3`, `server:6`, `192.0.2.10:3`) |
//! | a filter row: the scope restricted on one side alone, an entry to deny, and on a restricted scope an entry to allow | `migrate.takeover.diff` (with the option rows, as `restricted`, `deny 00:00:5e:00:53:20`) |
//! | DDNS settings other than Windows' while Windows updates DNS for the scope | `migrate.takeover.diff` (with the option rows, as `ddns`) |
//! | Tenko's scope missing, switched on, or authoritative | `dhcp.scope.not_found`, `migrate.takeover.scope_enabled`, `migrate.takeover.diff` (`authoritative`) |
//! | a scope wider than [`MIN_PREFIX`] | `migrate.takeover.diff` (`prefix`) |
//! | a mirror of the scope not in the window, or a push with another configuration than the window bound | `migrate.run.binding` (`missing`, `hash`) |
//! | a window mirror without a push on this node | `migrate.takeover.not_fresh` |
//! | an active scope of the window the plan leaves out | `migrate.takeover.scope_left` |
//! | a push of the scope read more than [`CLOCK_SECS`] off Tenko's clock | `migrate.takeover.clock` |
//! | the run's domain zone not primary or not flipped by the run | `migrate.takeover.zone` |
//! | with DDNS on, the zone the scope's names go to (its DDNS settings', else its domain option's) or its PTRs, when it is not primary or takes no DHCP updates under the profile | `migrate.takeover.zone` (`not_primary`, `no_dhcp_updates`) |
//! | a signed forward zone, or a signed zone the PTR of an address of the scope goes to | `migrate.takeover.signed_zone` |
//! | a relayed scope whose relay sent nothing within [`RELAY_SEEN_SECS`] | `migrate.takeover.relay` |
//!
//! Tenko's own server options and deny entries give no row (plan section 2.5) and refuse
//! nothing.

use std::collections::{BTreeMap, BTreeSet};

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use tenko_auth::settings::Profile;
use tenko_core::{
    Coded, CodedError, MirrorId, NodeId, PrefixId, Revision, Timestamp,
    dhcp::{
        codes::SCOPE_NOT_FOUND,
        tables::{SCOPES, SETTINGS},
    },
    dns::{
        DnsName, DnssecMode, PrincipalName, Realm, RecordData, RrSetKey, ScopeName, Zone, ZoneId,
        ZoneKind,
        tables::{RRSETS, ZONES},
    },
    migrate::{codes, plan::TakeoverPlan, run::RunRecord, tables},
};
use tenko_dhcp::config::{ConfigError, image, load};
use tenko_dns::placement::{NoPlace, Zones, ptr_place};
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use crate::mirror::{
    DiffAction, DiffKind, MirrorError, MirrorService, ScopeDiff, service::NewestLeases,
};

/// How far a push's reading time (the source's clock) may be from its reception (Tenko's
/// clock). The read and the upload count against it too; the lab measures them (V7).
pub const CLOCK_SECS: u64 = 60;

/// How recent a relayed packet of the scope must be for its relay to count as pointed at
/// Tenko (plan section 2.17: ten minutes).
pub const RELAY_SEEN_SECS: u64 = 600;

/// The widest scope a takeover takes. The check places the PTR of every address one at a
/// time (65,534 for a /16), and a /16 is the widest block one octet-boundary reverse zone
/// below its /8 holds.
pub const MIN_PREFIX: u8 = 16;

/// The most addresses or rows a refusal of the diff names; it gives the count too.
pub(crate) const SHOWN: usize = 20;

/// What step 1 found for one scope: the rows the job writes, at the revisions it read them,
/// and the inputs the adoption needs besides the push. The job engine stores it as the step's
/// output, which the adoption step and the commit read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checked {
    /// Tenko's scope (switched off, not authoritative).
    pub scope: PrefixId,
    /// The scope row's revision.
    pub scope_rev: Revision,
    /// The run's domain zone, where the adopted names live: its id, apex and zone row
    /// revision. None: no records are adopted, only leases.
    pub forward: Option<(ZoneId, DnsName, Revision)>,
    /// Each zone that answers the PTR of an address of the scope (a reverse zone or an RFC 2317
    /// block zone), with its zone row revision.
    pub reverse: BTreeMap<ZoneId, Revision>,
    /// IPAM's frozen RFC 2317 zones (`tenko_ipam::dns::plan::frozen_zones`), which the PTR
    /// placement takes as an input.
    pub frozen: BTreeSet<ZoneId>,
    /// The principals whose updates count as the source DHCP servers' own: the computer
    /// accounts (`HOST$@REALM`) of the scope's own servers.
    pub writers: BTreeSet<PrincipalName>,
    /// The scope's window mirrors: its mirror and, for a pair, the partner.
    pub mirrors: Vec<MirrorId>,
    /// `[dhcp.decline] hold_secs`, the hold of a declined lease's row.
    pub decline_hold_secs: u32,
    /// The node that writes the rows.
    pub node: NodeId,
}

/// What the check reads besides the store.
pub struct CheckInput<'a> {
    /// The mirror service: the scope's diff, made in the check's view, the newest pushes held
    /// on this node and the clock. The caller holds its read of a stored snapshot
    /// ([`MirrorService::reading`]) across the call. That permit bounds snapshot decodes; it
    /// does not order pushes: one may land between the view and the in-memory read, and every
    /// such case refuses or is caught by the window's bound hash.
    pub service: &'a MirrorService,
    /// The run the job belongs to; its window is set.
    pub run: &'a RunRecord,
    /// The run's plan.
    pub plan: &'a TakeoverPlan,
    /// The mirror the scope is taken over from.
    pub mirror: MirrorId,
    /// The scope.
    pub scope: IpNet,
    /// When the DHCP role last dropped a trusted relayed packet for a switched-off scope, by
    /// relay entry (`relay`) and link (T2's `RelayReport`).
    pub relay_seen: &'a dyn Fn(IpNet, IpNet) -> Option<Timestamp>,
    /// `[dhcp.decline] hold_secs`.
    pub decline_hold_secs: u32,
    /// The node that writes the rows.
    pub node: NodeId,
}

/// A refusal with the params its code documents.
fn refuse(code: &'static str, detail: String, params: &[(&str, String)]) -> MirrorError {
    let error = ConfigError::new(code, 409, detail);
    params
        .iter()
        .fold(error, |error, (key, value)| error.param(key, value.clone()))
        .into()
}

fn diff_item(item: &str) -> MirrorError {
    let (code, item) = (codes::TAKEOVER_DIFF, item.to_owned());
    MirrorError::Takeover { code, item }
}

/// The prepare's and the takeover's rule for a scope's diff: no open loss entry and no row
/// to decide.
pub(crate) fn ready(diff: &ScopeDiff) -> Result<(), MirrorError> {
    if diff.losses_open > 0 {
        let (scope, count) = (diff.scope, diff.losses_open);
        return Err(MirrorError::Losses { scope, count });
    }
    let decide = diff
        .rows
        .iter()
        .find(|row| row.action == DiffAction::Decide);
    decide.map_or(Ok(()), |row| Err(diff_item(&row.item)))
}

/// The diff item Tenko's switched-off scope is refused for: one that answers as
/// authoritative, or one wider than [`MIN_PREFIX`].
fn scope_item(authoritative: Option<bool>, cidr: Ipv4Net) -> Option<&'static str> {
    if authoritative != Some(false) {
        Some("authoritative")
    } else if cidr.prefix_len() < MIN_PREFIX {
        Some("prefix")
    } else {
        None
    }
}

fn signed(zone: &Zone) -> Result<(), MirrorError> {
    if zone.dnssec.mode == DnssecMode::Off {
        return Ok(());
    }
    let detail = format!("{}: a takeover adopts no name in a signed zone", zone.name);
    let params = [("zone", zone.name.as_str().to_owned())];
    Err(refuse(codes::TAKEOVER_SIGNED_ZONE, detail, &params))
}

/// The most characters of a `NetBIOS` computer name.
const NETBIOS_LEN: usize = 15;

/// The computer accounts of the scope's own servers, the plan servers the run names for
/// `mirrors`, `HOST$@REALM`: the first label of each name cut to the 15 characters of a
/// `NetBIOS` name, in upper case as Windows names computer accounts (`PrincipalName` compares
/// case-sensitively; lab row V10 checks the case a ticket carries, and a miss fails safe: the
/// name is skipped `owned_other`). The realm is the plan's, else its domain's. Two plan
/// servers whose names cut to one account name neither: that account is at most one of them,
/// and leaving both out only skips their names, where naming the wrong one would adopt
/// another's.
// Accepted residual (owner decisions): a compromised server or a stolen exporter token can get
// adopted, and later deleted, the DHCID names in the run's forward zone whose only A is an
// address of the scope, transferred (frozen) names included, which carry no owner. The name's
// DHCID must verify for the pushed client, but the push names that client and the DHCID is
// public, so this binds nothing a push cannot claim. That is the power Windows DHCP has at
// lease expiry.
fn writers(plan: &TakeoverPlan, run: &RunRecord, mirrors: &[MirrorId]) -> BTreeSet<PrincipalName> {
    let realm = (plan.kerberos.as_ref()).map_or(plan.domain.as_str(), |kerberos| &kerberos.realm);
    let Ok(realm) = Realm::new(realm) else {
        return BTreeSet::new();
    };
    let account = |name: &str| {
        let host: String = name
            .split('.')
            .next()
            .unwrap_or_default()
            .chars()
            .take(NETBIOS_LEN)
            .collect();
        PrincipalName::new(vec![format!("{}$", host.to_uppercase())], realm.clone()).ok()
    };
    let mut counts: BTreeMap<PrincipalName, usize> = BTreeMap::new();
    for server in plan
        .dhcp_servers
        .iter()
        .filter_map(|server| account(server.name.as_str()))
    {
        *counts.entry(server).or_default() += 1;
    }
    (run.mirrors.iter())
        .filter(|entry| mirrors.contains(&entry.mirror))
        .filter_map(|entry| account(entry.server.as_str()))
        .filter(|server| counts.get(server) == Some(&1))
        .collect()
}

/// Checks `input.scope` for its takeover job (the module's table).
///
/// # Errors
///
/// The codes of the module's table, and a store error.
#[allow(
    clippy::result_large_err,
    reason = "the job step's seam takes the coded error as it is"
)]
pub fn check(view: &dyn ReadView, input: &CheckInput<'_>) -> Result<Checked, CodedError> {
    checked(view, input).map_err(|error| error.to_coded_error())
}

#[allow(
    clippy::too_many_lines,
    reason = "the checks of one step, read top to bottom"
)]
fn checked(view: &dyn ReadView, input: &CheckInput<'_>) -> Result<Checked, MirrorError> {
    let (run, plan, now) = (input.run, input.plan, input.service.now());
    let IpNet::V4(cidr) = input.scope else {
        return Err(diff_item("family"));
    };
    // The diff in this view, so its verdict and the revisions below are of one state.
    let (diff, _) = input.service.diff_in(view, input.mirror, input.scope)?;
    agreed(&diff)?;
    let not_found = || {
        ConfigError::new(SCOPE_NOT_FOUND, 404, format!("{cidr} has no DHCP scope"))
            .param("prefix", cidr.to_string())
    };
    let prefix = diff.tenko_scope.ok_or_else(not_found)?;
    let (scope, scope_rev) = view.get_typed(&SCOPES, &prefix)?.ok_or_else(not_found)?;
    if scope.enabled {
        let (code, item) = (codes::TAKEOVER_SCOPE_ENABLED, cidr.to_string());
        return Err(MirrorError::Takeover { code, item });
    }
    let served = tenko_ipam::takeover::served(view)?;
    if !tenko_ipam::takeover::answering(&served, input.scope, Some(prefix), true).is_empty() {
        let detail = tenko_ipam::takeover::answered_detail(input.scope);
        let refusal = ConfigError::new(codes::TAKEOVER_SCOPE_ENABLED, 409, detail);
        return Err(refusal.param("item", cidr.to_string()).into());
    }
    if let Some(item) = scope_item(scope.authoritative, cidr) {
        return Err(diff_item(item));
    }
    let mirrors: Vec<MirrorId> = std::iter::once(diff.mirror).chain(diff.partner).collect();
    window(view, input.service, (run, plan), &mirrors)?;

    // The zones: the run's domain zone; every zone a PTR of the scope goes to.
    let zones = view.scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?;

    let revisions: BTreeMap<ZoneId, Revision> = zones
        .iter()
        .map(|(id, _, revision)| (*id, *revision))
        .collect();
    let forward = zones.iter().find(|(_, zone, _)| zone.name == plan.domain);
    let forward = match forward {
        None => None,
        Some((id, zone, revision)) => {
            let reason = if zone.kind != ZoneKind::Primary {
                Some("not_primary")
            } else if zone.created.by.delegation() != Some(run.id) {
                Some("not_flipped")
            } else {
                None
            };
            if let Some(reason) = reason {
                let detail = format!(
                    "{}: the takeover adopts names only in a zone the run flipped to primary",
                    zone.name
                );
                let params = [
                    ("zone", zone.name.as_str().to_owned()),
                    ("reason", reason.to_owned()),
                ];
                return Err(refuse(codes::TAKEOVER_ZONE, detail, &params));
            }
            signed(zone)?;
            Some((*id, zone.name.clone(), *revision))
        }
    };
    let frozen = tenko_ipam::dns::plan::frozen_zones(view)?;
    let placement = Zones::new(zones.into_iter().map(|(_, zone, _)| zone));
    let rows = |key: &RrSetKey| -> Result<Option<Vec<RecordData>>, MirrorError> {
        match view.get_typed(&RRSETS, key)? {
            Some((set, _)) => Ok(Some(set.records().map_err(|error| {
                MirrorError::Dhcp(ConfigError::from_coded(error.to_coded_error()))
            })?)),
            None => Ok(None),
        }
    };
    let mut reverse = BTreeMap::new();
    let mut elsewhere = BTreeSet::new();
    for addr in cidr.hosts() {
        let place = ptr_place(&rows, &placement, &frozen, addr.into(), &ScopeName::DEFAULT)?;
        match place {
            Ok((zone, _)) if !reverse.contains_key(&zone) => {
                // `ptr_place` places only in a zone it was given.
                if let Some(found) = placement.get(zone) {
                    signed(found)?;
                }
                reverse.insert(zone, revisions[&zone]);
            }
            Err(NoPlace::NotPrimary(zone)) => {
                elsewhere.insert(zone);
            }
            _ => {}
        }
    }
    names(view, prefix, reverse.keys().chain(&elsewhere))?;

    relayed(view, cidr, input, now)?;
    Ok(Checked {
        scope: prefix,
        scope_rev,
        forward,
        reverse,
        frozen,
        writers: writers(plan, run, &mirrors),
        mirrors,
        decline_hold_secs: input.decline_hold_secs,
        node: input.node,
    })
}

/// Whether `push` was read more than [`CLOCK_SECS`] off Tenko's clock at its reception.
pub(crate) fn skewed(push: &NewestLeases) -> bool {
    let skew = (push.received.saturating_since(push.taken_at))
        .max(push.taken_at.saturating_since(push.received));
    skew.as_secs() > CLOCK_SECS
}

/// The prepare's rule for a scope's diff ([`ready`]), and no reservation row the prepare has
/// not written: one would go unserved once the source is silenced. A removal is the run's
/// stale row of a reservation the source dropped: it does not block, and Tenko serves it
/// until the scope is prepared again.
fn reservations(diff: &ScopeDiff) -> Result<(), MirrorError> {
    ready(diff)?;
    let mut unwritten: Vec<&str> = (diff.rows.iter())
        .filter(|row| row.kind == DiffKind::Reservation)
        .filter(|row| {
            matches!(
                row.action,
                // No reservation row is an attach (it stays in the API); kept so one would block.
                DiffAction::Create | DiffAction::Update | DiffAction::Attach
            )
        })
        .map(|row| row.item.as_str())
        .collect();
    unwritten.sort_by_key(|item| item.parse::<std::net::IpAddr>().ok());
    if !unwritten.is_empty() {
        let (count, items) = (
            unwritten.len(),
            unwritten[..unwritten.len().min(SHOWN)].join(","),
        );
        return Err(MirrorError::Unwritten { count, items });
    }
    Ok(())
}

/// [`reservations`], and no row under which Tenko would answer or name a client otherwise
/// than Windows does (`ScopeDiff::unlike`): the prepare writes no option and no filter, and
/// nobody else would tell that a person forgot one. A missing scope has its own refusal. The
/// notice runs it again per scope.
pub(crate) fn agreed(diff: &ScopeDiff) -> Result<(), MirrorError> {
    reservations(diff)?;
    let (rows, count) = (&diff.unlike, diff.unlike.len());
    if rows.is_empty() || diff.tenko_scope.is_none() {
        return Ok(());
    }
    let shown = &rows[..count.min(SHOWN)];
    let detail = format!(
        "Tenko would not serve {} as Windows does, {count} rows of its diff: {}. `scope:3` is option 3 of the scope, `server:6` option 6 of the server, an address before a code the option of that reservation; `restricted`, `allow` and `deny` are the MAC filters, `ddns` the DNS updates. Set each in Tenko as the diff shows it for Windows, then start the takeover again",
        diff.scope,
        shown.join(", ")
    );
    let params = [("item", shown.join(",")), ("count", count.to_string())];
    Err(refuse(codes::TAKEOVER_DIFF, detail, &params))
}

/// Every zone the names of Tenko's switched-off scope `prefix` go to takes DHCP updates under
/// the profile, or its clients would lose their names: the forward zone as the DDNS worker
/// chooses it, and the zones of its PTRs, `reverse`. The notice runs it again, since a change
/// of the profile moves no zone's revision.
pub(crate) fn names<'a>(
    view: &dyn ReadView,
    prefix: PrefixId,
    reverse: impl IntoIterator<Item = &'a ZoneId>,
) -> Result<(), MirrorError> {
    let image = image::build(&load::scope_data(view, prefix)?).image;
    let Some(scope) = image.disabled(prefix).filter(|scope| scope.ddns.enabled) else {
        return Ok(());
    };
    let domain = (scope.domain.as_ref())
        .and_then(|value| std::str::from_utf8(&value.data.0).ok())
        .and_then(|text| DnsName::new(text.trim_end_matches('\0')).ok());
    let reverse: BTreeSet<ZoneId> = (reverse.into_iter().copied())
        .filter(|_| scope.ddns.reverse)
        .collect();
    let allows = (view.get_typed(&tenko_auth::model::SETTINGS, &())?)
        .is_none_or(|(settings, _)| matches!(settings.profile, Profile::Home | Profile::Lab));
    let mut closed = Vec::new();
    for (id, zone, _) in view.scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)? {
        let forward = match scope.ddns.forward_zone {
            Some(chosen) => chosen == id,
            None => domain.as_ref() == Some(&zone.name),
        };
        if !forward && !reverse.contains(&id) {
            continue;
        }
        let (reason, act) = if zone.kind != ZoneKind::Primary {
            ("not_primary", "make it a primary zone of Tenko")
        } else if !zone.update.dhcp_allowed(allows) {
            ("no_dhcp_updates", "allow DHCP updates on it")
        } else {
            continue;
        };
        closed.push((!forward, zone.name, reason, act));
    }
    // The forward zone first; the text names every zone, so that one round sets them all.
    closed.sort();
    let Some((_, first, reason, _)) = closed.first() else {
        return Ok(());
    };
    let acts: Vec<String> = (closed.iter())
        .map(|(_, zone, _, act)| format!("{zone} ({act})"))
        .collect();
    let detail = format!(
        "Tenko's DHCP server may not write the names of the scope's clients in the zones they go to: {}, then start the takeover again",
        acts.join(", ")
    );
    let params = [
        ("zone", first.as_str().to_owned()),
        ("reason", (*reason).to_owned()),
    ];
    Err(refuse(codes::TAKEOVER_ZONE, detail, &params))
}

/// The window's rules for a scope of `mirrors` (its mirror and partner): each bound by the
/// window, a push of every window mirror held here with the bound configuration, those of
/// `mirrors` read within [`CLOCK_SECS`] of Tenko's clock, and every scope the window's
/// servers hold active in the plan. The notice runs it again over every window mirror.
pub(crate) fn window(
    view: &dyn ReadView,
    service: &MirrorService,
    (run, plan): (&RunRecord, &TakeoverPlan),
    mirrors: &[MirrorId],
) -> Result<(), MirrorError> {
    let now = service.now();
    // The window: its mirrors bound, a push of each held here, every active scope planned.
    let window = run
        .window
        .as_ref()
        .map_or(&[][..], |window| &window.mirrors[..]);
    let binding = |reason: &str, mirror: MirrorId| {
        let server = (run.mirrors.iter().find(|run| run.mirror == mirror))
            .map_or_else(|| mirror.to_string(), |run| run.server.to_string());
        let detail = format!("the window does not bind {server} to this configuration ({reason})");
        let params = [("reason", reason.to_owned()), ("server", server)];
        refuse(codes::RUN_BINDING, detail, &params)
    };
    if let Some(mirror) = mirrors
        .iter()
        .find(|mirror| window.iter().all(|bound| bound.mirror != **mirror))
    {
        return Err(binding("missing", *mirror));
    }
    let mut active = BTreeSet::new();
    for bound in window {
        let (row, _) = (view.get_typed(&tables::MIRRORS, &bound.mirror)?)
            .ok_or(MirrorError::NotFound(bound.mirror))?;
        let (stored, _) = (view.get_typed(&tables::SNAPSHOTS, &bound.mirror)?)
            .ok_or(MirrorError::NoSnapshot(bound.mirror))?;
        let newest = service.newest(bound.mirror, row.token).ok_or_else(|| {
            let detail = format!(
                "no push of the mirror {} reached this node lately",
                row.name
            );
            let age = (row.last_push).map_or_else(
                || "none".to_owned(),
                |at| now.saturating_since(at).as_secs().to_string(),
            );
            let params = [("id", bound.mirror.to_string()), ("age", age)];
            refuse(codes::TAKEOVER_NOT_FRESH, detail, &params)
        })?;
        if stored.hash != bound.hash || newest.hash != bound.hash.0 {
            return Err(binding("hash", bound.mirror));
        }
        let scopes = stored.envelope.dhcp.scopes.iter();
        active.extend(scopes.filter(|scope| scope.active).map(|scope| scope.cidr));
        if !mirrors.contains(&bound.mirror) {
            continue;
        }
        if skewed(&newest) {
            let detail = format!(
                "the server of the mirror {} read its push at {}, and Tenko received it at {}: more than {CLOCK_SECS} s apart; set both clocks right",
                row.name, newest.taken_at, newest.received
            );
            let params = [
                ("mirror", bound.mirror.to_string()),
                ("taken_at", newest.taken_at.to_string()),
                ("received", newest.received.to_string()),
            ];
            return Err(refuse(codes::TAKEOVER_CLOCK, detail, &params));
        }
    }
    let left: Vec<String> = (active.iter())
        .filter(|net| !matches!(net, IpNet::V4(v4) if plan.scopes.contains(v4)))
        .map(ToString::to_string)
        .collect();
    if !left.is_empty() {
        let detail = format!(
            "the window's servers also serve {}, which the plan does not take over; silencing them would leave those clients without a server",
            left.join(", ")
        );
        let params = [("scopes", left.join(","))];
        return Err(refuse(codes::TAKEOVER_SCOPE_LEFT, detail, &params));
    }

    Ok(())
}

/// Refuses a relayed scope whose relays sent nothing lately: relayed when a trusted relay
/// entry names it by a link (around the scope, or an address inside it); an entry that may
/// name every link names no scope in particular.
fn relayed(
    view: &dyn ReadView,
    cidr: Ipv4Net,
    input: &CheckInput<'_>,
    now: Timestamp,
) -> Result<(), MirrorError> {
    let net = IpNet::V4(cidr);
    let relays = (view.get_typed(&SETTINGS, &())?)
        .and_then(|(settings, _)| settings.trusted_relays)
        .unwrap_or_default();
    let pairs: Vec<(IpNet, IpNet)> = (relays.iter())
        .filter(|relay| !relay.is_any_link())
        .flat_map(|relay| relay.links.iter().map(|link| (relay.relay, *link)))
        .filter(|(_, link)| link.contains(&net) || net.contains(link))
        .collect();
    let seen = |(relay, link): &(IpNet, IpNet)| {
        (input.relay_seen)(*relay, *link)
            .is_some_and(|at| now.saturating_since(at).as_secs() <= RELAY_SEEN_SECS)
    };
    if pairs.is_empty() || pairs.iter().any(seen) {
        return Ok(());
    }
    let names: BTreeSet<String> = pairs.iter().map(|(relay, _)| relay.to_string()).collect();
    let names = names.into_iter().collect::<Vec<_>>().join(",");
    let detail = format!(
        "{cidr} is relayed by {names}, which sent Tenko no packet for it in the last {} minutes: point the gateway's relay at Tenko, then start the takeover again",
        RELAY_SEEN_SECS / 60
    );
    Err(refuse(
        codes::TAKEOVER_RELAY,
        detail,
        &[("scope", cidr.to_string()), ("relays", names)],
    ))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    /// A scope wider than a /16 is refused, a /16 is taken (an address of RFC 5737 with a
    /// wider length: no documentation range is that wide).
    #[test]
    fn a_scope_wider_than_min_prefix_is_refused() {
        let net = |len| Ipv4Net::new(Ipv4Addr::new(192, 0, 2, 0), len).expect("net");
        assert_eq!(scope_item(Some(false), net(MIN_PREFIX - 1)), Some("prefix"));
        assert_eq!(scope_item(Some(false), net(MIN_PREFIX)), None);
        assert_eq!(scope_item(None, net(24)), Some("authoritative"));
    }
}
