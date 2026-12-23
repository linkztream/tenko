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
//! | a reservation row to create (the prepare has not written it), or to update unless Tenko serves the address to that client (only the name or the description differs) | `migrate.takeover.diff` (the count and the first 20 addresses) |
//! | an option a client of the scope gets with another value from Tenko than from Windows, or from one side alone, each client's most specific level winning; not a value Tenko holds and cannot compare (octets, routes), whose row stays, nor one that only Tenko's server or shared network gives, unless it routes (3, 108, 121, 249) or chooses the zone of the names (15) | `migrate.takeover.diff` (the count and the first 20 items, as `scope:3`, `server:6`, `192.0.2.10:3`) |
//! | a filter row: the scope restricted on one side alone, an entry to deny, and on a restricted scope an entry to allow | the same (`restricted`, `deny 00:00:5e:00:53:20`) |
//! | DDNS settings other than Windows' while Windows updates DNS for the scope, no `forward_zone` where it writes under a suffix of its own, or a `forward_zone` that is not the zone of its option 15 where it does not | the same (`ddns`) |
//! | another range, exclusion or lease time than Windows'; a pool with classes or options | the same (`pool 192.0.2.50-192.0.2.60`, `exclusion ...`, `lease_secs`, `pool:lease_secs`, `pool:classes`, `pool:6`) |
//! | a scope with classes, a server identifier, or a shared network Windows has no superscope for | the same (`classes`, `server_id`, `shared_network`) |
//! | an enabled policy that serves a client otherwise; not one of the scope once Windows had policies there | the same (`policy:<name>`, `server:policy:<name>`) |
//! | a scope active on neither partner; a reservation Tenko does not serve to its client | the same (`active`, `192.0.2.10`) |
//! | Tenko's scope missing, switched on, or authoritative | `dhcp.scope.not_found`, `migrate.takeover.scope_enabled`, `migrate.takeover.diff` (`authoritative`) |
//! | a scope wider than [`MIN_PREFIX`] | `migrate.takeover.diff` (`prefix`) |
//! | a mirror of the scope not in the window, or a push with another configuration than the window bound | `migrate.run.binding` (`missing`, `hash`) |
//! | a window mirror without a push on this node | `migrate.takeover.not_fresh` |
//! | an active scope of the window the plan leaves out | `migrate.takeover.scope_left` |
//! | a push of the scope read more than [`CLOCK_SECS`] off Tenko's clock | `migrate.takeover.clock` |
//! | the run's domain zone not primary or not flipped by the run | `migrate.takeover.zone` |
//! | while Tenko writes names for the scope: the zone they go to (its DDNS settings', else its domain option's) or its PTRs, when it is missing, not primary or takes no DHCP updates under the profile; with PTRs, a reverse zone the plan names for the network that is missing or not primary | `migrate.takeover.zone` (`not_primary`, `no_dhcp_updates`) |
//! | a signed forward zone, or a signed zone the PTR of an address of the scope goes to | `migrate.takeover.signed_zone` |
//! | a relayed scope whose relay sent nothing within [`RELAY_SEEN_SECS`] | `migrate.takeover.relay` |
//!
//! Tenko's own server options and deny entries give no row (plan section 2.5) and, but for
//! the options above, refuse nothing. Where Tenko writes no names, Windows' stay as they are:
//! the job takes none over, since the DDNS worker would remove them.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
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
    migrate::{Snapshot, codes, plan::TakeoverPlan, run::RunRecord, tables},
};
use tenko_dhcp::{
    config::{ConfigError, image, load},
    ddns::{self, DdnsProfile, ForwardZone},
};
use tenko_dns::placement::{NoPlace, Zones, ptr_place};
use tenko_net::reverse::zone_network;
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use crate::mirror::{
    DiffAction, DiffKind, DiffRow, MirrorError, MirrorService, ScopeDiff, diff::Unlike,
    service::NewestLeases,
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
    /// revision. None, without that zone in Tenko or where Tenko will write no name for the
    /// scope ([`names`]): no records are adopted, only leases.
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

fn missing(prefix: String) -> ConfigError {
    ConfigError::new(SCOPE_NOT_FOUND, 404, format!("{prefix} has no DHCP scope"))
        .param("prefix", prefix)
}

fn diff_item(item: &str) -> MirrorError {
    let (code, item) = (codes::TAKEOVER_DIFF, item.to_owned());
    MirrorError::Takeover { code, item }
}

/// What gets past a refusal of a scope whose window is started; of several, the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Way {
    /// An act by hand, then the same window again.
    Hand,
    /// A new run: a run with a window prepares nothing (`tenko_auth::delegation`).
    NewRun,
}

/// The refusal of a scope that Tenko would not serve or name as Windows does
/// (`migrate.takeover.diff`, `migrate.takeover.zone`): what is wrong with the acts that set it
/// right, then how a person goes on, the one end of every such text.
fn unready(code: &'static str, what: &str, way: Way, params: &[(&str, String)]) -> MirrorError {
    let end = match way {
        Way::Hand => {
            "The script cancels this window's jobs (by hand: cancel them). Do this, start the window again on the run's page, then run the script again."
        }
        Way::NewRun => {
            "Run the script with -Reverse to the run's start, have a person close the run, then start a new one."
        }
    };
    refuse(code, format!("{what}. {end}"), params)
}

/// What gets past the refusal of `item`.
fn way(item: &Unlike) -> Way {
    match item {
        Unlike::ServerId | Unlike::Prefix | Unlike::Family => Way::NewRun,
        _ => Way::Hand,
    }
}

/// [`unready`] for the one `item`.
fn unready_item(item: &str, act: &str, way: Way) -> MirrorError {
    let (what, params) = (format!("{item}: {act}"), [("item", item.to_owned())]);
    unready(codes::TAKEOVER_DIFF, &what, way, &params)
}

/// [`unready_item`] for a kind of item that is refused alone.
fn unready_alone(item: &Unlike) -> MirrorError {
    unready_item(&item.to_string(), act(item), way(item))
}

/// The prepare's and the takeover's rule for a scope's diff: no open loss entry and no row
/// to decide.
pub(crate) fn ready(diff: &ScopeDiff) -> Result<(), MirrorError> {
    if diff.losses_open > 0 {
        let (scope, count) = (diff.scope, diff.losses_open);
        return Err(MirrorError::Losses { scope, count });
    }
    decide(diff).map_or(Ok(()), |row| Err(diff_item(&row.item)))
}

/// The first row of the diff a person decides.
fn decide(diff: &ScopeDiff) -> Option<&DiffRow> {
    diff.rows
        .iter()
        .find(|row| row.action == DiffAction::Decide)
}

/// The diff item Tenko's switched-off scope is refused for: one that answers as
/// authoritative, or one wider than [`MIN_PREFIX`].
fn scope_item(authoritative: Option<bool>, cidr: Ipv4Net) -> Option<Unlike> {
    if authoritative != Some(false) {
        Some(Unlike::Authoritative)
    } else if cidr.prefix_len() < MIN_PREFIX {
        Some(Unlike::Prefix)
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
        return Err(unready_alone(&Unlike::Family));
    };
    // The diff in this view, so its verdict and the revisions below are of one state.
    let (diff, push) = input.service.diff_in(view, input.mirror, input.scope)?;
    agreed(&diff, &push)?;
    let not_found = || missing(cidr.to_string());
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
        return Err(unready_alone(&item));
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
            let closed = if zone.kind != ZoneKind::Primary {
                Some(Closed::not_primary(plan, &zone.name, true))
            } else if zone.created.by.delegation() != Some(run.id) {
                Some(Closed {
                    reason: "not_flipped",
                    act: "is primary, and the run did not make it so: start a new run".to_owned(),
                    way: Way::NewRun,
                })
            } else {
                None
            };
            if let Some(closed) = closed {
                let what = "the takeover adopts names only in a zone the run made primary";
                return Err(closed_zones(what, &[(zone.name.clone(), closed)]));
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
    // Names Tenko will not write are left as they are: the DDNS worker removes each one it
    // holds for such a scope.
    let named = names(view, prefix, reverse.keys().chain(&elsewhere), plan)?;

    relayed(view, cidr, input, now)?;
    Ok(Checked {
        scope: prefix,
        scope_rev,
        forward: forward.filter(|_| named),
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
/// not written: one would go unserved once the source is silenced. An update of a row that
/// Tenko serves to the same client does not block: it changes a name or a description. Nor
/// does a removal, the run's stale row of a reservation the source dropped: Tenko serves it
/// until the scope is prepared again.
fn reservations(diff: &ScopeDiff, push: &Snapshot) -> Result<(), MirrorError> {
    if diff.losses_open == 0
        && let Some(row) = decide(diff)
    {
        // The reason of a reservation's row names the one edit in IPAM that settles it.
        let act = if row.kind == DiffKind::Reservation {
            "do in Tenko what the reason of its row in the scope's diff says"
        } else {
            "change it in Windows, on both partners, then wait for the push"
        };
        return Err(unready_item(&row.item, act, Way::Hand));
    }
    ready(diff)?;
    // Without a scope nothing is served, and no address is named in `unlike`.
    let served = |item: &String| {
        diff.tenko_scope.is_some() && !diff.unlike.contains(&Unlike::Reservation(item.clone()))
    };
    let mut unwritten: Vec<&DiffRow> = (diff.rows.iter())
        .filter(|row| row.kind == DiffKind::Reservation)
        .filter(|row| match row.action {
            // No reservation row is an attach (it stays in the API); kept so one would block.
            DiffAction::Create | DiffAction::Attach => true,
            DiffAction::Update => !served(&row.item),
            _ => false,
        })
        .collect();
    unwritten.sort_by_key(|row| row.item.parse::<IpAddr>().ok());
    if unwritten.is_empty() {
        return Ok(());
    }
    // No route lets a person set Windows' key on an interface; the prepare alone writes it.
    let scope = push.envelope.scope(&diff.scope);
    let keyed: BTreeSet<String> = (scope.iter().flat_map(|scope| &scope.reservations))
        .filter(|reservation| reservation.client.mac.is_none())
        .map(|reservation| reservation.ip.to_string())
        .collect();
    let count = unwritten.len();
    let shown = &unwritten[..count.min(SHOWN)];
    let items = |rows: &[&DiffRow]| {
        let items: Vec<&str> = rows.iter().map(|row| row.item.as_str()).collect();
        items.join(",")
    };
    let (act, way) = if unwritten.iter().any(|row| keyed.contains(&row.item)) {
        let act = "Windows keys one of them by something else than a MAC address, and only a prepare writes such a reservation";
        (act.to_owned(), Way::NewRun)
    } else {
        let (changed, new): (Vec<&DiffRow>, Vec<&DiffRow>) =
            (shown.iter()).partition(|row| row.action == DiffAction::Update);
        let acts = [(new, NEW), (changed, CHANGED)].into_iter();
        let acts = acts.filter(|(rows, _)| !rows.is_empty());
        let acts: Vec<String> = acts
            .map(|(rows, act)| format!("{}: {act}", items(&rows)))
            .collect();
        (acts.join("; "), Way::Hand)
    };
    let items = items(shown);
    let what = format!(
        "{count} reservations of the scope are not in Tenko as Windows has them ({items}): {act}"
    );
    let params = [("item", items), ("count", count.to_string())];
    Err(unready(codes::TAKEOVER_DIFF, &what, way, &params))
}

/// What writes a reservation by hand that Tenko does not have.
const NEW: &str = "their rows in the scope's diff hold the client's key; make a host with this MAC address and reserve the address for it";

/// What settles a reservation by hand whose client or address Windows changed after the
/// prepare. IPAM refuses to delete a host that still holds an address.
const CHANGED: &str = "the run's host, which the row in the scope's diff names, is not as Windows has it now. Where that host does not have the address, create the address on that host's interface (POST /addresses) and delete the one it had in this network; where it has the address, delete the address and that host, then make a host with this MAC address and reserve the address for it";

/// Where the setting an item names is, and the act that sets it right (paths under `/api/v1`).
fn act(item: &Unlike) -> &'static str {
    match item {
        Unlike::Family => "a takeover takes no DHCPv6 scope: leave it out of the run",
        Unlike::Prefix => "a takeover takes no network wider than a /16: leave it out of the run",
        Unlike::Authoritative => {
            "Tenko's scope would refuse the addresses of other networks: PATCH /dhcp/scopes/{prefix} with `authoritative` false"
        }
        Unlike::LeaseSecs => {
            "`lease_secs` is the scope's lease time: set the default, the minimum and the maximum to Windows' one (PATCH /dhcp/scopes/{prefix})"
        }
        Unlike::PoolLeaseSecs => {
            "`pool:lease_secs` is the lease time of a pool of the scope: set all three to Windows' one (PUT /dhcp/pools/{range}), or `lease_secs` null on the range that holds it"
        }
        Unlike::PoolClasses => {
            "`pool:classes`: a pool of the scope admits some classes only, which Windows' range does not (PUT /dhcp/pools/{range} with none)"
        }
        Unlike::Classes => {
            "`classes`: the scope admits some classes only, which Windows' does not (PATCH /dhcp/scopes/{prefix} with none)"
        }
        Unlike::ServerId => {
            "`server_id`: the scope answers under a server identifier of its own, which cannot be cleared"
        }
        Unlike::SharedNetwork => {
            "`shared_network`: the scope is in a shared network and Windows has no superscope (PATCH /dhcp/scopes/{prefix} with the nil UUID)"
        }
        Unlike::Ddns => {
            "`ddns` is the scope's DNS updates (PATCH /dhcp/scopes/{prefix} with the whole `ddns`, since a field left out falls back to its default): set each field as the scope's diff shows it for Windows, and keep `forward_zone` and `ttl`, which the diff leaves out there. Where option 15 names another zone than `forward_zone`, take `forward_zone` away or set it to that zone; where Windows writes under a DNS suffix of its own, set it to the zone of that suffix"
        }
        Unlike::Active => {
            "`active`: Windows does not serve the scope: activate it in Windows, then wait for the push"
        }
        Unlike::Restricted | Unlike::Filter(_) => {
            "`restricted`, `allow` and `deny` are the MAC filters: set each in Tenko as the scope's diff shows it for Windows"
        }
        Unlike::Pool(_) | Unlike::Exclusion(_) => {
            "`pool` is an address range of the scope (PATCH /ranges/{id}, `first` and `last`) and `exclusion` one it leaves out (POST or DELETE /dhcp/scopes/{prefix}/exclusions): make each Windows' one"
        }
        Unlike::Policy(_) | Unlike::ServerPolicy(_) => {
            "`policy:<name>` is a policy of Tenko's scope and `server:policy:<name>` one of the server that serves clients otherwise than Windows did: PATCH /dhcp/policies/{id} with `enabled` false, and first give each other scope that needs a server's one a policy of its own"
        }
        Unlike::PoolOption(_) => {
            "`pool:6` is option 6 of a pool, a level Windows does not have: PUT /dhcp/option-sets/pool:{range} with no values, and the value on the scope"
        }
        Unlike::Reservation(_) => {
            "an address alone is a reservation Tenko does not serve to that client: PATCH /addresses/{id} with `status` active, remove the other address of its interface in the scope, or delete a smaller network inside the scope that holds the address"
        }
        Unlike::Option(_) => {
            "`scope:3` is option 3 of the scope, `server:6` option 6 of the server, `shared_network:6` of its shared network, an address before a code the option of that reservation. Set each in Tenko as the diff shows it for Windows (PUT /dhcp/option-sets/{owner}; an unknown code first POST /dhcp/option-defs), and take away one that Tenko alone gives (from the server level: set it on each other scope first)"
        }
    }
}

/// [`reservations`], and nothing under which Tenko would answer or name a client otherwise
/// than Windows does (`ScopeDiff::unlike`): the prepare writes no option and no filter, and
/// nobody else would tell that a person forgot one or set what Windows does not have. A
/// missing scope has its own refusal. The notice runs it again per scope.
pub(crate) fn agreed(diff: &ScopeDiff, push: &Snapshot) -> Result<(), MirrorError> {
    reservations(diff, push)?;
    let (items, count) = (&diff.unlike, diff.unlike.len());
    if items.is_empty() || diff.tenko_scope.is_none() {
        return Ok(());
    }
    let shown: Vec<String> = (items[..count.min(SHOWN)].iter())
        .map(ToString::to_string)
        .collect();
    let acts: BTreeSet<&str> = items.iter().map(act).collect();
    let way = items.iter().map(way).max();
    let what = format!(
        "Tenko would not serve {} as Windows does, {count} settings: {}. {}",
        diff.scope,
        shown.join(", "),
        acts.into_iter().collect::<Vec<_>>().join("; ")
    );
    let params = [("item", shown.join(",")), ("count", count.to_string())];
    let way = way.unwrap_or(Way::Hand);
    Err(unready(codes::TAKEOVER_DIFF, &what, way, &params))
}

const UPDATES_OFF: &str =
    "switch DNS updates off in Windows, on both partners, wait for the push, then in Tenko";

/// Why no DHCP name goes into a zone, and what sets it right.
struct Closed {
    reason: &'static str,
    act: String,
    way: Way,
}

impl Closed {
    /// `zone` is no primary zone of Tenko's, or (not `held`) no zone of it.
    fn not_primary(plan: &TakeoverPlan, zone: &DnsName, held: bool) -> Self {
        let state = if held {
            "is not a primary zone"
        } else {
            "is missing"
        };
        let planned = plan.zones.contains(zone);
        let (act, way) = if planned && held {
            let act = "the script's DNS window makes it primary";
            (act.to_owned(), Way::Hand)
        } else if planned || *zone == plan.domain {
            let act = "only a run makes it Tenko's: start a new run that takes it, and never make it by hand";
            (act.to_owned(), Way::NewRun)
        } else {
            let act = "copy it from Windows as a secondary zone, make it primary, let Windows' DNS servers take it from Tenko and set it as the scope's `forward_zone`";
            (format!("{act}; or {UPDATES_OFF}"), Way::Hand)
        };
        Self {
            reason: "not_primary",
            act: format!("{state}: {act}"),
            way,
        }
    }

    /// `zone`, one of Tenko's, unless DHCP names go into it under `profile`.
    fn of(plan: &TakeoverPlan, zone: &Zone, profile: DdnsProfile) -> Option<Self> {
        if zone.kind != ZoneKind::Primary {
            Some(Self::not_primary(plan, &zone.name, true))
        } else if zone.update.dhcp_allowed(profile.allows_by_default) {
            None
        } else {
            Some(Self {
                reason: "no_dhcp_updates",
                act: "takes no DHCP updates: allow them (PATCH /dns/zones/{id}, `update.dhcp`)"
                    .to_owned(),
                way: Way::Hand,
            })
        }
    }
}

/// The refusal of `zones`, never empty: the first is its `zone` and `reason`; the text names
/// each with its act, so that one round sets them all.
fn closed_zones(what: &str, zones: &[(DnsName, Closed)]) -> MirrorError {
    let acts: Vec<String> = (zones.iter())
        .map(|(zone, closed)| format!("{zone} {}", closed.act))
        .collect();
    let way = zones.iter().map(|(_, closed)| closed.way).max();
    let (zone, first) = &zones[0];
    let params = [
        ("zone", zone.as_str().to_owned()),
        ("reason", first.reason.to_owned()),
    ];
    let what = format!("{what}: {}", acts.join(", "));
    unready(
        codes::TAKEOVER_ZONE,
        &what,
        way.unwrap_or(Way::Hand),
        &params,
    )
}

/// Whether Tenko will write names for the clients of its switched-off scope `prefix`: DNS
/// updates are on, and its settings or option 15 name a zone. Then every zone they go to takes
/// DHCP updates under the profile, or its clients would lose their names: the forward zone as
/// the DDNS worker chooses it, and with PTRs the zones they go to, `reverse`, and each reverse
/// zone the plan names for the network. The notice runs it again, since a change of the
/// profile moves no zone's revision.
pub(crate) fn names<'a>(
    view: &dyn ReadView,
    prefix: PrefixId,
    reverse: impl IntoIterator<Item = &'a ZoneId>,
    plan: &TakeoverPlan,
) -> Result<bool, MirrorError> {
    let image = image::build(&load::switched_on(view, prefix)?).image;
    // The prefix is no network any more, so the engine would serve nobody from it.
    let scope = image
        .scope(prefix)
        .ok_or_else(|| missing(prefix.to_string()))?;
    let domain = (scope.option(15)).map(|value| ddns::domain_name(&value.data.0));
    let policy = &scope.ddns;
    if !policy.enabled || (policy.forward_zone.is_none() && domain.is_none()) {
        return Ok(false);
    }
    let profile = crate::mirror::profile(view)?;
    let zones = view.scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?;
    let named = |name: &DnsName| zones.iter().find(|(_, zone, _)| zone.name == *name);
    let by_id = |id: ZoneId| zones.iter().find(|(found, ..)| *found == id);

    let name = domain.as_ref().and_then(|domain| domain.as_ref().ok());
    let forward = match ForwardZone::of(policy, name) {
        ForwardZone::Id(id) => by_id(id).ok_or_else(|| {
            let zone = name.unwrap_or(&plan.domain);
            let why = if named(zone).is_some() {
                Closed {
                    reason: "not_primary",
                    act: "set it to a primary zone of Tenko, PATCH /dhcp/scopes/{prefix}"
                        .to_owned(),
                    way: Way::Hand,
                }
            } else {
                // The zone the names belong in is gone too: its own act.
                Closed::not_primary(plan, zone, false)
            };
            let act = format!("(the scope's `forward_zone` {id} is missing) {}", why.act);
            Closed { act, ..why }
        }),
        ForwardZone::Domain(name) => {
            named(name).ok_or_else(|| Closed::not_primary(plan, name, false))
        }
        ForwardZone::None => Err(Closed {
            reason: "not_primary",
            act: format!(
                "(option 15 of the scope, \"{}\", is no domain name, so the zone of its names is missing: correct it in Windows and in Tenko, or set the scope's `forward_zone`; or {UPDATES_OFF})",
                domain
                    .as_ref()
                    .and_then(|domain| domain.as_ref().err())
                    .map_or("", String::as_str)
            ),
            way: Way::Hand,
        }),
    };
    let mut closed = Vec::new();
    let forward = match forward {
        Ok((id, zone, _)) => {
            closed.extend(Closed::of(plan, zone, profile).map(|why| (zone.name.clone(), why)));
            Some(*id)
        }
        Err(why) => {
            closed.push((name.unwrap_or(&plan.domain).clone(), why));
            None
        }
    };
    if policy.reverse {
        let mut ptrs = BTreeMap::new();
        for (id, zone, _) in reverse.into_iter().filter_map(|id| by_id(*id)) {
            if Some(*id) != forward
                && let Some(why) = Closed::of(plan, zone, profile)
            {
                ptrs.insert(zone.name.clone(), why);
            }
        }
        let of_network = |zone: &&DnsName| match zone_network(zone.as_str()) {
            Some((IpAddr::V4(address), len)) => Ipv4Net::new(address, len)
                .is_ok_and(|net| net.contains(&scope.network) || scope.network.contains(&net)),
            _ => false,
        };
        for zone in plan.zones.iter().filter(of_network) {
            let held = named(zone);
            if held.is_none_or(|(_, zone, _)| zone.kind != ZoneKind::Primary) {
                let why = Closed::not_primary(plan, zone, held.is_some());
                ptrs.insert(zone.clone(), why);
            }
        }
        closed.extend(ptrs);
    }
    if closed.is_empty() {
        return Ok(true);
    }
    let what = "Tenko's DHCP server may not write the names of the scope's clients in the zones they go to";
    Err(closed_zones(what, &closed))
}

/// Whether the names Tenko will write for a scope (`named`, [`names`]) are not those step 1
/// found: it stored the run's domain zone where Tenko will write none, or none while Tenko
/// holds that zone and will.
pub(crate) fn renamed(
    view: &dyn ReadView,
    checked: &Checked,
    named: bool,
    plan: &TakeoverPlan,
) -> Result<bool, MirrorError> {
    if checked.forward.is_some() {
        return Ok(!named);
    }
    let zones = view.scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?;
    Ok(named && zones.iter().any(|(_, zone, _)| zone.name == plan.domain))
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
        assert_eq!(
            scope_item(Some(false), net(MIN_PREFIX - 1)),
            Some(Unlike::Prefix)
        );
        assert_eq!(scope_item(Some(false), net(MIN_PREFIX)), None);
        assert_eq!(scope_item(None, net(24)), Some(Unlike::Authoritative));
    }
}
