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
//! | Tenko's scope missing, switched on, or authoritative | `dhcp.scope.not_found`, `migrate.takeover.scope_enabled`, `migrate.takeover.diff` (`authoritative`) |
//! | a scope wider than [`MIN_PREFIX`] | `migrate.takeover.diff` (`prefix`) |
//! | a mirror of the scope not in the window, or a push with another configuration than the window bound | `migrate.run.binding` (`missing`, `hash`) |
//! | a window mirror without a push on this node | `migrate.takeover.not_fresh` |
//! | an active scope of the window the plan leaves out | `migrate.takeover.scope_left` |
//! | a push of the scope read more than [`CLOCK_SECS`] off Tenko's clock | `migrate.takeover.clock` |
//! | a push of the scope that does not say its DNS credential, or names one of another realm or another computer than a plan server | `migrate.takeover.writers` |
//! | the run's domain zone not primary or not flipped by the run | `migrate.takeover.zone` |
//! | a signed forward zone, or a signed zone the PTR of an address of the scope goes to | `migrate.takeover.signed_zone` |
//! | a relayed scope whose relay sent nothing within [`RELAY_SEEN_SECS`] | `migrate.takeover.relay` |

use std::collections::{BTreeMap, BTreeSet};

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
    migrate::{codes, plan::TakeoverPlan, run::RunRecord, tables},
};
use tenko_dhcp::config::ConfigError;
use tenko_dns::placement::{Zones, ptr_place};
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use crate::mirror::{DiffAction, MirrorError, MirrorService, ScopeDiff};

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
    /// The principals whose updates count as the source DHCP servers' own: each plan server's
    /// computer account (`HOST$@REALM`) and the DNS credential the scope's pushes name.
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

/// The computer accounts of the plan's servers, `HOST$@REALM`: the first label of each name
/// cut to the 15 characters of a `NetBIOS` name, in upper case as Windows names computer
/// accounts (`PrincipalName` compares case-sensitively; lab row V10 checks the case a ticket
/// carries, and a miss fails safe: the name is skipped `owned_other`). Two servers whose
/// names cut to one account name neither: that account is at most one of them, and leaving
/// both out only skips their names, where naming the wrong one would adopt another's.
fn server_accounts(plan: &TakeoverPlan, realm: &Realm) -> BTreeSet<PrincipalName> {
    let mut accounts: BTreeMap<PrincipalName, usize> = BTreeMap::new();
    for server in &plan.dhcp_servers {
        let host = server.name.as_str().split('.').next().unwrap_or_default();
        let account: String = host.chars().take(NETBIOS_LEN).collect();
        let name = vec![format!("{}$", account.to_uppercase())];
        if let Ok(principal) = PrincipalName::new(name, realm.clone()) {
            *accounts.entry(principal).or_default() += 1;
        }
    }
    accounts
        .into_iter()
        .filter(|(_, count)| *count == 1)
        .map(|(account, _)| account)
        .collect()
}

/// The DNS credential a push of the scope names, as a writer: none for an empty one (the
/// server has none); refused when the push does not say it, when it is of another realm than
/// the plan's, when it has more than one component (a service principal such as
/// `host/<name>` is another computer account's alias), or when it is a computer account other
/// than a plan server's own.
// shortcut: an in-realm user principal that a compromised server names stays a writer of its
// own scopes; the person-approved credential in the plan (owner question F207) closes it.
fn pushed_writer(
    user: Option<&str>,
    realm: Option<&Realm>,
    servers: &BTreeSet<PrincipalName>,
    mirror: (MirrorId, &str),
) -> Result<Option<PrincipalName>, MirrorError> {
    let why = match user {
        None => "does not say which DNS credential its server uses: update the exporter",
        Some("") => return Ok(None),
        Some(user) => match PrincipalName::parse(user) {
            Ok(principal) if Some(principal.realm()) != realm => {
                "names a DNS credential of another realm than the plan's"
            }
            Ok(principal) if principal.components().len() != 1 => {
                "names a service principal, not an account, as its DNS credential"
            }
            // An account name compares without case, as Active Directory compares it.
            Ok(principal) if principal.is_computer() => {
                let primary = principal.primary();
                match servers
                    .iter()
                    .find(|own| own.primary().eq_ignore_ascii_case(primary))
                {
                    Some(own) => return Ok(Some(own.clone())),
                    None => {
                        "names the computer account of another host than a plan server as its DNS credential"
                    }
                }
            }
            Ok(principal) => return Ok(Some(principal)),
            Err(_) => "names a DNS credential that is no principal",
        },
    };
    let detail = format!("the newest push of the mirror {} {why}", mirror.1);
    let params = [("mirror", mirror.0.to_string())];
    Err(refuse(codes::TAKEOVER_WRITERS, detail, &params))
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
    ready(&diff)?;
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
    if let Some(item) = scope_item(scope.authoritative, cidr) {
        return Err(diff_item(item));
    }

    // The source's own writers: each plan server's computer account, then the credential the
    // scope's pushes name. The plan's realm, else its domain's.
    let realm = plan
        .kerberos
        .as_ref()
        .map_or(plan.domain.as_str(), |kerberos| &kerberos.realm);
    let realm = Realm::new(realm).ok();
    let servers = realm
        .as_ref()
        .map(|realm| server_accounts(plan, realm))
        .unwrap_or_default();
    let mut writers = servers.clone();

    // The window: its mirrors bound, a push of each held here, every active scope planned.
    let window = run
        .window
        .as_ref()
        .map_or(&[][..], |window| &window.mirrors[..]);
    let mirrors: Vec<MirrorId> = std::iter::once(diff.mirror).chain(diff.partner).collect();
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
        let newest = input
            .service
            .newest(bound.mirror, row.token)
            .ok_or_else(|| {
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
        let skew = (newest.received.saturating_since(newest.taken_at))
            .max(newest.taken_at.saturating_since(newest.received));
        if skew.as_secs() > CLOCK_SECS {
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
        let user = newest.dns_user.as_deref();
        let mirror = (bound.mirror, row.name.as_str());
        writers.extend(pushed_writer(user, realm.as_ref(), &servers, mirror)?);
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
    for addr in cidr.hosts() {
        let place = ptr_place(&rows, &placement, &frozen, addr.into(), &ScopeName::DEFAULT)?;
        if let Ok((zone, _)) = place
            && !reverse.contains_key(&zone)
        {
            // `ptr_place` places only in a zone it was given.
            if let Some(found) = placement.get(zone) {
                signed(found)?;
            }
            reverse.insert(zone, revisions[&zone]);
        }
    }

    relayed(view, cidr, input, now)?;
    Ok(Checked {
        scope: prefix,
        scope_rev,
        forward,
        reverse,
        frozen,
        writers,
        mirrors,
        decline_hold_secs: input.decline_hold_secs,
        node: input.node,
    })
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

    /// Push validation refuses a service principal first; the check refuses it too.
    #[test]
    fn a_service_principal_is_no_writer() {
        let realm = Realm::new("CORP.EXAMPLE.TEST").expect("realm");
        let servers = BTreeSet::new();
        for user in [
            "host/dc1.corp.example.test@CORP.EXAMPLE.TEST",
            "DC99$/x@CORP.EXAMPLE.TEST",
        ] {
            let writer = pushed_writer(
                Some(user),
                Some(&realm),
                &servers,
                (MirrorId::generate(), "dhcp1"),
            );
            let error = writer.expect_err(user).to_coded_error();
            assert_eq!(error.code, codes::TAKEOVER_WRITERS, "{user}");
        }
    }
}
