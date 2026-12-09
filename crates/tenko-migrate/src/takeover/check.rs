//! Step 1 of the takeover job (`migrate.takeover.check`): what must hold for a scope before
//! anything is written. It reads and refuses; it writes nothing, so a restart runs it again.
//! The adoption step and the commit consume what it returns, [`Checked`], and expect its
//! revisions in every batch they write, so a change of the scope or of a zone the job writes
//! (a flip back to secondary, a signing change) fails them instead of being written over.
//!
//! | Refused | Code |
//! |---|---|
//! | open loss entries, a row to decide | `migrate.takeover.losses`, `migrate.takeover.diff` |
//! | Tenko's scope missing, switched on, or authoritative | `dhcp.scope.not_found`, `migrate.takeover.scope_enabled`, `migrate.takeover.diff` (`authoritative`) |
//! | a scope wider than [`MIN_PREFIX`] | `migrate.takeover.diff` (`prefix`) |
//! | a mirror of the scope not in the window, or a push with another configuration than the window bound | `migrate.run.binding` (`missing`, `hash`) |
//! | a window mirror without a push on this node | `migrate.takeover.not_fresh` |
//! | more active scopes in the window's mirrors than one commit takes; one the plan leaves out | `migrate.takeover.window`, `migrate.takeover.scope_left` |
//! | a push of the scope read more than [`CLOCK_SECS`] off Tenko's clock | `migrate.takeover.clock` |
//! | a window push that does not say its DNS credential | `migrate.takeover.writers` |
//! | the forward zone not primary or not flipped by the run | `migrate.takeover.zone` |
//! | a signed forward zone, or a signed zone the PTR of an address of the scope goes to | `migrate.takeover.signed_zone` |
//! | a relayed scope whose relay sent nothing within [`RELAY_SEEN_SECS`] | `migrate.takeover.relay` |

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use tenko_core::{
    ApiTokenId, Coded, CodedError, MirrorId, NodeId, PrefixId, Revision, Timestamp,
    dhcp::{codes::SCOPE_NOT_FOUND, tables::SCOPES, tables::SETTINGS},
    dns::{
        DnsName, DnssecMode, PrincipalName, Realm, RecordData, RrSetKey, ScopeName, Zone, ZoneId,
        ZoneKind,
        tables::{RRSETS, ZONES},
    },
    migrate::{
        codes,
        plan::{MAX_SCOPES, TakeoverPlan},
        run::RunRecord,
        tables,
    },
};
use tenko_dhcp::config::ConfigError;
use tenko_dns::placement::{Zones, ptr_place};
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use crate::mirror::{DiffAction, MirrorError, ScopeDiff, service::NewestLeases};

/// How far a push's reading time (the source's clock) may be from its reception (Tenko's
/// clock). The read and the upload count against it too; the lab measures them (V7).
pub const CLOCK_SECS: u64 = 60;

/// How recent a relayed packet of the scope must be for its relay to count as pointed at
/// Tenko (plan section 2.17: ten minutes).
pub const RELAY_SEEN_SECS: u64 = 600;

/// The widest scope the check places PTRs for, one address at a time: a /16 is 65,534.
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
    /// The forward zone the adopted names live in: its id, apex and zone row revision. None:
    /// no records are adopted, only leases.
    pub forward: Option<(ZoneId, DnsName, Revision)>,
    /// Each zone that answers the PTR of an address of the scope (a reverse zone or an RFC 2317
    /// block zone), with its zone row revision.
    pub reverse: BTreeMap<ZoneId, Revision>,
    /// IPAM's frozen RFC 2317 zones (`tenko_ipam::dns::plan::frozen_zones`), which the PTR
    /// placement takes as an input.
    pub frozen: BTreeSet<ZoneId>,
    /// The principals whose updates count as the source DHCP servers' own: each plan server's
    /// computer account (`HOST$@REALM`) and each window push's DNS credential.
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
    /// The run the job belongs to; its window is set.
    pub run: &'a RunRecord,
    /// The run's plan.
    pub plan: &'a TakeoverPlan,
    /// The scope's diff ([`MirrorService::diff`](crate::mirror::MirrorService::diff)): its
    /// mirror, partner and Tenko's scope.
    pub diff: &'a ScopeDiff,
    /// The newest push of a mirror held on this node, by the mirror's token
    /// ([`MirrorService::newest`](crate::mirror::MirrorService::newest)).
    pub newest: &'a dyn Fn(MirrorId, ApiTokenId) -> Option<Arc<NewestLeases>>,
    /// When the DHCP role last dropped a trusted relayed packet for a switched-off scope, by
    /// relay entry (`relay`) and link (T2's `RelayReport`).
    pub relay_seen: &'a dyn Fn(IpNet, IpNet) -> Option<Timestamp>,
    /// `[dhcp.decline] hold_secs`.
    pub decline_hold_secs: u32,
    /// The node that writes the rows.
    pub node: NodeId,
    /// Tenko's clock.
    pub now: Timestamp,
}

/// A refusal with the params its code documents.
fn refuse(code: &'static str, detail: String, params: &[(&str, String)]) -> MirrorError {
    let error = ConfigError::new(code, 409, detail);
    params
        .iter()
        .fold(error, |error, (key, value)| error.param(key, value.clone()))
        .into()
}

/// The prepare's and the takeover's rule for a scope's diff: no open loss entry and no row
/// to decide.
pub(crate) fn ready(diff: &ScopeDiff) -> Result<(), MirrorError> {
    if diff.losses_open > 0 {
        let (scope, count) = (diff.scope, diff.losses_open);
        return Err(MirrorError::Losses { scope, count });
    }
    match diff
        .rows
        .iter()
        .find(|row| row.action == DiffAction::Decide)
    {
        Some(row) => Err(MirrorError::Takeover {
            code: codes::TAKEOVER_DIFF,
            item: row.item.clone(),
        }),
        None => Ok(()),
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

/// The computer account of a server named `host` (its first label), `HOST$@REALM`, or none
/// for a name that makes no principal. The account name is the label cut to the 15
/// characters of a `NetBIOS` name, written in upper case as Windows names computer accounts;
/// `PrincipalName` compares case-sensitively, and lab row V10 checks the case a ticket
/// carries. A miss fails safe: the name is skipped `owned_other`.
fn computer(host: &str, realm: &Realm) -> Option<PrincipalName> {
    let account: String = host.chars().take(NETBIOS_LEN).collect();
    PrincipalName::new(vec![format!("{}$", account.to_uppercase())], realm.clone()).ok()
}

/// Checks the scope of `input.diff` for its takeover job (the module's table).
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
    let (diff, run, plan) = (input.diff, input.run, input.plan);
    ready(diff)?;
    let IpNet::V4(cidr) = diff.scope else {
        return Err(MirrorError::Takeover {
            code: codes::TAKEOVER_DIFF,
            item: "family".to_owned(),
        });
    };
    let not_found = || {
        ConfigError::new(SCOPE_NOT_FOUND, 404, format!("{cidr} has no DHCP scope"))
            .param("prefix", cidr.to_string())
    };
    let prefix = diff.tenko_scope.ok_or_else(not_found)?;
    let (scope, scope_rev) = view.get_typed(&SCOPES, &prefix)?.ok_or_else(not_found)?;
    let item = if scope.enabled {
        return Err(MirrorError::Takeover {
            code: codes::TAKEOVER_SCOPE_ENABLED,
            item: cidr.to_string(),
        });
    } else if scope.authoritative != Some(false) {
        Some("authoritative")
    } else if cidr.prefix_len() < MIN_PREFIX {
        Some("prefix")
    } else {
        None
    };
    if let Some(item) = item {
        let (code, item) = (codes::TAKEOVER_DIFF, item.to_owned());
        return Err(MirrorError::Takeover { code, item });
    }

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
    for mirror in &mirrors {
        if !window.iter().any(|bound| bound.mirror == *mirror) {
            return Err(binding("missing", *mirror));
        }
    }
    let mut active = BTreeSet::new();
    let mut writers = BTreeSet::new();
    for bound in window {
        let (row, _) = (view.get_typed(&tables::MIRRORS, &bound.mirror)?)
            .ok_or(MirrorError::NotFound(bound.mirror))?;
        let (stored, _) = (view.get_typed(&tables::SNAPSHOTS, &bound.mirror)?)
            .ok_or(MirrorError::NoSnapshot(bound.mirror))?;
        let newest = (input.newest)(bound.mirror, row.token).ok_or_else(|| {
            let detail = format!(
                "no push of the mirror {} reached this node lately",
                row.name
            );
            let age = (row.last_push).map_or_else(
                || "none".to_owned(),
                |at| input.now.saturating_since(at).as_secs().to_string(),
            );
            let params = [("id", bound.mirror.to_string()), ("age", age)];
            refuse(codes::TAKEOVER_NOT_FRESH, detail, &params)
        })?;
        if stored.hash != bound.hash || newest.hash != bound.hash.0 {
            return Err(binding("hash", bound.mirror));
        }
        let skew = (newest.received.saturating_since(newest.taken_at))
            .max(newest.taken_at.saturating_since(newest.received));
        if mirrors.contains(&bound.mirror) && skew.as_secs() > CLOCK_SECS {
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
        let Some(user) = &newest.dns_user else {
            let detail = format!(
                "the newest push of the mirror {} does not say which DNS credential its server uses: update the exporter",
                row.name
            );
            let params = [("mirror", bound.mirror.to_string())];
            return Err(refuse(codes::TAKEOVER_WRITERS, detail, &params));
        };
        // The push's validation parsed it.
        writers.extend(PrincipalName::parse(user).ok());
        let scopes = stored.envelope.dhcp.scopes.iter();
        active.extend(scopes.filter(|scope| scope.active).map(|scope| scope.cidr));
    }
    if active.len() > MAX_SCOPES {
        let detail = format!(
            "the window's servers hold {} active scopes, more than the {MAX_SCOPES} one takeover commits",
            active.len()
        );
        let params = [
            ("scopes", active.len().to_string()),
            ("max", MAX_SCOPES.to_string()),
        ];
        return Err(refuse(codes::TAKEOVER_WINDOW, detail, &params));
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
        return Err(refuse(
            codes::TAKEOVER_SCOPE_LEFT,
            detail,
            &[("scopes", left.join(","))],
        ));
    }

    // The source's own writers: each server's computer account and the credentials pushed.
    let realm_text = (plan.kerberos.as_ref()).map_or_else(
        || {
            plan.domain
                .labels()
                .collect::<Vec<_>>()
                .join(".")
                .to_uppercase()
        },
        |kerberos| kerberos.realm.clone(),
    );
    if let Ok(realm) = Realm::new(&realm_text) {
        let hosts = plan.dhcp_servers.iter();
        let hosts = hosts.filter_map(|server| server.name.as_str().split('.').next());
        writers.extend(hosts.filter_map(|host| computer(host, &realm)));
    }

    // The zones: the run's domain zone, else the scope's own; every zone a PTR goes to.
    let zones = view.scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?;
    let revisions: BTreeMap<ZoneId, Revision> = zones
        .iter()
        .map(|(id, _, revision)| (*id, *revision))
        .collect();
    let forward = (zones.iter())
        .find(|(_, zone, _)| zone.name == plan.domain)
        .or_else(|| {
            let id = scope.ddns.forward_zone?;
            zones.iter().find(|(zone, ..)| *zone == id)
        });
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
            reverse.insert(zone, revisions.get(&zone).copied().unwrap_or_default());
        }
    }

    relayed(view, cidr, input)?;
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
fn relayed(view: &dyn ReadView, cidr: Ipv4Net, input: &CheckInput<'_>) -> Result<(), MirrorError> {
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
            .is_some_and(|at| input.now.saturating_since(at).as_secs() <= RELAY_SEEN_SECS)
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
