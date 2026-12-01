//! The reservations of a mirrored scope (plan section 2.5): each one classified against
//! IPAM by its address and its client identity, as a row of the diff.
//!
//! - The address is looked up in the default VRF whether the network has a scope or not, an
//!   unbound address included, so a first prepare sees a person's address.
//! - The identity is the client identifier when the row has one, else the MAC address. An
//!   interface holds it when its own key (the same rule) equals it. An interface that carries
//!   the MAC address or the client identifier under another key, more than one holder, a host
//!   that is locked, unmanaged, decommissioned or outside the default tenant or VRF, an address or an
//!   identity that would move between interfaces or hosts, and `reserved` on a host whose other
//!   addresses lie in a scope are the operator's decision (`decide`).
//! - Nothing in IPAM: a new host of mode `reserved` with `eth0` and the address (`create`).
//!   Only objects the run created and nobody else changed: they follow the mirror (`update`).
//!   A person's object involved: an `attach` row naming every value before and after.
//! - An identity in more than one reservation of the run (every scope of its plan in every
//!   mirror it created) is refused when one of them is an attach or two are in one scope, and so
//!   is a person's host that two reservations of the run would attach: the outcome would depend
//!   on which scope runs first.
//! - A new host takes the mirror's name, kept whole, unless another host holds it or an earlier
//!   new host of the scope (in address order) took it; then `dhcp-` and the address. A name
//!   never moves from one host to another.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};

use ipnet::{IpNet, Ipv4Net};
use serde::Serialize;
use tenko_core::{
    AddressId, DelegationId, HostId, InterfaceId, MacAddr, Revision, TenantId, VrfId,
    codec::encode_key,
    dhcp::tables::SCOPES,
    ipam::{Address, AssignmentMode, Host, Interface, Meta, Status},
    ir::dhcp::{IrClientId, IrReservation, IrScope},
    migrate::{
        Snapshot,
        tables::{MIRRORS, RUN_PLANS, SNAPSHOTS},
    },
    net::HostName,
    serde_util::{HexBytes, to_hex},
    text::is_hidden,
};
use tenko_dhcp::feed::DhcpData;
use tenko_ipam::{
    Entity,
    reserve::DEFAULT_INTERFACE,
    tables::{
        ADDRESS_IPS, ADDRESSES, HOST_INTERFACES, HOST_NAMES, HOSTS, INTERFACE_ADDRESSES,
        INTERFACE_MACS, INTERFACES, TENANT_NAMES, VRF_NAMES,
    },
};
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use super::{DiffAction, DiffKind, DiffRow, MirrorError, diff::row};

/// The interfaces read at once while looking for client identifiers.
const PAGE: usize = 1_024;

/// A client identity as Tenko keys a reservation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Id(HexBytes),
    Mac(MacAddr),
}

fn key(mac: Option<MacAddr>, client_id: Option<&HexBytes>) -> Option<Key> {
    client_id.cloned().map(Key::Id).or(mac.map(Key::Mac))
}

fn key_of(interface: &Interface) -> Option<Key> {
    key(interface.mac, interface.client_id.as_ref())
}

/// The reservation's identity as the diff shows it.
pub(super) fn identity(reservation: &IrReservation) -> String {
    match key(
        reservation.client.mac,
        reservation.client.client_id.as_ref(),
    ) {
        Some(Key::Id(id)) => format!("client-id {}", to_hex(&id.0)),
        Some(Key::Mac(mac)) => format!("mac {mac}"),
        None => String::new(),
    }
}

/// One reservation of the scope, or one of Tenko's the mirror no longer holds.
pub(super) struct Planned {
    pub row: Option<DiffRow>,
    /// The mirror's reservation, by its position in the scope; none for a removal.
    pub index: Option<usize>,
    /// The interface whose option set the reservation's options compare with.
    pub interface: Option<InterfaceId>,
}

enum Class {
    Keep,
    Create,
    /// The run's own host and interface follow the mirror; `true` when the address or the
    /// identity changes, whatever the name and the description do.
    Own(Box<(Host, Interface)>, bool),
    /// A person's host (none: a new one for an unbound address), Tenko's values and after.
    Attach(Option<HostId>, String, String),
    Refuse(&'static str),
}

/// A live host's interfaces with their live addresses.
type Contents = Vec<(Interface, Vec<Address>)>;

/// The run the diff classifies for, and what it reads once for every reservation.
struct Context {
    run: Option<DelegationId>,
    networks: Vec<Ipv4Net>,
    tenant: Option<TenantId>,
    vrf: Option<VrfId>,
    /// The live interfaces holding each client identifier of the run's reservations.
    ids: HashMap<HexBytes, Vec<Interface>>,
}

fn live<T: Entity>(found: Option<(T, Revision)>) -> Option<T> {
    found
        .map(|(object, _)| object)
        .filter(|object| !object.meta().is_deleted())
}

fn reserves(status: Status) -> bool {
    matches!(status, Status::Active | Status::Planned)
}

/// An enum's text as the API writes it.
fn word(value: impl Serialize) -> String {
    let value = serde_json::to_value(value).ok();
    value
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// A host, one interface and one address as a row shows them. The interface name is a
/// person's free text: every hidden character is written as an escape (`\u{202e}`), so it
/// cannot reorder or hide the row.
fn shown(
    host: &str,
    mode: AssignmentMode,
    interface: (&str, Option<MacAddr>, Option<&HexBytes>),
    address: &str,
) -> String {
    let name: String = (interface.0.chars())
        .map(|c| {
            if is_hidden(c) {
                format!("\\u{{{:x}}}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect();
    let mac = interface
        .1
        .map_or_else(|| "none".to_owned(), |mac| mac.to_string());
    let id = interface
        .2
        .map_or_else(|| "none".to_owned(), |id| to_hex(&id.0));
    format!(
        "host {host}: mode {}; {name} mac {mac}, client-id {id}; {address}",
        word(mode)
    )
}

/// What an attach writes, as its row shows it: the host (its name and description) in mode
/// `reserved`, its interface (none: a new `eth0`) with the mirror's identity, the address
/// active unless it is planned, and the Windows description where the host has none.
fn after(
    reservation: &IrReservation,
    host: (&str, Option<&String>),
    interface: Option<&Interface>,
    address: Option<&Address>,
) -> String {
    let described = match (&reservation.description, host.1) {
        (Some(text), None) => format!("; description {text}"),
        (Some(text), Some(ours)) if ours != text => format!("; description not carried: {text}"),
        _ => String::new(),
    };
    let (name, mac, id) = interface.map_or((DEFAULT_INTERFACE, None, None), |i| {
        (i.name.as_str(), i.mac, i.client_id.as_ref())
    });
    let client = &reservation.client;
    let interface = (name, client.mac.or(mac), client.client_id.as_ref().or(id));
    let status = address.map_or(Status::Active, |a| {
        if a.status == Status::Planned {
            a.status
        } else {
            Status::Active
        }
    });
    let address = format!("{} {}", reservation.ip, word(status));
    shown(host.0, AssignmentMode::Reserved, interface, &address) + &described
}

/// The client identifiers of the IR that name a MAC address: `01` and six octets.
fn mac_in(client_id: Option<&HexBytes>) -> Option<MacAddr> {
    match client_id.map(|id| id.0.as_slice()) {
        Some([1, octets @ ..]) => Some(MacAddr::new(<[u8; 6]>::try_from(octets).ok()?)),
        _ => None,
    }
}

/// The name of a new host when the mirror's is missing or taken: `dhcp-` and its address.
fn fallback(ip: IpAddr) -> Option<HostName> {
    HostName::new(&format!("dhcp-{}", ip.to_string().replace(['.', ':'], "-"))).ok()
}

impl Context {
    /// The run is the one whose delegated session created the mirror. A mirror belongs to at
    /// most one run for its whole life: its creation stamp is written once, a run's mirror is
    /// listed in the run's record, and a run cannot close while one of its mirrors exists
    /// (`tenko_auth` `close_run`). A mirror a person created has no run, and the diff then
    /// classifies against its own scope alone.
    fn read(view: &dyn ReadView, snapshot: &Snapshot) -> Result<Self, MirrorError> {
        let default = "default".to_owned();
        let tenant = view.get_typed(&TENANT_NAMES, &default)?.map(|(id, _)| id);
        let vrf = match tenant {
            Some(tenant) => view
                .get_typed(&VRF_NAMES, &(tenant, default))?
                .map(|(id, _)| id),
            None => None,
        };
        let run = (view.get_typed(&MIRRORS, &snapshot.mirror)?)
            .and_then(|(mirror, _)| mirror.created.by.delegation());
        let networks = match run {
            Some(run) => view
                .get_typed(&RUN_PLANS, &run)?
                .map(|(plan, _)| plan.scopes),
            None => None,
        };
        let networks = networks.unwrap_or_default();
        Ok(Self {
            run,
            networks,
            tenant,
            vrf,
            ids: HashMap::new(),
        })
    }

    fn own(&self, meta: &Meta) -> bool {
        self.run.is_some()
            && meta.created.by.delegation() == self.run
            && meta.updated.by.delegation() == self.run
    }

    /// Reads the interfaces that hold one of the client identifiers `wanted`: IPAM has no
    /// index of them, so every interface is read, a page at a time.
    fn client_ids(
        &mut self,
        view: &dyn ReadView,
        wanted: &BTreeSet<&HexBytes>,
    ) -> Result<(), MirrorError> {
        let mut range = KeyRange::all();
        while !wanted.is_empty() {
            let page = view.scan_typed(&INTERFACES, range, PAGE, false)?;
            let Some((last, _, _)) = page.last() else {
                break;
            };
            range = KeyRange::all().after(INTERFACES.key(last));
            let full = page.len() == PAGE;
            for (_, interface, _) in page {
                if let Some(id) = interface.client_id.clone().filter(|id| wanted.contains(id))
                    && !interface.meta.is_deleted()
                {
                    self.ids.entry(id).or_default().push(interface);
                }
            }
            if !full {
                break;
            }
        }
        Ok(())
    }

    /// A live interface with its live host.
    fn with_host(
        view: &dyn ReadView,
        interface: Option<Interface>,
    ) -> Result<Option<(Interface, Host)>, MirrorError> {
        let Some(interface) = interface else {
            return Ok(None);
        };
        Ok(live(view.get_typed(&HOSTS, &interface.host)?).map(|host| (interface, host)))
    }

    /// A host's live interfaces with their live addresses.
    fn contents(view: &dyn ReadView, host: HostId) -> Result<Contents, MirrorError> {
        let mut out = Vec::new();
        let range = KeyRange::prefix(encode_key(&host));
        for ((_, id), (), _) in view.scan_typed(&HOST_INTERFACES, range, usize::MAX, false)? {
            let Some(interface) = live(view.get_typed(&INTERFACES, &id)?) else {
                continue;
            };
            let (range, mut addresses) = (KeyRange::prefix(encode_key(&interface.id)), Vec::new());
            for ((_, id), (), _) in
                view.scan_typed(&INTERFACE_ADDRESSES, range, usize::MAX, false)?
            {
                addresses.extend(live(view.get_typed(&ADDRESSES, &id)?));
            }
            out.push((interface, addresses));
        }
        Ok(out)
    }

    /// Whether `reserved` on the host would also reserve another of its addresses (case 12):
    /// one on an interface with an identity, active or planned, in a network with a scope or
    /// in the run's plan.
    fn spreads(
        &self,
        view: &dyn ReadView,
        host: &Host,
        except: Option<AddressId>,
    ) -> Result<bool, MirrorError> {
        if host.mode == AssignmentMode::Reserved {
            return Ok(false);
        }
        for (interface, addresses) in Self::contents(view, host.id)? {
            let others = addresses
                .iter()
                .filter(|a| Some(a.id) != except && reserves(a.status));
            for address in others.filter(|_| key_of(&interface).is_some()) {
                let planned = matches!(address.ip, IpAddr::V4(ip) if self.networks.iter().any(|net| net.contains(&ip)));
                if planned || view.get_typed(&SCOPES, &address.prefix)?.is_some() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// The class of one reservation of `scope` (the cases of the design note's table, its
    /// number in brackets), with the interface its options compare with; `mirrored` holds every
    /// reservation of the run by scope and address.
    #[allow(
        clippy::too_many_lines,
        reason = "one match over the facts, the cases of the table in its order"
    )]
    fn classify(
        &self,
        view: &dyn ReadView,
        mirrored: &BTreeMap<(IpNet, IpAddr), IrReservation>,
        scope: IpNet,
        reservation: &IrReservation,
    ) -> Result<(Class, Option<InterfaceId>), MirrorError> {
        let refuse = |why| Ok((Class::Refuse(why), None));
        let (ip, IrClientId { mac, client_id }) = (reservation.ip, &reservation.client);
        let (IpAddr::V4(_), Some(wanted)) = (ip, key(*mac, client_id.as_ref())) else {
            return refuse("an IPv6 reservation; the mirror serves DHCPv4 (15)");
        };
        // The facts, each read once: every live interface with the MAC address or the client
        // identifier in either field, the live address at the IP and its interface.
        let mut found = BTreeMap::new();
        if let Some(mac) = mac.or_else(|| mac_in(client_id.as_ref())) {
            let range = KeyRange::prefix(encode_key(&(mac,)));
            for ((_, id), (), _) in view.scan_typed(&INTERFACE_MACS, range, usize::MAX, false)? {
                found.extend(live(view.get_typed(&INTERFACES, &id)?).map(|i| (id, i)));
            }
        }
        let ids = client_id.as_ref().and_then(|id| self.ids.get(id));
        found.extend(ids.into_iter().flatten().map(|i| (i.id, i.clone())));
        if found
            .values()
            .any(|interface| key_of(interface).as_ref() != Some(&wanted))
        {
            return refuse(
                "an interface has the client's MAC address or identifier under another key, so Tenko would serve another key than Windows (13)",
            );
        }
        let holder = match found.into_values().collect::<Vec<_>>().as_slice() {
            [] => None,
            [one] => Self::with_host(view, Some(one.clone()))?,
            _ => return refuse("more than one interface holds the client's identity (10)"),
        };
        let at = self.vrf.map(|vrf| view.get_typed(&ADDRESS_IPS, &(vrf, ip)));
        let address = match at.transpose()?.flatten() {
            Some((id, _)) => live(view.get_typed(&ADDRESSES, &id)?),
            None => None,
        };
        let bound = address
            .as_ref()
            .and_then(|a| a.interface)
            .map(|id| view.get_typed(&INTERFACES, &id));
        let bound = Self::with_host(view, live(bound.transpose()?.flatten()))?;
        if (holder.iter().chain(&bound)).any(|(_, h)| {
            h.lock
                || h.mode == AssignmentMode::Unmanaged
                || h.decommissioned.is_some()
                || Some(h.tenant) != self.tenant
        }) {
            return refuse(
                "the host is locked, unmanaged, decommissioned or outside the default tenant or VRF (11)",
            );
        }
        // A holder whose addresses all lie in another VRF is a host a person keeps there: an
        // attach would add an address of the default VRF to it.
        if let Some((_, host)) = &holder {
            let contents = Self::contents(view, host.id)?;
            let mut addresses = contents
                .iter()
                .flat_map(|(_, addresses)| addresses)
                .peekable();
            if addresses.peek().is_some() && addresses.all(|a| Some(a.vrf) != self.vrf) {
                return refuse(
                    "the host is locked, unmanaged, decommissioned or outside the default tenant or VRF (11)",
                );
            }
        }
        let own = |h: &Host, i: &Interface, a: Option<&Address>| {
            self.own(&h.meta) && self.own(&i.meta) && a.is_none_or(|a| self.own(&a.meta))
        };
        Ok(match (address, bound, holder) {
            (None, _, None) => (Class::Create, None),
            (Some(address), None, None) => {
                // A person's unbound address (2): a new host and `eth0`, bound to it.
                let before = format!("{ip} {}, on no interface", word(address.status));
                let name = reservation
                    .name
                    .clone()
                    .or_else(|| fallback(ip))
                    .map(|n| n.to_string())
                    .unwrap_or_default();
                let after = after(reservation, (&name, None), None, Some(&address));
                (Class::Attach(None, before, after), None)
            }
            (Some(address), Some((bound, owner)), Some((interface, _)))
                if bound.id == interface.id =>
            {
                if own(&owner, &bound, Some(&address)) {
                    (
                        Class::Own(Box::new((owner, bound)), false),
                        Some(interface.id),
                    )
                } else if owner.mode == AssignmentMode::Reserved && reserves(address.status) {
                    (Class::Keep, Some(interface.id))
                } else {
                    self.attach(view, reservation, &owner, &bound, Some(&address))? // (3)
                }
            }
            (Some(_), Some((_, owner)), Some((_, host))) if owner.id == host.id => {
                return refuse(
                    "the address and the client's identity are on two interfaces of one host (9)",
                );
            }
            (Some(_), Some(_), Some(_)) => {
                return refuse("the address and the client's identity are on two hosts (8)");
            }
            (Some(address), Some((bound, owner)), None) if key_of(&bound).is_none() => {
                self.attach(view, reservation, &owner, &bound, Some(&address))? // (6)
            }
            (Some(address), Some((bound, owner)), None) => {
                // The run's own interface with this one address follows the new identity.
                let alone = || -> Result<bool, MirrorError> {
                    Ok(Self::contents(view, owner.id)?
                        .iter()
                        .all(|(i, a)| i.id != bound.id || a.len() == 1))
                };
                if !own(&owner, &bound, Some(&address)) || !alone()? {
                    return refuse("the address is held by an interface with another identity (7)");
                }
                let id = bound.id;
                (Class::Own(Box::new((owner, bound)), true), Some(id))
            }
            (address, _, Some((interface, host))) => {
                // (5): another reservation of this client in the scope that stays, unless it
                // is the run's own one the mirror dropped.
                let twice = (Self::contents(view, host.id)?.into_iter())
                    .filter(|(i, _)| i.id == interface.id)
                    .flat_map(|(_, addresses)| addresses)
                    .any(|a| {
                        host.mode == AssignmentMode::Reserved
                            && reserves(a.status)
                            && scope.contains(&a.ip)
                            && (mirrored.contains_key(&(scope, a.ip)) || !self.own(&a.meta))
                    });
                if twice {
                    return refuse(
                        "the host already reserves another address of this scope for this client (5)",
                    );
                }
                if address.is_none() && own(&host, &interface, None) {
                    let id = interface.id;
                    (Class::Own(Box::new((host, interface)), true), Some(id))
                } else {
                    self.attach(view, reservation, &host, &interface, address.as_ref())? // (4)
                }
            }
        })
    }

    /// An attach to a person's host and interface (cases 3, 4 and 6), refused when `reserved`
    /// would also reserve another of the host's addresses (12).
    fn attach(
        &self,
        view: &dyn ReadView,
        reservation: &IrReservation,
        host: &Host,
        interface: &Interface,
        address: Option<&Address>,
    ) -> Result<(Class, Option<InterfaceId>), MirrorError> {
        if self.spreads(view, host, address.map(|a| a.id))? {
            let why = "reserved applies to the whole host, and another of its addresses lies in a scope (12)";
            return Ok((Class::Refuse(why), None));
        }
        let ip = reservation.ip;
        let before = match address {
            None => format!("{ip} not in IPAM"),
            Some(a) if a.interface.is_none() => format!("{ip} {}, on no interface", word(a.status)),
            Some(a) => format!("{ip} {}", word(a.status)),
        };
        let ours = (
            interface.name.as_str(),
            interface.mac,
            interface.client_id.as_ref(),
        );
        let before = shown(host.name.as_str(), host.mode, ours, &before);
        let after = after(
            reservation,
            (host.name.as_str(), host.meta.description.as_ref()),
            Some(interface),
            address,
        );
        Ok((
            Class::Attach(Some(host.id), before, after),
            Some(interface.id),
        ))
    }

    /// The row of one reservation of the scope; `taken` holds the names earlier new hosts of
    /// the scope took, in address order.
    fn row(
        &self,
        view: &dyn ReadView,
        reservation: &IrReservation,
        item: &str,
        class: Class,
        taken: &mut BTreeSet<HostName>,
    ) -> Result<Option<DiffRow>, MirrorError> {
        let mine = Some(identity(reservation));
        let row = |action| row(DiffKind::Reservation, item, action);
        Ok(match class {
            Class::Keep => None,
            Class::Refuse(why) => Some(row(DiffAction::Decide).values(mine, None).because(why)),
            Class::Attach(_, tenko, mirror) => {
                Some(row(DiffAction::Attach).values(Some(mirror), Some(tenko)))
            }
            Class::Create => {
                let mut name = None;
                for wanted in reservation
                    .name
                    .iter()
                    .cloned()
                    .chain(fallback(reservation.ip))
                {
                    if name.is_none() && self.free(view, &wanted, taken, None)? {
                        name = Some(wanted);
                    }
                }
                Some(match name {
                    None => row(DiffAction::Decide)
                        .values(mine, None)
                        .because("the name and its fallback are taken (16)"),
                    Some(name) => {
                        let shown = format!("host {name}: {}", identity(reservation));
                        taken.insert(name);
                        row(DiffAction::Create).values(Some(shown), None)
                    }
                })
            }
            Class::Own(own, changed) => {
                let (host, interface) = *own;
                // A changed Windows name only when it is free: a name never moves.
                let rename = match reservation.name.clone().filter(|name| *name != host.name) {
                    Some(name) if self.free(view, &name, taken, Some(host.id))? => Some(name),
                    _ => None,
                };
                let name = rename.clone().unwrap_or_else(|| host.name.clone());
                taken.extend(rename.clone());
                let changed = changed
                    || rename.is_some()
                    || reservation.description != host.meta.description
                    || reservation
                        .client
                        .mac
                        .is_some_and(|mac| interface.mac != Some(mac));
                let shown = format!("host {name}: {}", identity(reservation));
                changed.then(|| {
                    row(DiffAction::Update).values(Some(shown), Some(format!("host {}", host.name)))
                })
            }
        })
    }

    /// Whether no host of the default tenant but `own` holds `name`, and no earlier new host
    /// of the scope took it.
    fn free(
        &self,
        view: &dyn ReadView,
        name: &HostName,
        taken: &BTreeSet<HostName>,
        own: Option<HostId>,
    ) -> Result<bool, MirrorError> {
        let holder = self
            .tenant
            .map(|tenant| view.get_typed(&HOST_NAMES, &(tenant, name.clone())));
        let holder = holder.transpose()?.flatten().map(|(id, _)| id);
        Ok(!taken.contains(name) && (holder.is_none() || holder == own))
    }
}

/// Every reservation of the run by scope and address: `ir`'s, then those of each plan scope
/// in `snapshot` and in the snapshots of the run's other mirrors, read one at a time (the
/// caller holds the node's one read of a stored snapshot).
fn run_reservations(
    view: &dyn ReadView,
    snapshot: &Snapshot,
    ir: &IrScope,
    cx: &Context,
) -> Result<BTreeMap<(IpNet, IpAddr), IrReservation>, MirrorError> {
    let mut mirrored = BTreeMap::new();
    let mut keep = |scope: &IrScope| {
        for reservation in &scope.reservations {
            mirrored
                .entry((scope.cidr, reservation.ip))
                .or_insert_with(|| reservation.clone());
        }
    };
    keep(ir);
    let networks = &cx.networks;
    let planned =
        |scope: &&IrScope| matches!(scope.cidr, IpNet::V4(net) if networks.contains(&net));
    snapshot
        .envelope
        .dhcp
        .scopes
        .iter()
        .filter(planned)
        .for_each(&mut keep);
    for (id, mirror, _) in view.scan_typed(&MIRRORS, KeyRange::all(), usize::MAX, false)? {
        if cx.run.is_some()
            && id != snapshot.mirror
            && mirror.created.by.delegation() == cx.run
            && let Some((other, _)) = view.get_typed(&SNAPSHOTS, &id)?
        {
            other
                .envelope
                .dhcp
                .scopes
                .iter()
                .filter(planned)
                .for_each(&mut keep);
        }
    }
    Ok(mirrored)
}

/// The reservations of `ir`, a scope of `snapshot`, against IPAM in `view`, and Tenko's
/// reservations in `data` (the scope's own data, empty without a scope) the mirror lacks.
/// The caller holds the node's one read of a stored snapshot: the run's other snapshots (at
/// most one per mirror of the run) are read here one at a time, and only the reservations of
/// their plan scopes are kept.
///
/// # Errors
///
/// A store error.
pub(super) fn planned(
    view: &dyn ReadView,
    snapshot: &Snapshot,
    ir: &IrScope,
    data: &DhcpData,
) -> Result<Vec<Planned>, MirrorError> {
    let mut cx = Context::read(view, snapshot)?;
    let mirrored = run_reservations(view, snapshot, ir, &cx)?;
    let wanted = mirrored
        .values()
        .filter_map(|r| r.client.client_id.as_ref())
        .collect();
    cx.client_ids(view, &wanted)?;

    // Case 14: an identity twice in one scope, or in an attach and another reservation of the
    // run; a person's host that two reservations of the run would attach.
    let mut classes = BTreeMap::new();
    let (mut keys, mut hosts) = (
        BTreeMap::<Key, Vec<_>>::new(),
        BTreeMap::<HostId, Vec<_>>::new(),
    );
    for (&(scope, ip), reservation) in &mirrored {
        let (class, interface) = cx.classify(view, &mirrored, scope, reservation)?;
        if let Some(key) = key(
            reservation.client.mac,
            reservation.client.client_id.as_ref(),
        ) {
            keys.entry(key)
                .or_default()
                .push(((scope, ip), matches!(class, Class::Attach(..))));
        }
        if let Class::Attach(Some(host), ..) = class {
            hosts.entry(host).or_default().push((scope, ip));
        }
        if scope == ir.cidr {
            classes.insert(ip, (class, interface));
        }
    }
    let mut ambiguous: BTreeSet<_> = hosts
        .into_values()
        .filter(|found| found.len() > 1)
        .flatten()
        .collect();
    for found in keys.into_values() {
        let scopes: BTreeSet<_> = found.iter().map(|((scope, _), _)| scope).collect();
        if found.len() > 1
            && (scopes.len() < found.len() || found.iter().any(|(_, attach)| *attach))
        {
            ambiguous.extend(found.into_iter().map(|(at, _)| at));
        }
    }

    let index: BTreeMap<IpAddr, usize> = ir
        .reservations
        .iter()
        .enumerate()
        .map(|(i, r)| (r.ip, i))
        .collect();
    let (mut taken, mut out) = (BTreeSet::new(), Vec::new());
    for (ip, (class, interface)) in classes {
        let i = index[&ip];
        let reservation = &ir.reservations[i];
        let item = ip.to_string();
        let class = if ambiguous.contains(&(ir.cidr, ip)) {
            Class::Refuse(
                "the client's identity or its host is in more than one reservation of the run, so the outcome would depend on which scope runs first (14)",
            )
        } else {
            class
        };
        let row = cx.row(view, reservation, &item, class, &mut taken)?;
        out.push(Planned {
            row,
            index: Some(i),
            interface,
        });
    }

    for address in data
        .addresses
        .values()
        .filter(|a| !index.contains_key(&a.ip))
    {
        let interface = address.interface.and_then(|id| data.interfaces.get(&id));
        if let Some(host) = interface
            .and_then(|i| data.hosts.get(&i.host))
            .filter(|h| h.mode == AssignmentMode::Reserved)
        {
            let row = row(
                DiffKind::Reservation,
                address.ip.to_string(),
                DiffAction::Remove,
            );
            let row = row.values(None, Some(format!("host {}", host.name)));
            out.push(Planned {
                row: Some(row),
                index: None,
                interface: None,
            });
        }
    }
    Ok(out)
}
