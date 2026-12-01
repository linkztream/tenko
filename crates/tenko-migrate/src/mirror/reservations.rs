//! The reservations of a mirrored scope (plan section 2.5, its amendment of 2026-12-01 holds
//! the collision table): each one classified against IPAM by its address in the default VRF
//! and by its client identity, as a row of the diff.
//!
//! - An interface holds the identity when its own key equals the row's: the client
//!   identifier when there is one, else the MAC address; `01` and a MAC address is that MAC
//!   address wherever two keys are compared.
//! - Free text from the mirror or from IPAM enters a row only through [`quoted`].
//! - Only this scope's reservations are classified in full. The run's other reservations
//!   (every plan scope in every mirror the run created) are read as their address and
//!   identity only, and classified only when they can change one of this scope's rows (case
//!   14): when they share an identity with this scope, or lie on a host this scope attaches.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    rc::Rc,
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

/// The reason of case 11, for the host at the address and for the holder.
const OUTSIDE: &str =
    "the host is locked, unmanaged, decommissioned or outside the default tenant or VRF (11)";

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

/// One client however it is keyed: `01` and a MAC address is that MAC address.
fn client(key: Key) -> Key {
    match key {
        Key::Id(id) => mac_in(Some(&id)).map_or(Key::Id(id), Key::Mac),
        mac @ Key::Mac(_) => mac,
    }
}

/// The client identifier `01` and six octets names a MAC address.
fn mac_in(client_id: Option<&HexBytes>) -> Option<MacAddr> {
    match client_id.map(|id| id.0.as_slice()) {
        Some([1, octets @ ..]) => Some(MacAddr::new(<[u8; 6]>::try_from(octets).ok()?)),
        _ => None,
    }
}

/// The client identifier `01` and the MAC address.
fn id_of(mac: MacAddr) -> HexBytes {
    HexBytes([&[1][..], &mac.octets()[..]].concat())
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

/// Free text as a row shows it: quoted, with every quote, backslash, control and format
/// character escaped, so it cannot pass for the row's own words or reorder them.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.escape_debug())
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
    /// A person's host and interface, Tenko's values and after.
    Attach(HostId, String, String),
    /// A person's address on no interface: a new host and `eth0` take it.
    AttachNew(Box<Address>),
    /// The reason, and the host at the address when there is one.
    Refuse(&'static str, Option<HostName>),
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
    /// The contents of each host read so far.
    contents: RefCell<HashMap<HostId, Rc<Contents>>>,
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

/// A host, one interface and one address as a row shows them.
fn shown(
    host: &str,
    mode: AssignmentMode,
    interface: (&str, Option<MacAddr>, Option<&HexBytes>),
    address: &str,
) -> String {
    let mac = interface
        .1
        .map_or_else(|| "none".to_owned(), |mac| mac.to_string());
    let id = interface
        .2
        .map_or_else(|| "none".to_owned(), |id| to_hex(&id.0));
    let name = quoted(interface.0);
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
        (Some(text), None) => format!("; description {}", quoted(text)),
        (Some(text), Some(ours)) if ours != text => {
            format!("; description not carried: {}", quoted(text))
        }
        _ => String::new(),
    };
    let (name, mac, id) = interface.map_or((DEFAULT_INTERFACE, None, None), |i| {
        (i.name.as_str(), i.mac, i.client_id.as_ref())
    });
    let client = &reservation.client;
    let interface = (name, client.mac.or(mac), client.client_id.as_ref().or(id));
    let planned = address.is_some_and(|a| a.status == Status::Planned);
    let status = if planned {
        Status::Planned
    } else {
        Status::Active
    };
    let address = format!("{} {}", reservation.ip, word(status));
    shown(host.0, AssignmentMode::Reserved, interface, &address) + &described
}

/// The name of a new host when the mirror's is missing or taken: `dhcp-` and its address.
fn fallback(ip: IpAddr) -> Option<HostName> {
    HostName::new(&format!("dhcp-{}", ip.to_string().replace(['.', ':'], "-"))).ok()
}

/// A reservation of another scope or mirror of the run, as case 14 needs it: its address
/// and identity, nothing of its text.
fn slim(reservation: &IrReservation) -> IrReservation {
    IrReservation {
        ip: reservation.ip,
        client: reservation.client.clone(),
        name: None,
        source_name: None,
        description: None,
        bootp: false,
        options: Vec::new(),
        origin: tenko_core::ir::SourceLocation::default(),
    }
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
        let vrf = tenant.map(|tenant| view.get_typed(&VRF_NAMES, &(tenant, default)));
        let vrf = vrf.transpose()?.flatten().map(|(id, _)| id);
        let run = (view.get_typed(&MIRRORS, &snapshot.mirror)?)
            .and_then(|(mirror, _)| mirror.created.by.delegation());
        let plan = run
            .map(|run| view.get_typed(&RUN_PLANS, &run))
            .transpose()?
            .flatten();
        let networks = plan.map(|(plan, _)| plan.scopes).unwrap_or_default();
        let (ids, contents) = (HashMap::new(), RefCell::default());
        Ok(Self {
            run,
            networks,
            tenant,
            vrf,
            ids,
            contents,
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
        wanted: &BTreeSet<HexBytes>,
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

    /// A host's live interfaces with their live addresses, read once per diff.
    fn contents(&self, view: &dyn ReadView, host: HostId) -> Result<Rc<Contents>, MirrorError> {
        if let Some(found) = self.contents.borrow().get(&host) {
            return Ok(Rc::clone(found));
        }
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
        let out = Rc::new(out);
        self.contents.borrow_mut().insert(host, Rc::clone(&out));
        Ok(out)
    }

    /// The reason to refuse an attach that would also make another address of the host a
    /// reservation: of `gains`, the interface that takes the identity, another address in
    /// `scope` (5) or in another scope or network of the plan (12); of the host's interfaces
    /// with an identity, when `reserved` is new to the host (12).
    fn spreads(
        &self,
        view: &dyn ReadView,
        host: &Host,
        gains: Option<InterfaceId>,
        except: Option<AddressId>,
        scope: IpNet,
    ) -> Result<Option<&'static str>, MirrorError> {
        let new_mode = host.mode != AssignmentMode::Reserved;
        for (interface, addresses) in self.contents(view, host.id)?.iter() {
            let gaining = Some(interface.id) == gains;
            if !(gaining || new_mode && key_of(interface).is_some()) {
                continue;
            }
            for address in addresses
                .iter()
                .filter(|a| Some(a.id) != except && reserves(a.status))
            {
                if gaining && scope.contains(&address.ip) {
                    return Ok(Some(
                        "the interface already holds another address of this scope, which would become a second reservation of the client (5)",
                    ));
                }
                let planned = matches!(address.ip, IpAddr::V4(ip) if self.networks.iter().any(|net| net.contains(&ip)));
                if planned || view.get_typed(&SCOPES, &address.prefix)?.is_some() {
                    return Ok(Some(
                        "reserved applies to the whole host, and another of its addresses lies in a scope (12)",
                    ));
                }
            }
        }
        Ok(None)
    }

    /// The class of one reservation of `scope` (the cases of the design note's table, its
    /// number in brackets), with the interface its options compare with; `wanted` is its
    /// key, `mirrored` every reservation of the run by scope and address.
    #[allow(
        clippy::too_many_lines,
        reason = "one match over the facts, the cases of the table in its order"
    )]
    fn classify(
        &self,
        view: &dyn ReadView,
        mirrored: &BTreeSet<(IpNet, IpAddr)>,
        scope: IpNet,
        reservation: &IrReservation,
        wanted: Option<&Key>,
    ) -> Result<(Class, Option<InterfaceId>), MirrorError> {
        let refuse = |why| Ok((Class::Refuse(why, None), None));
        let (ip, IrClientId { mac, client_id }) = (reservation.ip, &reservation.client);
        let (IpAddr::V4(_), Some(wanted)) = (ip, wanted) else {
            return refuse("an IPv6 reservation; the mirror serves DHCPv4 (15)");
        };
        // The facts, each read once: every live interface with the MAC address or the client
        // identifier in either field (a MAC address also as `01` and that address), the live
        // address at the IP and its interface.
        let mut found = BTreeMap::new();
        let mac = mac.or_else(|| mac_in(client_id.as_ref()));
        if let Some(mac) = mac {
            let range = KeyRange::prefix(encode_key(&(mac,)));
            for ((_, id), (), _) in view.scan_typed(&INTERFACE_MACS, range, usize::MAX, false)? {
                found.extend(live(view.get_typed(&INTERFACES, &id)?).map(|i| (id, i)));
            }
        }
        for id in client_id.iter().cloned().chain(mac.map(id_of)) {
            found.extend(
                self.ids
                    .get(&id)
                    .into_iter()
                    .flatten()
                    .map(|i| (i.id, i.clone())),
            );
        }
        if found
            .values()
            .any(|interface| key_of(interface).as_ref() != Some(wanted))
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
        let at_ip = bound.as_ref().map(|(_, host)| host.name.clone());
        let refuse_at = |why| Ok((Class::Refuse(why, at_ip.clone()), None));
        if (holder.iter().chain(&bound)).any(|(_, h)| {
            h.lock
                || h.mode == AssignmentMode::Unmanaged
                || h.decommissioned.is_some()
                || Some(h.tenant) != self.tenant
        }) {
            return refuse_at(OUTSIDE);
        }
        let own = |h: &Host, i: &Interface, a: Option<&Address>| {
            self.own(&h.meta) && self.own(&i.meta) && a.is_none_or(|a| self.own(&a.meta))
        };
        if let Some((interface, host)) = &holder {
            // A host a person keeps in another VRF: an attach would add an address of the
            // default VRF to it.
            let contents = self.contents(view, host.id)?;
            let mut addresses = contents
                .iter()
                .flat_map(|(_, addresses)| addresses)
                .peekable();
            if addresses.peek().is_some() && addresses.all(|a| Some(a.vrf) != self.vrf) {
                return refuse_at(OUTSIDE);
            }
            // F159: an attach never replaces a MAC address a person set.
            let replaced = interface
                .mac
                .zip(reservation.client.mac)
                .is_some_and(|(ours, theirs)| ours != theirs);
            if replaced && !own(host, interface, None) {
                return refuse_at(
                    "the interface holds the client identifier with another MAC address, which an attach would replace (13)",
                );
            }
        }
        Ok(match (address, bound, holder) {
            (None, _, None) => (Class::Create, None),
            (Some(address), None, None) => (Class::AttachNew(Box::new(address)), None), // (2)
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
                    self.attach(
                        view,
                        scope,
                        reservation,
                        (&owner, &bound, false),
                        Some(&address),
                    )? // (3)
                }
            }
            (Some(_), Some((_, owner)), Some((_, host))) if owner.id == host.id => {
                return refuse_at(
                    "the address and the client's identity are on two interfaces of one host (9)",
                );
            }
            (Some(_), Some(_), Some(_)) => {
                return refuse_at("the address and the client's identity are on two hosts (8)");
            }
            (Some(address), Some((bound, owner)), None) if key_of(&bound).is_none() => {
                self.attach(
                    view,
                    scope,
                    reservation,
                    (&owner, &bound, true),
                    Some(&address),
                )? // (6)
            }
            (Some(address), Some((bound, owner)), None) => {
                // The run's own interface with this one address follows the new identity.
                let contents = self.contents(view, owner.id)?;
                let alone = contents
                    .iter()
                    .all(|(i, a)| i.id != bound.id || a.len() == 1);
                if !own(&owner, &bound, Some(&address)) || !alone {
                    return refuse_at(
                        "the address is held by an interface with another identity (7)",
                    );
                }
                let id = bound.id;
                (Class::Own(Box::new((owner, bound)), true), Some(id))
            }
            (address, _, Some((interface, host))) => {
                // (5): another reservation of this client in the scope that stays, unless it
                // is the run's own one the mirror dropped.
                let contents = self.contents(view, host.id)?;
                let twice = (contents.iter())
                    .filter(|(i, _)| i.id == interface.id)
                    .flat_map(|(_, addresses)| addresses)
                    .any(|a| {
                        host.mode == AssignmentMode::Reserved
                            && reserves(a.status)
                            && scope.contains(&a.ip)
                            && (mirrored.contains(&(scope, a.ip)) || !self.own(&a.meta))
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
                    self.attach(
                        view,
                        scope,
                        reservation,
                        (&host, &interface, false),
                        address.as_ref(),
                    )? // (4)
                }
            }
        })
    }

    /// An attach to a person's host and interface (cases 3, 4 and 6; `gains` when the
    /// interface takes the identity), refused when it would make another address a
    /// reservation too (5, 12).
    fn attach(
        &self,
        view: &dyn ReadView,
        scope: IpNet,
        reservation: &IrReservation,
        (host, interface, gains): (&Host, &Interface, bool),
        address: Option<&Address>,
    ) -> Result<(Class, Option<InterfaceId>), MirrorError> {
        let gains = gains.then_some(interface.id);
        if let Some(why) = self.spreads(view, host, gains, address.map(|a| a.id), scope)? {
            return Ok((Class::Refuse(why, Some(host.name.clone())), None));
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
        Ok((Class::Attach(host.id, before, after), Some(interface.id)))
    }

    /// The name of a new host: the mirror's when free, else the fallback when free (case 16
    /// when neither is); it is then taken for the rest of the scope.
    fn name(
        &self,
        view: &dyn ReadView,
        reservation: &IrReservation,
        taken: &mut BTreeSet<HostName>,
    ) -> Result<Option<HostName>, MirrorError> {
        for name in reservation
            .name
            .iter()
            .cloned()
            .chain(fallback(reservation.ip))
        {
            if self.free(view, &name, taken, None)? {
                taken.insert(name.clone());
                return Ok(Some(name));
            }
        }
        Ok(None)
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
        let decide = |why, tenko: Option<HostName>| {
            row(DiffAction::Decide)
                .values(mine.clone(), tenko.map(|h| format!("host {h}")))
                .because(why)
        };
        let untaken = "the name and its fallback are taken (16)";
        Ok(match class {
            Class::Keep => None,
            Class::Refuse(why, tenko) => Some(decide(why, tenko)),
            Class::Attach(_, tenko, mirror) => {
                Some(row(DiffAction::Attach).values(Some(mirror), Some(tenko)))
            }
            Class::AttachNew(address) => Some(match self.name(view, reservation, taken)? {
                None => decide(untaken, None),
                Some(name) => {
                    let ip = reservation.ip;
                    let before = format!("{ip} {}, on no interface", word(address.status));
                    let after = after(reservation, (name.as_str(), None), None, Some(&address));
                    row(DiffAction::Attach).values(Some(after), Some(before))
                }
            }),
            Class::Create => Some(match self.name(view, reservation, taken)? {
                None => decide(untaken, None),
                Some(name) => row(DiffAction::Create).values(
                    Some(format!("host {name}: {}", identity(reservation))),
                    None,
                ),
            }),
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

/// The run's other reservations by scope and address, slim: each plan scope of `snapshot`
/// but `ir`, and of the snapshots of the run's other mirrors, read one at a time (the
/// caller holds the node's one read of a stored snapshot). An address of `ir` is `ir`'s. A
/// mirror of the run without a snapshot holds no reservation yet: its conflict with this
/// scope becomes a row once it pushes, and the prepare writes nothing of it meanwhile.
fn others(
    view: &dyn ReadView,
    snapshot: &Snapshot,
    ir: &IrScope,
    cx: &Context,
) -> Result<BTreeMap<(IpNet, IpAddr), IrReservation>, MirrorError> {
    let (mut out, networks) = (BTreeMap::new(), &cx.networks);
    let ours: BTreeSet<IpAddr> = ir.reservations.iter().map(|r| r.ip).collect();
    let mut keep = |scopes: &[IrScope]| {
        let planned = scopes
            .iter()
            .filter(|scope| matches!(scope.cidr, IpNet::V4(net) if networks.contains(&net)));
        for scope in planned {
            for reservation in &scope.reservations {
                if scope.cidr != ir.cidr || !ours.contains(&reservation.ip) {
                    out.entry((scope.cidr, reservation.ip))
                        .or_insert_with(|| slim(reservation));
                }
            }
        }
    };
    keep(&snapshot.envelope.dhcp.scopes);
    for (id, mirror, _) in view.scan_typed(&MIRRORS, KeyRange::all(), usize::MAX, false)? {
        if cx.run.is_some()
            && id != snapshot.mirror
            && mirror.created.by.delegation() == cx.run
            && let Some((other, _)) = view.get_typed(&SNAPSHOTS, &id)?
        {
            keep(&other.envelope.dhcp.scopes);
        }
    }
    Ok(out)
}

/// This scope's classes in full, then each other reservation of the run that shares a
/// client with it or lies on a host it attaches; and the reservations case 14 refuses: a
/// client in an attach and another reservation of the run or twice in one scope, a person's
/// host two reservations attach. `keys` holds the key of each of `ir`'s reservations, then of
/// each of `others`.
#[allow(
    clippy::type_complexity,
    reason = "the two results of one pass, used once"
)]
fn classes(
    cx: &Context,
    view: &dyn ReadView,
    ir: &IrScope,
    others: &BTreeMap<(IpNet, IpAddr), IrReservation>,
    keys: &[Option<Key>],
    mirrored: &BTreeSet<(IpNet, IpAddr)>,
) -> Result<
    (
        Vec<(usize, Class, Option<InterfaceId>)>,
        BTreeSet<(IpNet, IpAddr)>,
    ),
    MirrorError,
> {
    let (mut groups, mut hosts) = (
        BTreeMap::<Key, Vec<_>>::new(),
        BTreeMap::<HostId, Vec<_>>::new(),
    );
    let mut note = |at, key: &Option<Key>, class: &Class| {
        if let Some(key) = key {
            groups
                .entry(client(key.clone()))
                .or_default()
                .push((at, matches!(class, Class::Attach(..) | Class::AttachNew(_))));
        }
        if let Class::Attach(host, ..) = class {
            hosts.entry(*host).or_default().push(at);
        }
    };
    let mut classes = Vec::new();
    for (i, reservation) in ir.reservations.iter().enumerate() {
        let (class, interface) =
            cx.classify(view, mirrored, ir.cidr, reservation, keys[i].as_ref())?;
        note((ir.cidr, reservation.ip), &keys[i], &class);
        classes.push((i, class, interface));
    }
    let (mut near_keys, mut near_ips) = (BTreeSet::new(), BTreeSet::new());
    near_keys.extend(
        keys[..ir.reservations.len()]
            .iter()
            .flatten()
            .cloned()
            .map(client),
    );
    for (_, class, _) in &classes {
        if let Class::Attach(host, ..) = class {
            for (interface, addresses) in cx.contents(view, *host)?.iter() {
                near_keys.extend(key_of(interface).map(client));
                near_ips.extend(addresses.iter().map(|a| a.ip));
            }
        }
    }
    for ((&(scope, ip), reservation), key) in others.iter().zip(&keys[ir.reservations.len()..]) {
        if key
            .clone()
            .map(client)
            .is_some_and(|key| near_keys.contains(&key))
            || near_ips.contains(&ip)
        {
            let (class, _) = cx.classify(view, mirrored, scope, reservation, key.as_ref())?;
            note((scope, ip), key, &class);
        }
    }
    let mut ambiguous: BTreeSet<_> = hosts
        .into_values()
        .filter(|found| found.len() > 1)
        .flatten()
        .collect();
    for found in groups.into_values() {
        let scopes: BTreeSet<_> = found.iter().map(|((scope, _), _)| scope).collect();
        if found.len() > 1
            && (scopes.len() < found.len() || found.iter().any(|(_, attach)| *attach))
        {
            ambiguous.extend(found.into_iter().map(|(at, _)| at));
        }
    }

    Ok((classes, ambiguous))
}

/// The reservations of `ir`, a scope of `snapshot`, against IPAM in `view`, and Tenko's
/// reservations in `data` (the scope's own data, empty without a scope) the mirror lacks.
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
    let others = others(view, snapshot, ir, &cx)?;
    let all = || {
        ir.reservations
            .iter()
            .map(|r| (ir.cidr, r))
            .chain(others.iter().map(|((scope, _), r)| (*scope, r)))
    };
    let keys: Vec<_> = all()
        .map(|(_, r)| key(r.client.mac, r.client.client_id.as_ref()))
        .collect();
    let mac_ids = all().filter_map(|(_, r)| {
        r.client
            .mac
            .or_else(|| mac_in(r.client.client_id.as_ref()))
            .map(id_of)
    });
    let wanted = keys.iter().flatten().filter_map(|key| match key {
        Key::Id(id) => Some(id.clone()),
        Key::Mac(_) => None,
    });
    cx.client_ids(view, &wanted.chain(mac_ids).collect())?;
    let mirrored: BTreeSet<_> = all().map(|(scope, r)| (scope, r.ip)).collect();

    let (mut classes, ambiguous) = classes(&cx, view, ir, &others, &keys, &mirrored)?;
    classes.sort_by_key(|(i, _, _)| ir.reservations[*i].ip);
    let (mut taken, mut out) = (BTreeSet::new(), Vec::new());
    for (i, class, interface) in classes {
        let reservation = &ir.reservations[i];
        let class = if ambiguous.contains(&(ir.cidr, reservation.ip)) {
            Class::Refuse(
                "the client's identity or its host is in more than one reservation of the run, so the outcome would depend on which scope runs first (14)",
                None,
            )
        } else {
            class
        };
        let row = cx.row(
            view,
            reservation,
            &reservation.ip.to_string(),
            class,
            &mut taken,
        )?;
        out.push(Planned {
            row,
            index: Some(i),
            interface,
        });
    }

    let ours: BTreeSet<IpAddr> = ir.reservations.iter().map(|r| r.ip).collect();
    for address in data.addresses.values().filter(|a| !ours.contains(&a.ip)) {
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
