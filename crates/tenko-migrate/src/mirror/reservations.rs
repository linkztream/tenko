//! The reservations of a mirrored scope (plan section 2.5, its amendment of 2026-12-01 holds
//! the collision table): each one classified against IPAM by its address in the default VRF
//! and by its client identity, as a row of the diff.
//!
//! - A row is keyed by Windows' key S ([`key`]), and an interface holds it when the key of
//!   its reservation identity is S ([`key_of`]): a person's MAC address S, a client
//!   identifier of any type octet and S, or the run's row marked with S. The run writes every
//!   reservation as a marked row (`Interface::windows_key`, no MAC address or client
//!   identifier), which the `dhcp` role serves to every form of request that carries S.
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
    AddressId, DelegationId, HostId, InterfaceId, MacAddr, PrefixId, Principal, Revision,
    SessionId, SystemComponent, TenantId, VrfId,
    auth::Delegated,
    codec::encode_key,
    dhcp::{
        OptionOwner,
        lease::{MAX_CLIENT_ID, reserved_key},
        tables::{OPTION_SETS, SCOPES},
    },
    ipam::{Address, AssignmentMode, Host, Interface, Meta, Status},
    ir::dhcp::{IrReservation, IrScope},
    migrate::{
        Snapshot,
        tables::{MIRRORS, RUN_PLANS, RUNS, SNAPSHOTS},
    },
    net::HostName,
    serde_util::to_hex,
    text::first_hidden,
};
use tenko_dhcp::feed::DhcpData;
use tenko_ipam::{
    Entity,
    import::reconcile::HOST_CREDENTIALS,
    net::Family,
    plan::clean_description,
    reconcile::names::NAME_CHOICES,
    reserve::{self, DEFAULT_INTERFACE},
    tables::{
        ADDRESS_IPS, ADDRESSES, HOST_INTERFACES, HOST_NAMES, HOSTS, INTERFACE_ADDRESSES,
        INTERFACE_MACS, INTERFACES, TENANT_NAMES, VRF_NAMES,
    },
    topology::stored::WLAN_EXCEPTIONS,
};
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use tenko_auth::delegation;

use super::{DiffAction, DiffKind, DiffRow, MirrorError, diff::row};

/// The interfaces read at once while looking for client identifiers.
const PAGE: usize = 1_024;

/// The reason of case 11, for the host at the address and for the holder.
const OUTSIDE: &str =
    "the host is locked, unmanaged, decommissioned or outside the default tenant or VRF (11)";

/// Windows' key S of a reservation: the exporter's one field, six octets in `mac`, others in
/// `client_id`. None for a row with both fields or neither, or a key outside 1 to 254 octets:
/// a stored snapshot is not checked again when it is read, so the diff refuses such a row.
pub(super) fn key(reservation: &IrReservation) -> Option<Vec<u8>> {
    let key = match (&reservation.client.mac, &reservation.client.client_id) {
        (Some(mac), None) => mac.octets().to_vec(),
        (None, Some(id)) => id.0.clone(),
        _ => return None,
    };
    (1..MAX_CLIENT_ID).contains(&key.len()).then_some(key)
}

/// Windows' key of the interface's reservation identity: the one encoder
/// ([`reserve::identity`]) and the one decoder ([`reserved_key`]).
fn key_of(interface: &Interface) -> Option<Vec<u8>> {
    reserved_key(&reserve::identity(interface, Family::V4)?).map(<[u8]>::to_vec)
}

/// Whether the interface has any client identity (IPAM-18).
fn keyed(interface: &Interface) -> bool {
    reserve::identity(interface, Family::V4).is_some()
}

/// The reservation's key as the diff shows it: the address and this hex key are all a row
/// says of the client.
pub(super) fn identity(reservation: &IrReservation) -> String {
    key(reservation).map_or_else(String::new, |key| format!("windows-key {}", to_hex(&key)))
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
    /// What the prepare writes for it ([`super::writes`]): only objects the run created and
    /// nobody else changed, never an attach.
    pub change: Option<Change>,
}

/// A change of the run's own objects that a row stands for.
pub(super) enum Change {
    /// A new host of mode `reserved`, named so, with `eth0` and the reservation's address
    /// and description (in IPAM's stored form).
    Create(HostName, Box<IrReservation>),
    /// The run's host and interface follow the reservation: its identity, its address, its
    /// description, and the Windows name when it changed and is free.
    Own {
        host: Box<Host>,
        interface: InterfaceId,
        rename: Option<HostName>,
        reservation: Box<IrReservation>,
    },
    /// What goes of one run host ([`removal`]), deleted without cascade in one write so a
    /// chunk never splits it: its addresses, then its interfaces, then the host. Each object
    /// with its stamps: its revision pins the deletion, its description weighs in the batch
    /// estimate (the history and the audit record carry it).
    Delete(Vec<(tenko_core::ObjectRef, Meta)>),
}

enum Class {
    Keep,
    Create,
    /// The run's own host and interface follow the mirror; `true` when the address or the
    /// identity changes, whatever the name and the description do.
    /// The second `bool`: the reservation owns the host's name and description
    /// ([`Context::owns`]); another scope's reservation on the same run host carries neither.
    Own(Box<(Host, Interface)>, bool, bool),
    /// A person's host and interface, Tenko's values and after, and the reason when the
    /// person, not the prepare, makes the change ([`rekey`]).
    Attach(HostId, String, String, Option<String>),
    /// A person's address on no interface: a new host and `eth0` take it.
    AttachNew(Box<Address>),
    /// The reason, and the host at the address when there is one.
    Refuse(&'static str, Option<HostName>),
}

/// A live host's interfaces with their live addresses.
type Contents = Vec<(Interface, Vec<Address>)>;

/// A host's contents and what the rows ask of them, worked out once per diff, so a row costs
/// the same however many addresses the host holds.
struct Facts {
    contents: Contents,
    /// The host has addresses, and all of them lie outside the default VRF (case 11).
    elsewhere: bool,
    /// Per interface and scope: whether the interface reserves another address of the scope
    /// that stays (case 5).
    twice: RefCell<HashMap<(InterfaceId, IpNet), bool>>,
    /// Per interface that gains the identity (none: no interface gains it) and scope: the
    /// first two addresses `spreads` refuses for, with the reason. A row's own address
    /// removes at most one of them.
    spreads: RefCell<SpreadHits>,
}

/// See [`Facts::spreads`].
type SpreadHits = HashMap<(Option<InterfaceId>, IpNet), Vec<(AddressId, &'static str)>>;

/// The run the diff classifies for, and what it reads once for every reservation.
struct Context {
    run: Option<DelegationId>,
    networks: Vec<Ipv4Net>,
    tenant: Option<TenantId>,
    vrf: Option<VrfId>,
    /// The live interfaces with a client identifier or Windows' key that hold each key of the
    /// run's reservations ([`Context::held`]).
    ids: HashMap<Vec<u8>, Vec<Interface>>,
    /// The contents of each host read so far.
    contents: RefCell<HashMap<HostId, Rc<Facts>>>,
    /// Whether each prefix read so far has a DHCP scope.
    scoped: RefCell<HashMap<PrefixId, bool>>,
    /// The run's latest recorded sitting and its session, for the gate of [`planned`]; none
    /// without a run or without a recorded sitting (then the gate holds every write: fail
    /// closed).
    sitting: Option<(Delegated, SessionId)>,
}

/// The reason on every reservation row of a scope whose writes wait (F163, the gate of
/// [`planned`]).
const WAITS: &str = "waits for a later sitting: approve a new sitting";

/// Whether `meta` is an object of the run that `sitting` (acting as `principal`) wrote: the
/// run made it and nobody else changed it since, and its last change is the sitting's
/// ([`delegation::made_by_sitting`]). Such an object changes only in a later sitting (F163).
pub(super) fn made_here(sitting: &Delegated, principal: &Principal, meta: &Meta) -> bool {
    meta.created.by.delegation() == Some(sitting.id)
        && meta.updated.by.delegation() == Some(sitting.id)
        && delegation::made_by_sitting(sitting, principal, &meta.updated)
}

/// A live object with its revision: IPAM stores `meta.revision` as zero and fills it from
/// the row's version when it reads, so the commands built from it are pinned to what was read.
fn live<T: Entity>(found: Option<(T, Revision)>) -> Option<T> {
    let (mut object, revision) = found?;
    object.meta_mut().revision = revision;
    (!object.meta().is_deleted()).then_some(object)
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

/// A host, one interface and one address as a row shows them: the interface's name, and its
/// MAC address, client identifier and Windows' key when `values` gives them, else `mac`.
fn shown(
    host: &str,
    mode: AssignmentMode,
    (name, values): (&str, Option<&Interface>),
    mac: Option<MacAddr>,
    address: &str,
) -> String {
    let mac = values.map_or(mac, |i| i.mac);
    let mac = mac.map_or_else(|| "none".to_owned(), |m| m.to_string());
    let id = (values.and_then(|i| i.client_id.as_ref()))
        .map_or_else(|| "none".to_owned(), |id| to_hex(&id.0));
    let key = values.and_then(|i| i.windows_key.as_ref());
    let windows = key.map_or_else(String::new, |key| {
        format!(", windows-key {}", to_hex(&key.0))
    });
    let name = quoted(name);
    format!(
        "host {host}: mode {}; {name} mac {mac}, client-id {id}{windows}; {address}",
        word(mode)
    )
}

/// The row that asks a person to key their reserved interface by the MAC address `mac`,
/// Windows' key of six octets, in place of its client identifier. The prepare writes nothing
/// for it, and step 1 waits for the person's change.
fn rekey(host: &Host, interface: &Interface, address: &Address, mac: MacAddr) -> Class {
    let at = format!("{} {}", address.ip, word(address.status));
    let by_mac = Interface {
        mac: Some(mac),
        client_id: None,
        ..interface.clone()
    };
    let show = |values| shown(host.name.as_str(), host.mode, values, None, &at);
    let before = show((interface.name.as_str(), Some(interface)));
    let after = show((interface.name.as_str(), Some(&by_mac)));
    let why = format!(
        "Windows also serves this client without a client identifier; replace the client identifier of the interface with MAC address {mac}"
    );
    Class::Attach(host.id, before, after, Some(why))
}

/// The decision on the run's row of an earlier build that holds S raw as its client
/// identifier, which a person changed since: kept, no client would reach it.
const RAW: &str = "the interface's client identifier is S itself, which no client presents, and a person changed the row since the run wrote it: delete the interface with all its addresses, their DNS names with them, also those outside this scope, and the prepare writes the reservation again (7)";

/// What an attach asks for, as its row shows it: the host (its name and description) in mode
/// `reserved`, its interface (none: a new `eth0`) with its own identity when it holds the
/// client, else with Windows' key, the address active unless it is planned, and the Windows
/// description where the host has none.
fn after(
    reservation: &IrReservation,
    host: (&str, Option<&String>),
    interface: Option<&Interface>,
    address: Option<&Address>,
) -> String {
    let described = match (&described(reservation).ok().flatten(), host.1) {
        (Some(text), None) => format!("; description {}", quoted(text)),
        (Some(text), Some(ours)) if ours != text => {
            format!("; description not carried: {}", quoted(text))
        }
        _ => String::new(),
    };
    // A person cannot set Windows' key: the row asks for the MAC address S where S has six
    // octets, else for the address to go, so that the prepare writes its own marked row.
    let windows = key(reservation).unwrap_or_default();
    let mac = <[u8; 6]>::try_from(windows.as_slice())
        .ok()
        .map(MacAddr::new);
    let planned = address.is_some_and(|a| a.status == Status::Planned);
    let status = if planned {
        Status::Planned
    } else {
        Status::Active
    };
    let address = format!("{} {}", reservation.ip, word(status));
    // A client identifier of a six-octet S misses a request without option 61 (Windows
    // served it), so such an interface is shown with the MAC address S in its place.
    let interface = match interface {
        Some(i) if keyed(i) && (mac.is_none() || i.client_id.is_none()) => {
            (i.name.as_str(), Some(i))
        }
        _ if mac.is_none() => {
            let name = quoted(interface.map_or(DEFAULT_INTERFACE, |i| i.name.as_str()));
            let key = to_hex(&windows);
            return format!(
                "host {}: mode reserved; {name} client-id <type octet>{key}, with the type octet the client sends (its lease shows it); {address}{described}; or delete the address, its DNS name and description with it, and the prepare writes the reservation with windows-key {key}",
                host.0
            );
        }
        Some(i) => (i.name.as_str(), None),
        None => (DEFAULT_INTERFACE, None),
    };
    shown(host.0, AssignmentMode::Reserved, interface, mac, &address) + &described
}

/// The reservation's description as IPAM stores it ([`clean_description`]: trimmed, none
/// when empty); refused when IPAM would refuse it or it holds a hidden character. The push
/// refuses both, and the write checks again rather than rest on that.
fn described(reservation: &IrReservation) -> Result<Option<String>, &'static str> {
    let unfit = "the description is longer than IPAM keeps or holds a control or format character";
    let text = clean_description(reservation.description.as_ref()).map_err(|_| unfit)?;
    match text.as_deref().map(first_hidden) {
        Some(Some(_)) => Err(unfit),
        _ => Ok(text),
    }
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
        let run = (view.get_typed(&MIRRORS, &snapshot.mirror)?)
            .and_then(|(mirror, _)| mirror.created.by.delegation());
        Self::of(view, run)
    }

    /// The context of `run` (none: a mirror a person created).
    fn of(view: &dyn ReadView, run: Option<DelegationId>) -> Result<Self, MirrorError> {
        let default = "default".to_owned();
        let tenant = view.get_typed(&TENANT_NAMES, &default)?.map(|(id, _)| id);
        let vrf = tenant.map(|tenant| view.get_typed(&VRF_NAMES, &(tenant, default)));
        let vrf = vrf.transpose()?.flatten().map(|(id, _)| id);
        let plan = run
            .map(|run| view.get_typed(&RUN_PLANS, &run))
            .transpose()?
            .flatten();
        let networks = plan.map(|(plan, _)| plan.scopes).unwrap_or_default();
        let record = run
            .map(|run| view.get_typed(&RUNS, &run))
            .transpose()?
            .flatten();
        let latest = record.and_then(|(record, _)| record.sittings.last().cloned());
        let sitting = run.zip(latest).map(|(id, s)| {
            let (approval, approved_at) = (s.approval, s.approved_at);
            (
                Delegated {
                    id,
                    approval,
                    approved_at,
                },
                s.session,
            )
        });
        Ok(Self {
            run,
            networks,
            tenant,
            vrf,
            ids: HashMap::new(),
            contents: RefCell::default(),
            scoped: RefCell::default(),
            sitting,
        })
    }

    /// Whether the run's latest sitting wrote the run's object of `meta` ([`made_here`]); no
    /// sitting recorded: none.
    fn here(&self, meta: &Meta) -> bool {
        let Some((sitting, session)) = &self.sitting else {
            return false;
        };
        // The stored sitting names its session, not its principal: a stamp of that session
        // stands for it ([`delegation::made_by_sitting`] by session), any other is judged by
        // the approval time.
        let by = &meta.updated.by;
        let principal = match by {
            Principal::User { session: s, .. } if s == session => by.clone(),
            _ => Principal::system(SystemComponent::Api),
        };
        made_here(sitting, &principal, meta)
    }

    /// R1, the one home of "this address goes in this plan": a reservation the mirror no
    /// longer holds (`removed`), on the run's own address, interface and reserved host, with
    /// nothing of a person's attached ([`attached`]). The deletions, case 5 and the kept
    /// interfaces all ask it; it does not depend on the sitting gate.
    fn goes(
        &self,
        view: &dyn ReadView,
        removed: bool,
        (address, interface, host): (&Address, &Interface, &Host),
    ) -> Result<bool, MirrorError> {
        Ok(removed
            && host.mode == AssignmentMode::Reserved
            && self.own(&address.meta)
            && self.own(&interface.meta)
            && self.own(&host.meta)
            && attached(view, host.id, interface.id)?.is_none())
    }

    fn own(&self, meta: &Meta) -> bool {
        self.run.is_some()
            && meta.created.by.delegation() == self.run
            && meta.updated.by.delegation() == self.run
    }

    /// Reads the interfaces with a client identifier or Windows' key that hold one of the keys
    /// `wanted`: IPAM has no index of either, so every interface is read, a page at a time. An
    /// interface with a MAC address alone is found by IPAM's MAC index ([`Context::classify`]).
    fn client_ids(
        &mut self,
        view: &dyn ReadView,
        wanted: &BTreeSet<Vec<u8>>,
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
                if interface.meta.is_deleted()
                    || (interface.client_id.is_none() && interface.windows_key.is_none())
                {
                    continue;
                }
                if let Some(key) = self.held(&interface).filter(|key| wanted.contains(key)) {
                    self.ids.entry(key).or_default().push(interface);
                }
            }
            if !full {
                break;
            }
        }
        Ok(())
    }

    /// The key `interface` holds: [`key_of`], except on the run's row of an earlier build,
    /// which keeps S raw as its client identifier (no MAC address, no key), so the row is S's
    /// holder in every scope and is converted with all its addresses.
    fn held(&self, interface: &Interface) -> Option<Vec<u8>> {
        match interface {
            Interface {
                mac: None,
                windows_key: None,
                client_id: Some(id),
                meta,
                ..
            } if self.own(meta) => Some(id.0.clone()),
            _ => key_of(interface),
        }
    }

    /// A live interface with its live host.
    fn with_host(
        view: &dyn ReadView,
        interface: Interface,
    ) -> Result<Option<(Interface, Host)>, MirrorError> {
        Ok(live(view.get_typed(&HOSTS, &interface.host)?).map(|host| (interface, host)))
    }

    /// A host's live interfaces with their live addresses, read once per diff.
    fn contents(&self, view: &dyn ReadView, host: HostId) -> Result<Rc<Facts>, MirrorError> {
        if let Some(found) = self.contents.borrow().get(&host) {
            return Ok(Rc::clone(found));
        }
        let mut contents = Vec::new();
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
            contents.push((interface, addresses));
        }
        let mut addresses = contents
            .iter()
            .flat_map(|(_, addresses)| addresses)
            .peekable();
        let elsewhere = addresses.peek().is_some() && addresses.all(|a| Some(a.vrf) != self.vrf);
        let facts = Rc::new(Facts {
            contents,
            elsewhere,
            twice: RefCell::default(),
            spreads: RefCell::default(),
        });
        self.contents.borrow_mut().insert(host, Rc::clone(&facts));
        Ok(facts)
    }

    /// Whether the reservation at `ip` owns the run host's name and description: the one on
    /// the host's oldest live address (by creation stamp, then by address, so the order is
    /// total) among the candidates: the run's own addresses ([`Context::own`]) that some
    /// reservation of the run names (`reserved`) and that stay after this plan
    /// ([`Context::goes`]), plus the row's own address. The test reads the address alone, so
    /// every row compares the same set, and an address a person made or edited (whose row is
    /// kept and carries no text) owns nothing. A new address is created after all of them, so
    /// it owns the text only when no other address stays (a move). Stable across sittings and
    /// rebuilds: a deleted address hands the text to the next oldest; on a host one client's
    /// reservations in two scopes share, the other scope's Windows text is never written. Open:
    /// a host made by an attach to a person's address (part 2b); once 2b writes such hosts,
    /// the candidates must still be exactly the addresses whose rows can carry text.
    fn owns(
        &self,
        view: &dyn ReadView,
        host: &Host,
        (scope, mirrored, reserved): (IpNet, &BTreeSet<(IpNet, IpAddr)>, &BTreeSet<IpAddr>),
        ip: IpAddr,
    ) -> Result<bool, MirrorError> {
        let mut oldest = None;
        for (interface, addresses) in &self.contents(view, host.id)?.contents {
            for a in addresses {
                let removed = scope.contains(&a.ip) && !mirrored.contains(&(scope, a.ip));
                if a.ip == ip
                    || (reserved.contains(&a.ip)
                        && self.own(&a.meta)
                        && !self.goes(view, removed, (a, interface, host))?)
                {
                    let key = (a.meta.created.at, a.ip);
                    oldest = Some(oldest.map_or(key, |found: (_, _)| found.min(key)));
                }
            }
        }
        Ok(oldest.is_none_or(|(_, oldest)| oldest == ip))
    }

    /// Whether `interface` of `host` already reserves another address of `scope` that stays
    /// (case 5): one that does not go in this plan ([`Context::goes`]).
    fn twice(
        &self,
        view: &dyn ReadView,
        (host, interface): (&Host, InterfaceId),
        scope: IpNet,
        mirrored: &BTreeSet<(IpNet, IpAddr)>,
    ) -> Result<bool, MirrorError> {
        let facts = self.contents(view, host.id)?;
        if let Some(found) = facts.twice.borrow().get(&(interface, scope)) {
            return Ok(*found);
        }
        let mut found = false;
        for (held, addresses) in facts.contents.iter().filter(|(i, _)| i.id == interface) {
            for a in addresses
                .iter()
                .filter(|a| reserves(a.status) && scope.contains(&a.ip))
            {
                let removed = !mirrored.contains(&(scope, a.ip));
                if host.mode == AssignmentMode::Reserved
                    && !self.goes(view, removed, (a, held, host))?
                {
                    found = true;
                }
            }
        }
        facts.twice.borrow_mut().insert((interface, scope), found);
        Ok(found)
    }

    /// Whether the prefix has a DHCP scope, read once per diff: a host's addresses are read
    /// for every row that attaches it.
    fn scoped(&self, view: &dyn ReadView, prefix: PrefixId) -> Result<bool, MirrorError> {
        if let Some(found) = self.scoped.borrow().get(&prefix) {
            return Ok(*found);
        }
        let found = view.get_typed(&SCOPES, &prefix)?.is_some();
        self.scoped.borrow_mut().insert(prefix, found);
        Ok(found)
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
        let facts = self.contents(view, host.id)?;
        if !facts.spreads.borrow().contains_key(&(gains, scope)) {
            let new_mode = host.mode != AssignmentMode::Reserved;
            let mut hits = Vec::new();
            'interfaces: for (interface, addresses) in &facts.contents {
                let gaining = Some(interface.id) == gains;
                if !(gaining || new_mode && keyed(interface)) {
                    continue;
                }
                for address in addresses.iter().filter(|a| reserves(a.status)) {
                    let planned = matches!(address.ip, IpAddr::V4(ip) if self.networks.iter().any(|net| net.contains(&ip)));
                    let why = if gaining && scope.contains(&address.ip) {
                        "the interface already holds another address of this scope, which would become a second reservation of the client (5)"
                    } else if planned || self.scoped(view, address.prefix)? {
                        "reserved applies to the whole host, and another of its addresses lies in a scope (12)"
                    } else {
                        continue;
                    };
                    hits.push((address.id, why));
                    if hits.len() == 2 {
                        break 'interfaces;
                    }
                }
            }
            facts.spreads.borrow_mut().insert((gains, scope), hits);
        }
        let hits = facts.spreads.borrow();
        let hit =
            (hits.get(&(gains, scope)).into_iter().flatten()).find(|(id, _)| Some(*id) != except);
        Ok(hit.map(|(_, why)| *why))
    }

    /// The class of one reservation of `scope` (the cases of the design note's table, its
    /// number in brackets), with the interface its options compare with; `wanted` is its
    /// key, `mirrored` every reservation of the run by scope and address, `reserved` their
    /// addresses.
    #[allow(
        clippy::too_many_lines,
        reason = "one match over the facts, the cases of the table in its order"
    )]
    fn classify(
        &self,
        view: &dyn ReadView,
        (mirrored, reserved): (&BTreeSet<(IpNet, IpAddr)>, &BTreeSet<IpAddr>),
        scope: IpNet,
        reservation: &IrReservation,
        wanted: Option<&[u8]>,
    ) -> Result<(Class, Option<InterfaceId>), MirrorError> {
        let refuse = |why| Ok((Class::Refuse(why, None), None));
        let ip = reservation.ip;
        if ip.is_ipv6() {
            return refuse("an IPv6 reservation; the mirror serves DHCPv4 (15)");
        }
        // The exporter sends one field of 1 to 254 octets.
        let Some(wanted) = wanted else {
            return refuse(
                "the row's key is empty, longer than 254 octets, or in both fields (13)",
            );
        };
        // The facts, each read once: every live interface with the key as its MAC address or
        // as the key of its identity, the live address at the IP and its interface.
        let mut found = BTreeMap::new();
        if let Ok(octets) = <[u8; 6]>::try_from(wanted) {
            let range = KeyRange::prefix(encode_key(&(MacAddr::new(octets),)));
            for ((_, id), (), _) in view.scan_typed(&INTERFACE_MACS, range, usize::MAX, false)? {
                found.extend(live(view.get_typed(&INTERFACES, &id)?).map(|i| (id, i)));
            }
        }
        let holders = self.ids.get(wanted).into_iter().flatten();
        found.extend(holders.map(|i| (i.id, i.clone())));
        if found
            .values()
            .any(|interface| self.held(interface).as_deref() != Some(wanted))
        {
            return refuse(
                "an interface has the client's MAC address or identifier under another key, so Tenko would serve another key than Windows (13)",
            );
        }
        let holder = match found.into_values().collect::<Vec<_>>().as_slice() {
            [] => None,
            [one] => Self::with_host(view, one.clone())?,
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
        let bound = match live(bound.transpose()?.flatten()) {
            Some(interface) => Self::with_host(view, interface)?,
            None => None,
        };
        let at_ip = bound.as_ref().map(|(_, host)| host.name.clone());
        let refuse_at = |why| Ok((Class::Refuse(why, at_ip.clone()), None));
        // A refusal that names the host which failed the check.
        let refuse_on = |why, host: &Host| Ok((Class::Refuse(why, Some(host.name.clone())), None));
        let failed = (holder.iter().chain(&bound)).find(|(_, h)| {
            h.lock
                || h.mode == AssignmentMode::Unmanaged
                || h.decommissioned.is_some()
                || Some(h.tenant) != self.tenant
        });
        if let Some((_, host)) = failed {
            return refuse_on(OUTSIDE, host);
        }
        let own = |h: &Host, i: &Interface, a: Option<&Address>| {
            self.own(&h.meta) && self.own(&i.meta) && a.is_none_or(|a| self.own(&a.meta))
        };
        // A host a person keeps in another VRF: an attach would add an address of the default
        // VRF to it.
        if let Some((_, host)) = &holder
            && self.contents(view, host.id)?.elsewhere
        {
            return refuse_on(OUTSIDE, host);
        }
        Ok(match (address, bound, holder) {
            (None, _, None) => (Class::Create, None),
            (Some(address), None, None) => (Class::AttachNew(Box::new(address)), None), // (2)
            (Some(address), Some((bound, owner)), Some((interface, _)))
                if bound.id == interface.id =>
            {
                if own(&owner, &bound, Some(&address)) {
                    let creator = self.owns(view, &owner, (scope, mirrored, reserved), ip)?;
                    (
                        Class::Own(Box::new((owner, bound)), false, creator),
                        Some(interface.id),
                    )
                } else if key_of(&bound).as_deref() != Some(wanted) {
                    // The run's row of an earlier build, holding S raw, that a person changed
                    // since: kept, no client would reach it.
                    return refuse_at(RAW);
                } else if owner.mode == AssignmentMode::Reserved && reserves(address.status) {
                    // A person's row by client identifier is served only to requests that
                    // carry it; Windows served a key of six octets to a request without
                    // option 61 from that hardware address too.
                    let mac = <[u8; 6]>::try_from(wanted).ok().map(MacAddr::new);
                    match mac.filter(|_| bound.client_id.is_some()) {
                        Some(mac) => (rekey(&owner, &bound, &address, mac), Some(interface.id)),
                        None => (Class::Keep, Some(interface.id)),
                    }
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
            (Some(address), Some((bound, owner)), None) if !keyed(&bound) => {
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
                let facts = self.contents(view, owner.id)?;
                let alone = (facts.contents.iter()).all(|(i, a)| i.id != bound.id || a.len() == 1);
                if !own(&owner, &bound, Some(&address)) || !alone {
                    // The run's raw row whose interface a person changed is no longer read as
                    // holding S, so it arrives here.
                    let raw = (bound.mac.is_none() && bound.windows_key.is_none())
                        && bound.client_id.as_ref().is_some_and(|id| id.0 == wanted);
                    return refuse_at(if raw {
                        RAW
                    } else {
                        "the address is held by an interface with another identity (7)"
                    });
                }
                let (id, creator) = (
                    bound.id,
                    self.owns(view, &owner, (scope, mirrored, reserved), ip)?,
                );
                (
                    Class::Own(Box::new((owner, bound)), true, creator),
                    Some(id),
                )
            }
            (address, _, Some((interface, host))) => {
                // (5): another reservation of this client in the scope that stays, unless it
                // is the run's own one the mirror dropped.
                if self.twice(view, (&host, interface.id), scope, mirrored)? {
                    return refuse(
                        "the host already reserves another address of this scope for this client (5)",
                    );
                }
                if address.is_none() && own(&host, &interface, None) {
                    let id = interface.id;
                    let creator = self.owns(view, &host, (scope, mirrored, reserved), ip)?;
                    (
                        Class::Own(Box::new((host, interface)), true, creator),
                        Some(id),
                    )
                } else if self.held(&interface) != key_of(&interface) {
                    // An attach would bind the address to S raw, which no client presents.
                    return refuse(RAW);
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
        let values = (interface.name.as_str(), Some(interface));
        let before = shown(host.name.as_str(), host.mode, values, None, &before);
        let after = after(
            reservation,
            (host.name.as_str(), host.meta.description.as_ref()),
            Some(interface),
            address,
        );
        Ok((
            Class::Attach(host.id, before, after, None),
            Some(interface.id),
        ))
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
    ) -> Result<(Option<DiffRow>, Option<Change>, bool), MirrorError> {
        let mine = Some(identity(reservation));
        let row = |action| row(DiffKind::Reservation, item, action);
        let decide = |why, tenko: Option<HostName>| {
            row(DiffAction::Decide)
                .values(mine.clone(), tenko.map(|h| format!("host {h}")))
                .because(why)
        };
        let untaken = "the name and its fallback are taken (16)";
        // The reservation as the run writes it: its description in IPAM's stored form.
        let written = |description| {
            Box::new(IrReservation {
                description,
                ..reservation.clone()
            })
        };
        let row = match class {
            Class::Keep => None,
            Class::Refuse(why, tenko) => Some(decide(why, tenko)),
            Class::Attach(_, tenko, mirror, why) => {
                let row = row(DiffAction::Attach).values(Some(mirror), Some(tenko));
                Some(match why {
                    Some(why) => row.because(&why),
                    None => row,
                })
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
            Class::Create => {
                let description = match described(reservation) {
                    Ok(description) => description,
                    Err(why) => return Ok((Some(decide(why, None)), None, false)),
                };
                let Some(name) = self.name(view, reservation, taken)? else {
                    return Ok((Some(decide(untaken, None)), None, false));
                };
                let shown = format!("host {name}: {}", identity(reservation));
                let row = row(DiffAction::Create).values(Some(shown), None);
                let change = Change::Create(name, written(description));
                return Ok((Some(row), Some(change), false));
            }
            Class::Own(own, changed, creator) => {
                let (host, interface) = *own;
                let description = match described(reservation) {
                    Ok(description) => description,
                    Err(why) => return Ok((Some(decide(why, None)), None, false)),
                };
                // A changed Windows name only when it is free: a name never moves. Only the
                // reservation of the host's oldest address carries its name and description
                // ([`Context::owns`]); another's differing text gives no row, since such a
                // row could never clear.
                let rename = match reservation.name.clone().filter(|name| *name != host.name) {
                    Some(name) if creator && self.free(view, &name, taken, Some(host.id))? => {
                        Some(name)
                    }
                    _ => None,
                };
                let description = if creator {
                    description
                } else {
                    host.meta.description.clone()
                };
                let name = rename.clone().unwrap_or_else(|| host.name.clone());
                taken.extend(rename.clone());
                let renamed = rename.is_some() || description != host.meta.description;
                // A marked row holds no MAC address or client identifier (IPAM's planner), so
                // an earlier build's row of `mac` S is converted here.
                let identity_moves = interface.windows_key.as_ref().map(|key| key.0.as_slice())
                    != key(reservation).as_deref();
                let shown = format!("host {name}: {}", identity(reservation));
                if !(changed || renamed || identity_moves) {
                    return Ok((None, None, false));
                }
                let tenko = format!("host {}", host.name);
                let row = row(DiffAction::Update).values(Some(shown), Some(tenko));
                // R2: rewriting what this sitting already wrote makes the scope wait.
                let again = (renamed && self.here(&host.meta))
                    || (identity_moves && self.here(&interface.meta));
                let interface = interface.id;
                let host = Box::new(host);
                return Ok((
                    Some(row),
                    Some(Change::Own {
                        host,
                        interface,
                        rename,
                        reservation: written(description),
                    }),
                    again,
                ));
            }
        };
        Ok((row, None, false))
    }

    /// The deletion of the run's reservations at `gone` (by host, the addresses that go),
    /// decided over all of them at once (finding H2 of the design note): each address; an
    /// interface the run made when every live address on it goes; a host the run made when
    /// every interface on it goes. A person's address or interface on a run host, or an
    /// address that stays, keeps them. (`delete_host` without cascade still deletes the
    /// interfaces that hold no address, so the interfaces left are counted here.) One
    /// [`Change::Delete`] per host, so a failed chunk never leaves an empty run host.
    fn deletions(
        &self,
        view: &dyn ReadView,
        gone: &BTreeMap<HostId, BTreeSet<AddressId>>,
        kept: &BTreeSet<InterfaceId>,
    ) -> Result<Vec<Change>, MirrorError> {
        let mut out = Vec::new();
        for (host, ids) in gone {
            // The objects as IPAM reads them, with their revisions.
            let Some(host) = live(view.get_typed(&HOSTS, host)?) else {
                continue;
            };
            let (mut addresses, mut interfaces, mut left) = (Vec::new(), Vec::new(), 0);
            for (interface, held) in &self.contents(view, host.id)?.contents {
                let going = held.iter().filter(|a| ids.contains(&a.id));
                addresses.extend(going.map(|a| (a.id.into(), a.meta.clone())));
                // An interface an update of the same plan writes to stays (a moved reservation).
                let used = kept.contains(&interface.id);
                if !used && self.own(&interface.meta) && held.iter().all(|a| ids.contains(&a.id)) {
                    interfaces.push((interface.id.into(), interface.meta.clone()));
                } else {
                    left += 1;
                }
            }
            if left == 0 && self.own(&host.meta) {
                interfaces.push((host.id.into(), host.meta.clone()));
            }
            addresses.extend(interfaces);
            out.push(Change::Delete(addresses));
        }
        Ok(out)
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
    (ir, ours): (&IrScope, &BTreeSet<IpAddr>),
    cx: &Context,
) -> Result<BTreeMap<(IpNet, IpAddr), IrReservation>, MirrorError> {
    let (mut out, networks) = (BTreeMap::new(), &cx.networks);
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
    keys: &[Option<Vec<u8>>],
    mirrored: (&BTreeSet<(IpNet, IpAddr)>, &BTreeSet<IpAddr>),
) -> Result<
    (
        Vec<(usize, Class, Option<InterfaceId>)>,
        BTreeSet<(IpNet, IpAddr)>,
    ),
    MirrorError,
> {
    let (mut groups, mut hosts) = (
        BTreeMap::<Vec<u8>, Vec<_>>::new(),
        BTreeMap::<HostId, Vec<_>>::new(),
    );
    let mut note = |at, key: &Option<Vec<u8>>, class: &Class| {
        let attach = matches!(class, Class::Attach(..) | Class::AttachNew(_));
        if let Some(key) = key {
            groups.entry(key.clone()).or_default().push((at, attach));
        }
        if let Class::Attach(host, ..) = class {
            hosts.entry(*host).or_default().push(at);
        }
    };
    let mut classes = Vec::new();
    let mut near_keys = BTreeSet::new();
    for (i, reservation) in ir.reservations.iter().enumerate() {
        let (class, interface) =
            cx.classify(view, mirrored, ir.cidr, reservation, keys[i].as_deref())?;
        note((ir.cidr, reservation.ip), &keys[i], &class);
        near_keys.extend(keys[i].clone());
        classes.push((i, class, interface));
    }
    // Each attached host once, however many rows attach it.
    let attached: BTreeSet<HostId> = (classes.iter())
        .filter_map(|(_, class, _)| match class {
            Class::Attach(host, ..) => Some(*host),
            _ => None,
        })
        .collect();
    let mut near_ips = BTreeSet::new();
    for host in attached {
        for (interface, addresses) in &cx.contents(view, host)?.contents {
            near_keys.extend(key_of(interface));
            near_ips.extend(addresses.iter().map(|a| a.ip));
        }
    }
    for ((&(scope, ip), reservation), key) in others.iter().zip(&keys[ir.reservations.len()..]) {
        if key.as_ref().is_some_and(|key| near_keys.contains(key)) || near_ips.contains(&ip) {
            let (class, _) = cx.classify(view, mirrored, scope, reservation, key.as_deref())?;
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
    let ours: BTreeSet<IpAddr> = ir.reservations.iter().map(|r| r.ip).collect();
    let others = others(view, snapshot, (ir, &ours), &cx)?;
    let all = || {
        ir.reservations
            .iter()
            .map(|r| (ir.cidr, r))
            .chain(others.iter().map(|((scope, _), r)| (*scope, r)))
    };
    let keys: Vec<_> = all().map(|(_, r)| key(r)).collect();
    // The interfaces are read once per diff for every key, since IPAM has no index of client
    // identifiers or Windows' keys; linear in the interfaces.
    cx.client_ids(view, &keys.iter().flatten().cloned().collect())?;
    let mirrored: BTreeSet<_> = all().map(|(scope, r)| (scope, r.ip)).collect();
    // Addresses without their VRF, as `mirrored` holds them: one IP in two VRFs on one host
    // counts as reserved in both (a corner the earlier check shared).
    let reserved: BTreeSet<_> = mirrored.iter().map(|&(_, ip)| ip).collect();

    let (mut classes, ambiguous) = classes(&cx, view, ir, &others, &keys, (&mirrored, &reserved))?;
    classes.sort_by_key(|(i, _, _)| ir.reservations[*i].ip);
    let (mut taken, mut out) = (BTreeSet::new(), Vec::new());
    // A run without a recorded sitting writes no reservation (fail closed).
    let mut diverged = cx.run.is_some() && cx.sitting.is_none();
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
        let item = reservation.ip.to_string();
        let (row, change, again) = cx.row(view, reservation, &item, class, &mut taken)?;
        diverged |= again;
        out.push(Planned {
            row,
            index: Some(i),
            interface,
            change,
        });
    }

    let mut gone: BTreeMap<HostId, BTreeSet<AddressId>> = BTreeMap::new();
    for address in (data.addresses.values()).filter(|a| !mirrored.contains(&(ir.cidr, a.ip))) {
        let interface = address.interface.and_then(|id| data.interfaces.get(&id));
        let host = interface.and_then(|i| data.hosts.get(&i.host));
        if let (Some(interface), Some(host)) = (interface, host)
            && host.mode == AssignmentMode::Reserved
        {
            let row = row(
                DiffKind::Reservation,
                address.ip.to_string(),
                DiffAction::Remove,
            );
            let row = row.values(None, Some(format!("host {}", host.name)));
            // Only a reservation the run made and nobody changed is deleted; a person's stays.
            if cx.goes(view, true, (address, interface, host))? {
                gone.entry(host.id).or_default().insert(address.id);
            }
            out.push(Planned {
                row: Some(row),
                index: None,
                interface: None,
                change: None,
            });
        }
    }
    let kept: BTreeSet<InterfaceId> = (out.iter())
        .filter_map(|planned| match &planned.change {
            Some(Change::Own { interface, .. }) => Some(*interface),
            _ => None,
        })
        .collect();
    let deletions = cx.deletions(view, &gone, &kept)?;
    diverged |= (deletions.iter()).any(|change| match change {
        Change::Delete(objects) => objects.iter().any(|(_, meta)| cx.here(meta)),
        _ => false,
    });
    out.extend(deletions.into_iter().map(|change| Planned {
        row: None,
        index: None,
        interface: None,
        change: Some(change),
    }));
    // R2, one gate per scope: when a write would change or delete what the current sitting
    // already wrote, no reservation of the scope is written and every row says why. So the
    // run's writes per scope and sitting are bounded by one snapshot (F163).
    if diverged {
        for planned in &mut out {
            planned.change = None;
            if let Some(row) = planned.row.as_mut().filter(|row| {
                matches!(
                    row.action,
                    DiffAction::Create | DiffAction::Update | DiffAction::Remove
                )
            }) {
                row.reason = Some(WAITS.to_owned());
            }
        }
    }
    Ok(out)
}

/// What a person attached to the run's host or interface without changing their stamps, which
/// makes them the person's as much as the run's: then nothing of the reservation is the run's
/// to delete, and a rebuild or a removal stops ([`super::prepare`]'s `touched` names it). One
/// line per table; each is read by key, at most one row. A row does not tell who wrote it:
/// the package that lets the run write a reservation's options must leave the run's own option
/// sets out here, or the run can never delete its own reservation.
///
/// # Errors
///
/// A store error.
pub(super) fn attached(
    view: &dyn ReadView,
    host: HostId,
    interface: InterfaceId,
) -> Result<Option<&'static str>, MirrorError> {
    // A constant in the vault, so it needs a place to live while it is read.
    let bindings = tenko_vault::operator::tables::HOST_BINDINGS;
    // The four host tables are keyed by the host first, so its key is a prefix of their keys.
    let host = encode_key(&host);
    let tables = [
        (
            "option set",
            OPTION_SETS.name(),
            encode_key(&OptionOwner::Host(interface)),
        ),
        ("secret binding", bindings.name(), host.clone()),
        ("credentials", HOST_CREDENTIALS.name(), host.clone()),
        ("name choice", NAME_CHOICES.name(), host.clone()),
        ("wlan exception", WLAN_EXCEPTIONS.name(), host),
    ];
    for (what, table, key) in tables {
        if !view
            .scan(table, KeyRange::prefix(key), 1, false)?
            .is_empty()
        {
            return Ok(Some(what));
        }
    }
    Ok(None)
}

/// The deletion of the run's own reservations among `addresses` (a prefix's, when the run
/// removes or rebuilds its scope), by the rule of [`Context::deletions`].
///
/// # Errors
///
/// A store error.
pub(super) fn removal(
    view: &dyn ReadView,
    run: DelegationId,
    addresses: &[Address],
) -> Result<Vec<Change>, MirrorError> {
    // A person removes the scope, or a later sitting rebuilds it: no gate here.
    let cx = Context::of(view, Some(run))?;
    let mut gone: BTreeMap<HostId, BTreeSet<AddressId>> = BTreeMap::new();
    for address in addresses {
        let interface = address.interface.map(|id| view.get_typed(&INTERFACES, &id));
        let Some(interface) = live(interface.transpose()?.flatten()) else {
            continue;
        };
        if let Some(host) = live(view.get_typed(&HOSTS, &interface.host)?)
            && cx.goes(view, true, (address, &interface, &host))?
        {
            gone.entry(host.id).or_default().insert(address.id);
        }
    }
    cx.deletions(view, &gone, &BTreeSet::new())
}

#[cfg(test)]
mod tests {
    use tenko_core::text::is_hidden;

    use super::quoted;

    /// C: every character the project calls hidden (`tenko_core::text::is_hidden`) leaves
    /// `quoted` escaped, never as itself, and so do the quote and the backslash.
    #[test]
    fn quoted_escapes_every_hidden_character() {
        let hidden = (0..=u32::from(char::MAX))
            .filter_map(char::from_u32)
            .filter(|c| is_hidden(*c));
        let mut checked = 0;
        for c in hidden {
            // Alone and between letters: `escape_debug` treats a leading combining mark apart.
            for text in [quoted(&c.to_string()), quoted(&format!("a{c}b"))] {
                assert!(!text.contains(c), "{c:?} passes through as {text:?}");
            }
            checked += 1;
        }
        // The quote and the backslash are escaped themselves, so a value cannot end early.
        assert_eq!(quoted("a\"b\\c"), r#""a\"b\\c""#);
        assert!(checked > 60, "the hidden set holds {checked} characters");
    }
}
