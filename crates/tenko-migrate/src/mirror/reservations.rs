//! The reservations of a mirrored scope (plan section 2.5, its amendment of 2026-12-01 holds
//! the collision table): each one classified against IPAM by its address in the default VRF
//! and by its client identity, as a row of the diff.
//!
//! - A row is keyed by Windows' key S ([`key`]), and an interface holds it when the key of
//!   its reservation identity is S ([`key_of`]): a person's MAC address S, a client
//!   identifier of any type octet and S, or the run's row marked with S. The run writes every
//!   reservation as a marked row (`Interface::windows_key`, no MAC address or client
//!   identifier), which the `dhcp` role serves to every form of request that carries S.
//! - A row is classified by one table ([`cell`]) over the facts [`Context::classify`] reads:
//!   the address R, the interface K that holds S, who made them by their stamps, K's form
//!   ([`Context::form`]). A cell keeps the row, writes the run's own objects, or blocks the
//!   scope with the one edit a person makes; Tenko never changes a person's object.
//! - Free text from the mirror or from IPAM enters a row only through [`quoted`].
//! - Only this scope's reservations are classified. The run's other reservations (every plan
//!   scope in every mirror the run created) are read as their address and identity only:
//!   for the removals, and for case 14, one identity twice in one scope.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    rc::Rc,
    sync::Arc,
};

use ipnet::{IpNet, Ipv4Net};
use tenko_core::{
    AddressId, DelegationId, HostId, InterfaceId, MacAddr, MirrorId, Principal, Revision,
    SessionId, SystemComponent, TenantId, VrfId,
    auth::Delegated,
    codec::encode_key,
    dhcp::{
        OptionOwner,
        lease::{MAX_CLIENT_ID, reserved_key},
        tables::OPTION_SETS,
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
    reserve,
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
    /// An interface holds Windows' key for the client, which only the run writes, and lacks the
    /// address alone (cells 2, 5 and 15): the source moved the reservation. For another row to
    /// decide it says only that one holds the key.
    pub moved: bool,
    /// What the prepare writes for it ([`super::writes`]): only objects the run created and
    /// nobody else changed, never a person's.
    pub change: Option<Change>,
}

impl Planned {
    /// Of a reservation the mirror no longer holds.
    fn gone(row: Option<DiffRow>, change: Option<Change>) -> Self {
        Self {
            row,
            index: None,
            interface: None,
            moved: false,
            change,
        }
    }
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
    /// A decision of a person: the reason, and the host the row names.
    Refuse(String, Option<HostName>),
}

/// A: the live address at R.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    Nothing,
    /// On no live interface.
    Unbound,
    /// On the live interface B.
    Bound,
}

/// K: the one live interface whose key is S, against B.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holder {
    Nowhere,
    /// K is B.
    OnB,
    /// K exists and is not B (there may be no B).
    Apart,
}

/// Who made the interface the cell turns on (K, else B) with its host, by stamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    Person,
    /// The run made and last changed the host and the interface ([`Context::own`]).
    Run,
    /// The run's host and interface, and the address at R the run's too.
    RunAll,
}

/// The form of an interface's identity ([`Context::form`]), against S.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// Windows' key alone.
    Marked,
    /// A MAC address and no client identifier.
    Mac,
    /// A client identifier: a type octet and the key.
    ClientId,
    /// An earlier build's row of the run: `client_id` S itself.
    Raw,
    /// An identity of another key, or none.
    Other,
}

/// The facts a row's cell is read from: A, K, who, K's form (else B's), whether B's host and
/// address reserve R, whether R is alone on B.
type Facts = (At, Holder, By, Form, bool, bool);

/// The one edit a conflict row names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edit {
    /// Create address R on K (cell 3).
    Create,
    /// Bind address R to K (cells 6 and 16).
    Bind,
    /// Reserve K's host and address (cell 11).
    Reserve,
    /// Key K by the MAC address S, else clear its client identifier and delete R (cell 12).
    Rekey,
}

/// What a cell does with its row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Create,
    /// The run's own host and interface follow the mirror.
    Convert,
    Keep,
    /// A person deletes address R, and the prepare writes the reservation.
    DeleteR,
    /// A person's interface holds S: the edit that settles it.
    Conflict(Edit),
}

/// The cells guard 5 runs for: every cell whose K reserves R now, or would after the cell's
/// conversion or its edit. The deletions of 5, 8 and 15 lead to cell 2, which checks.
const TWICE: [u8; 9] = [2, 3, 6, 7, 9, 10, 11, 12, 16];

/// The decision table (its cells numbered as in the design): one arm per cell, no guard and no
/// catch-all, so a changed answer changes a cell. A combination [`Context::classify`] never
/// produces falls into the arm whose pattern holds it (the table test lists them). A `_` stands
/// for a fact the cell does not read. A new variant of `By` or `Form` fails to compile in the
/// table test's one match without `_`; the test's loops must then be extended by hand.
const fn cell(facts: Facts) -> (u8, Verdict) {
    use At::{Bound, Nothing, Unbound};
    use By::{Person, Run, RunAll};
    use Holder::{Apart, Nowhere, OnB};
    match facts {
        (Nothing, Nowhere, _, _, _, _) => (1, Verdict::Create),
        (Nothing, OnB | Apart, Run | RunAll, _, _, _) => (2, Verdict::Convert),
        (Nothing, OnB | Apart, Person, _, _, _) => (3, Verdict::Conflict(Edit::Create)),
        // Owner decision: a person's address on no interface goes, its data with it.
        (Unbound, Nowhere, _, _, _, _) => (4, Verdict::DeleteR),
        (Unbound, OnB | Apart, Run | RunAll, _, _, _) => (5, Verdict::DeleteR),
        (Unbound, OnB | Apart, Person, _, _, _) => (6, Verdict::Conflict(Edit::Bind)),
        (Bound, OnB, RunAll, _, _, _) => (7, Verdict::Convert),
        (Bound, OnB, Run | Person, Form::Raw, _, _) => (8, Verdict::DeleteR),
        (Bound, OnB, Run | Person, Form::Marked, true, _) => (9, Verdict::Keep),
        // Owner decision: a person's MAC row is kept, with the forms it misses.
        (Bound, OnB, Run | Person, Form::Mac, true, _) => (10, Verdict::Keep),
        (Bound, OnB, Run | Person, Form::Marked | Form::Mac, false, _) => {
            (11, Verdict::Conflict(Edit::Reserve))
        }
        // Owner decision: a person's client-identifier row is blocked.
        (Bound, OnB, Run | Person, Form::ClientId | Form::Other, _, _) => {
            (12, Verdict::Conflict(Edit::Rekey))
        }
        (Bound, Nowhere, RunAll, _, _, true) => (13, Verdict::Convert),
        (Bound, Nowhere, RunAll, _, _, false) | (Bound, Nowhere, Run | Person, _, _, _) => {
            (14, Verdict::DeleteR)
        }
        (Bound, Apart, Run | RunAll, _, _, _) => (15, Verdict::DeleteR),
        (Bound, Apart, Person, _, _, _) => (16, Verdict::Conflict(Edit::Bind)),
    }
}

/// The one action of cells 4, 5, 8, 14 and 15. An address on no interface has no host or
/// interface to stay.
fn delete_r(ip: IpAddr, bound: bool) -> String {
    let stay = if bound {
        "; the host and interface stay"
    } else {
        ""
    };
    format!(
        "delete address {ip}: its DNS name (and the records IPAM made from it), description, tags and custom fields go{stay}; the prepare then writes the reservation"
    )
}

/// The most addresses a case 5 row names.
const NAMED: usize = 20;

/// The reason of case 5: `k` of `host` reserves (or, once reserved, would reserve) `others`
/// in the scope, and the edit that settles it in every cell: the identity stays, since
/// removing it from a K that holds R only turns the row into another decision.
fn twice_text(k: &Interface, host: &Host, others: &[IpAddr]) -> String {
    let verb = if host.mode == AssignmentMode::Reserved {
        "reserves"
    } else {
        "would reserve"
    };
    let noun = if others.len() == 1 {
        "address"
    } else {
        "addresses"
    };
    let mut list: Vec<String> = others.iter().take(NAMED).map(ToString::to_string).collect();
    if others.len() > NAMED {
        list.push(format!("and {} more", others.len() - NAMED));
    }
    let list = list.join(", ");
    format!(
        "interface {} of host {} {verb} {noun} {list} of this scope for this client; delete or unbind {noun} {list} (5)",
        quoted(&k.name),
        quoted(host.name.as_str()),
    )
}

/// The row of a conflict cell: K and its host, what K holds, why Tenko cannot serve R as
/// Windows did, and the one ordinary edit that settles it. `bound` is B with its host.
fn conflict(
    edit: Edit,
    (k, host): (&Interface, &Host),
    (address, bound): (Option<&Address>, Option<&(Interface, Host)>),
    ip: IpAddr,
    wanted: &[u8],
) -> String {
    let held = match (&k.client_id, k.mac, &k.windows_key) {
        (Some(id), _, _) => format!("client identifier {}", to_hex(&id.0)),
        (None, Some(mac), _) => format!("MAC address {mac}"),
        (None, None, Some(key)) => format!("Windows' key {}", to_hex(&key.0)),
        (None, None, None) => "no identity".to_owned(),
    };
    let (why, edit) = match edit {
        Edit::Create => (
            format!("it holds no address {ip}, so Tenko would not reserve that address for the client"),
            format!("create address {ip} on that interface where a prefix contains it, else remove that identity from the interface, which also changes its other reservations"),
        ),
        Edit::Bind => (
            match bound {
                Some((b, h)) => format!("address {ip} is on interface {} of host {}", quoted(&b.name), quoted(h.name.as_str())),
                None => format!("address {ip} is on no interface"),
            },
            format!("bind address {ip} to that interface"),
        ),
        Edit::Reserve => {
            let mut edits = Vec::new();
            if host.mode != AssignmentMode::Reserved {
                edits.push("set the host's mode to reserved, which also reserves its other addresses that lie in scopes".to_owned());
            }
            if address.is_some_and(|a| !reserves(a.status)) {
                edits.push(format!("set address {ip} active"));
            }
            (
                "Tenko reserves only an active or planned address of a host of mode reserved".to_owned(),
                edits.join(", and "),
            )
        }
        Edit::Rekey => (
            "Tenko serves a client identifier only to a request that carries it, type octet included, and Windows served the client with any type octet and without option 61".to_owned(),
            match <[u8; 6]>::try_from(wanted) {
                Ok(octets) => format!("set the interface's MAC address to {} and clear its client identifier, which also changes its other reservations", MacAddr::new(octets)),
                Err(_) => format!("clear the interface's client identifier, which also changes its other reservations, then delete address {ip}"),
            },
        ),
    };
    format!(
        "interface {} of host {} holds the client's key as its {held}; {why}; {edit}; do not create a prefix or scope for this network",
        quoted(&k.name),
        quoted(host.name.as_str())
    )
}

/// A live host's interfaces with their live addresses.
type Contents = Vec<(Interface, Vec<Address>)>;

/// A host's contents and what the rows ask of them, worked out once per diff, so a row costs
/// the same however many addresses the host holds.
struct HostFacts {
    contents: Contents,
    /// The host has addresses, and all of them lie outside the default VRF (case 11).
    elsewhere: bool,
    /// Per interface and scope: the addresses of the scope the interface reserves that stay
    /// (guard 5).
    twice: RefCell<HashMap<(InterfaceId, IpNet), Vec<IpAddr>>>,
}

/// The run the diff classifies for, and what it reads once for every reservation.
struct Context {
    run: Option<DelegationId>,
    networks: Vec<Ipv4Net>,
    tenant: Option<TenantId>,
    vrf: Option<VrfId>,
    /// [`RunReads::ids`].
    ids: Arc<HashMap<Vec<u8>, Vec<Interface>>>,
    /// The contents of each host read so far.
    contents: RefCell<HashMap<HostId, Rc<HostFacts>>>,
    /// The run's latest recorded sitting and its session, for the gate of [`planned`]; none
    /// without a run or without a recorded sitting (then the gate holds every write: fail
    /// closed).
    sitting: Option<(Delegated, SessionId)>,
}

/// What the reservation rows of every scope of a run share in one view, so that a check of many
/// scopes reads it once: the reservations of the run's mirrors, and the interfaces that hold
/// their keys. A mirror a person created has no run, and stands for itself.
pub(super) struct RunReads {
    /// The reservations of the run's plan scopes, slim ([`slim`]), by the mirror that holds
    /// them. A mirror of the run without a snapshot holds none yet: its conflict with a scope
    /// becomes a row once it pushes, and the prepare writes nothing of it meanwhile.
    reservations: BTreeMap<MirrorId, Vec<(IpNet, IrReservation)>>,
    /// The live interfaces with a client identifier or Windows' key that hold each key of any
    /// reservation of these mirrors ([`Context::form`]).
    ids: Arc<HashMap<Vec<u8>, Vec<Interface>>>,
}

impl RunReads {
    /// Reads them for the run of `snapshot`'s mirror. The caller holds `snapshot` and its
    /// partner's; the snapshots of the run's other mirrors are read one at a time (the caller
    /// holds the node's one read of a stored snapshot).
    ///
    /// # Errors
    ///
    /// A store error.
    pub(super) fn read(
        view: &dyn ReadView,
        snapshot: &Snapshot,
        partner: Option<&Snapshot>,
    ) -> Result<Self, MirrorError> {
        let run = run_of(view, snapshot.mirror)?;
        let cx = Context::of(view, run)?;
        let (mut wanted, mut reservations) = (BTreeSet::new(), BTreeMap::new());
        let mut keep = |snapshot: &Snapshot| {
            let scopes = &snapshot.envelope.dhcp.scopes;
            wanted.extend(scopes.iter().flat_map(|s| &s.reservations).filter_map(key));
            let planned = (scopes.iter())
                .filter(|scope| matches!(scope.cidr, IpNet::V4(net) if cx.networks.contains(&net)));
            let slim = planned.flat_map(|scope| {
                let of_scope = scope.reservations.iter();
                of_scope.map(|reservation| (scope.cidr, slim(reservation)))
            });
            reservations.insert(snapshot.mirror, slim.collect());
        };
        keep(snapshot);
        for (id, mirror, _) in view.scan_typed(&MIRRORS, KeyRange::all(), usize::MAX, false)? {
            if run.is_none() || id == snapshot.mirror || mirror.created.by.delegation() != run {
                continue;
            }
            if let Some(partner) = partner.filter(|partner| partner.mirror == id) {
                keep(partner);
            } else if let Some((other, _)) = view.get_typed(&SNAPSHOTS, &id)? {
                keep(&other);
            }
        }
        // Linear in the interfaces, since IPAM has no index of client identifiers or Windows'
        // keys.
        let ids = Arc::new(cx.client_ids(view, &wanted)?);
        Ok(Self { reservations, ids })
    }
}

/// The run whose delegated session created the mirror. A mirror belongs to at most one run for
/// its whole life: its creation stamp is written once, a run's mirror is listed in the run's
/// record, and a run cannot close while one of its mirrors exists (`tenko_auth` `close_run`).
/// A mirror a person created has no run, and the diff then classifies against its own scope
/// alone.
fn run_of(view: &dyn ReadView, mirror: MirrorId) -> Result<Option<DelegationId>, MirrorError> {
    let mirror = view.get_typed(&MIRRORS, &mirror)?;
    Ok(mirror.and_then(|(mirror, _)| mirror.created.by.delegation()))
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
            ids: Arc::default(),
            contents: RefCell::default(),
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

    /// Whether the run made and last changed the object of `meta`. Known residual: a prefix
    /// that adopts an address stamps it with the run's move, so a person's earlier edit of a
    /// run address reads as the run's, and the prepare may then update it or delete it with
    /// its DNS name.
    fn own(&self, meta: &Meta) -> bool {
        self.run.is_some()
            && meta.created.by.delegation() == self.run
            && meta.updated.by.delegation() == self.run
    }

    /// Reads the interfaces with a client identifier or Windows' key that hold one of the keys
    /// `wanted`: IPAM has no index of either, so every interface is read, a page at a time. An
    /// interface with a MAC address alone is found by IPAM's MAC index ([`Context::classify`]).
    fn client_ids(
        &self,
        view: &dyn ReadView,
        wanted: &BTreeSet<Vec<u8>>,
    ) -> Result<HashMap<Vec<u8>, Vec<Interface>>, MirrorError> {
        let mut ids: HashMap<_, Vec<_>> = HashMap::new();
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
                // The host is read only for an interface that may hold a wanted key.
                let raw = interface.client_id.as_ref().map(|id| id.0.clone());
                if !(key_of(&interface).into_iter().chain(raw)).any(|key| wanted.contains(&key)) {
                    continue;
                }
                let host = live(view.get_typed(&HOSTS, &interface.host)?);
                if let (_, Some(key)) = self.form(&interface, host.as_ref().map(|host| &host.meta))
                    && wanted.contains(&key)
                {
                    ids.entry(key).or_default().push(interface);
                }
            }
            if !full {
                break;
            }
        }
        Ok(ids)
    }

    /// The form of `interface`'s identity and the key it holds, the one home of the raw fact:
    /// an earlier build's row keeps S itself as its client identifier (no MAC address, no
    /// key), read so only when the interface and its live host (`host`, its stamps) are the run's ([`own`],
    /// by stamps, never by shape); every other interface holds [`key_of`].
    ///
    /// [`own`]: Context::own
    fn form(&self, interface: &Interface, host: Option<&Meta>) -> (Form, Option<Vec<u8>>) {
        let run = host.is_some_and(|host| self.own(host)) && self.own(&interface.meta);
        let form = match (&interface.client_id, interface.mac, &interface.windows_key) {
            (Some(id), None, None) if run => return (Form::Raw, Some(id.0.clone())),
            (Some(_), _, _) => Form::ClientId,
            (None, Some(_), _) => Form::Mac,
            (None, None, Some(_)) => Form::Marked,
            (None, None, None) => Form::Other,
        };
        (form, key_of(interface))
    }

    /// A live interface with its live host.
    fn with_host(
        view: &dyn ReadView,
        interface: Interface,
    ) -> Result<Option<(Interface, Host)>, MirrorError> {
        Ok(live(view.get_typed(&HOSTS, &interface.host)?).map(|host| (interface, host)))
    }

    /// A host's live interfaces with their live addresses, read once per diff.
    fn contents(&self, view: &dyn ReadView, host: HostId) -> Result<Rc<HostFacts>, MirrorError> {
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
        let facts = Rc::new(HostFacts {
            contents,
            elsewhere,
            twice: RefCell::default(),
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
    /// reservations in two scopes share, the other scope's Windows text is never written.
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

    /// The addresses of `scope` other than `ip` that `interface` of `host` reserves, or would
    /// once reserved, and that stay (guard 5): ones that do not go in this plan
    /// ([`Context::goes`]). Only the default VRF's: the image serves an address from the scope
    /// of its prefix, and the scope's prefix is in the default VRF.
    fn twice(
        &self,
        view: &dyn ReadView,
        (host, interface): (&Host, InterfaceId),
        (scope, ip): (IpNet, IpAddr),
        mirrored: &BTreeSet<(IpNet, IpAddr)>,
    ) -> Result<Vec<IpAddr>, MirrorError> {
        let others = |stays: &[IpAddr]| stays.iter().copied().filter(|a| *a != ip).collect();
        let facts = self.contents(view, host.id)?;
        if let Some(stays) = facts.twice.borrow().get(&(interface, scope)) {
            return Ok(others(stays));
        }
        let mut stays = Vec::new();
        for (held, addresses) in facts.contents.iter().filter(|(i, _)| i.id == interface) {
            for a in addresses
                .iter()
                .filter(|a| reserves(a.status) && Some(a.vrf) == self.vrf && scope.contains(&a.ip))
            {
                // Judged as if the host were reserved (cell 11's edit makes it so); only `goes`
                // reads the mode, and only the run's reserved host's address goes.
                let removed = !mirrored.contains(&(scope, a.ip));
                if !self.goes(view, removed, (a, held, host))? {
                    stays.push(a.ip);
                }
            }
        }
        stays.sort_unstable();
        let twice = others(&stays);
        facts.twice.borrow_mut().insert((interface, scope), stays);
        Ok(twice)
    }

    /// The class of one reservation of `scope`, with the interface its options compare with:
    /// the guards that read no cell, then the cell of the facts ([`cell`]), then guard 5;
    /// `wanted` is its key, `mirrored` every reservation of the run by scope and address,
    /// `reserved` their addresses.
    #[allow(
        clippy::too_many_lines,
        reason = "the guards and the facts of the table, read top to bottom"
    )]
    fn classify(
        &self,
        view: &dyn ReadView,
        (mirrored, reserved): (&BTreeSet<(IpNet, IpAddr)>, &BTreeSet<IpAddr>),
        scope: IpNet,
        reservation: &IrReservation,
        wanted: Option<&[u8]>,
    ) -> Result<(Class, Option<InterfaceId>), MirrorError> {
        let refuse = |why: &str| Ok((Class::Refuse(why.to_owned(), None), None));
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
        // Every live interface with the key as its MAC address or as the key it holds.
        let mut found = BTreeMap::new();
        if let Ok(octets) = <[u8; 6]>::try_from(wanted) {
            let range = KeyRange::prefix(encode_key(&(MacAddr::new(octets),)));
            for ((_, id), (), _) in view.scan_typed(&INTERFACE_MACS, range, usize::MAX, false)? {
                found.extend(live(view.get_typed(&INTERFACES, &id)?).map(|i| (id, i)));
            }
        }
        let holders = self.ids.get(wanted).into_iter().flatten();
        found.extend(holders.map(|i| (i.id, i.clone())));
        let mut holders = Vec::new();
        for interface in found.into_values() {
            let host = live(view.get_typed(&HOSTS, &interface.host)?);
            let (form, key) = self.form(&interface, host.as_ref().map(|host| &host.meta));
            if key.as_deref() != Some(wanted) {
                return refuse(
                    "an interface has the client's MAC address or identifier under another key, so Tenko would serve another key than Windows (13)",
                );
            }
            holders.push((interface, host, form));
        }
        let mut holders = holders.into_iter();
        let holder = match (holders.next(), holders.next()) {
            (None, _) => None,
            (Some((interface, host, form)), None) => host.map(|host| (interface, host, form)),
            (Some(_), Some(_)) => {
                return refuse("more than one interface holds the client's identity (10)");
            }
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
        let failed = (holder.iter().map(|(_, h, _)| h))
            .chain(bound.iter().map(|(_, h)| h))
            .find(|h| {
                h.lock
                    || h.mode == AssignmentMode::Unmanaged
                    || h.decommissioned.is_some()
                    || Some(h.tenant) != self.tenant
            });
        // A host a person keeps in another VRF: binding R to it would add an address of the
        // default VRF.
        let elsewhere = match &holder {
            Some((_, host, _)) if self.contents(view, host.id)?.elsewhere => Some(host),
            _ => None,
        };
        if let Some(host) = failed.or(elsewhere) {
            return Ok((
                Class::Refuse(OUTSIDE.to_owned(), Some(host.name.clone())),
                None,
            ));
        }

        // The facts of the table.
        let at = match (&address, &bound) {
            (None, _) => At::Nothing,
            (Some(_), None) => At::Unbound,
            (Some(_), Some(_)) => At::Bound,
        };
        let k = match (&holder, &bound) {
            (None, _) => Holder::Nowhere,
            (Some((k, ..)), Some((b, _))) if k.id == b.id => Holder::OnB,
            (Some(_), _) => Holder::Apart,
        };
        // The cell turns on K, else on B, whose form against S is another key or none.
        let turns = match (&holder, &bound) {
            (Some((i, h, form)), _) => Some((i, h, *form)),
            (None, Some((i, h))) => Some((i, h, Form::Other)),
            (None, None) => None,
        };
        let (by, form) = turns.map_or((By::Person, Form::Other), |(i, h, form)| {
            let address = address.as_ref().is_some_and(|a| self.own(&a.meta));
            let by = match (self.own(&h.meta) && self.own(&i.meta), address) {
                (false, _) => By::Person,
                (true, false) => By::Run,
                (true, true) => By::RunAll,
            };
            (by, form)
        });
        let res = bound
            .as_ref()
            .is_some_and(|(_, h)| h.mode == AssignmentMode::Reserved)
            && address.as_ref().is_some_and(|a| reserves(a.status));
        let alone = match (&bound, k) {
            (Some((b, owner)), Holder::Nowhere) => (self.contents(view, owner.id)?.contents.iter())
                .all(|(i, a)| i.id != b.id || a.len() == 1),
            _ => false,
        };
        let (cell, verdict) = cell((at, k, by, form, res, alone));

        if let Some((k, host, _)) = &holder
            && TWICE.contains(&cell)
        {
            let others = self.twice(view, (host, k.id), (scope, ip), mirrored)?;
            if !others.is_empty() {
                let why = twice_text(k, host, &others);
                return Ok((Class::Refuse(why, Some(host.name.clone())), None));
            }
        }
        let k = holder.map(|(k, host, _)| (k, host));
        Ok(match verdict {
            Verdict::Create => (Class::Create, None),
            Verdict::Keep => (Class::Keep, k.map(|(k, _)| k.id)),
            Verdict::DeleteR => (Class::Refuse(delete_r(ip, at == At::Bound), at_ip), None),
            Verdict::Conflict(edit) => {
                let (k, host) = k.expect("a conflict cell has K");
                let why = conflict(
                    edit,
                    (&k, &host),
                    (address.as_ref(), bound.as_ref()),
                    ip,
                    wanted,
                );
                (Class::Refuse(why, Some(host.name.clone())), Some(k.id))
            }
            Verdict::Convert => {
                // K follows in cells 2 and 7, B in cell 13; the address or identity changes
                // unless K already holds R.
                let changed = cell != 7;
                let (interface, host) = k.or(bound).expect("a converted cell has K or B");
                let creator = self.owns(view, &host, (scope, mirrored, reserved), ip)?;
                let id = interface.id;
                (
                    Class::Own(Box::new((host, interface)), changed, creator),
                    Some(id),
                )
            }
        })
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
        let decide = |why: &str, tenko: Option<HostName>| {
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
            Class::Refuse(why, tenko) => Some(decide(&why, tenko)),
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

/// The run's other reservations by scope and address, slim: each plan scope of `mirror` but
/// `ir`, then of the run's other mirrors. An address of `ir` is `ir`'s.
fn others<'a>(
    reads: &'a RunReads,
    mirror: MirrorId,
    (ir, ours): (&IrScope, &BTreeSet<IpAddr>),
) -> BTreeMap<(IpNet, IpAddr), &'a IrReservation> {
    let mut out = BTreeMap::new();
    let own = reads.reservations.get(&mirror);
    let rest = (reads.reservations.iter()).filter(|(id, _)| **id != mirror);
    for (scope, reservation) in own.into_iter().chain(rest.map(|(_, held)| held)).flatten() {
        if *scope != ir.cidr || !ours.contains(&reservation.ip) {
            out.entry((*scope, reservation.ip)).or_insert(reservation);
        }
    }
    out
}

/// Case 14: the keys of this scope (the first `ours` of `keys`) that one scope of the run
/// holds twice (`scopes`, one per key), so the outcome would depend on which reservation is
/// written first.
fn repeated(
    ours: usize,
    keys: &[Option<Vec<u8>>],
    scopes: impl Iterator<Item = IpNet>,
) -> BTreeSet<Vec<u8>> {
    let mut found: BTreeMap<&[u8], Vec<IpNet>> = (keys[..ours].iter().flatten())
        .map(|key| (key.as_slice(), Vec::new()))
        .collect();
    for (scope, key) in scopes.zip(keys) {
        if let Some(found) = key.as_deref().and_then(|key| found.get_mut(key)) {
            found.push(scope);
        }
    }
    (found.into_iter())
        .filter(|(_, scopes)| scopes.iter().collect::<BTreeSet<_>>().len() < scopes.len())
        .map(|(key, _)| key.to_vec())
        .collect()
}

/// The reservations of `ir`, a scope of `snapshot`, against IPAM in `view`, and Tenko's
/// reservations in `data` (the scope's own data, empty without a scope) the mirror lacks.
/// `reads` are of `snapshot`'s run in the same view.
///
/// # Errors
///
/// A store error.
pub(super) fn planned(
    view: &dyn ReadView,
    reads: &RunReads,
    snapshot: &Snapshot,
    ir: &IrScope,
    data: &DhcpData,
) -> Result<Vec<Planned>, MirrorError> {
    let mut cx = Context::of(view, run_of(view, snapshot.mirror)?)?;
    cx.ids = Arc::clone(&reads.ids);
    let ours: BTreeSet<IpAddr> = ir.reservations.iter().map(|r| r.ip).collect();
    let others = others(reads, snapshot.mirror, (ir, &ours));
    let all = || {
        ir.reservations
            .iter()
            .map(|r| (ir.cidr, r))
            .chain(others.iter().map(|((scope, _), r)| (*scope, *r)))
    };
    let keys: Vec<_> = all().map(|(_, r)| key(r)).collect();
    let mirrored: BTreeSet<_> = all().map(|(scope, r)| (scope, r.ip)).collect();
    // Addresses without their VRF, as `mirrored` holds them: one IP in two VRFs on one host
    // counts as reserved in both (a corner the earlier check shared).
    let reserved: BTreeSet<_> = mirrored.iter().map(|&(_, ip)| ip).collect();

    let twice = repeated(ir.reservations.len(), &keys, all().map(|(scope, _)| scope));
    let mut order: Vec<usize> = (0..ir.reservations.len()).collect();
    order.sort_by_key(|i| ir.reservations[*i].ip);
    let (mut taken, mut out) = (BTreeSet::new(), Vec::new());
    // A run without a recorded sitting writes no reservation (fail closed).
    let mut diverged = cx.run.is_some() && cx.sitting.is_none();
    for i in order {
        let reservation = &ir.reservations[i];
        let (class, interface) = cx.classify(
            view,
            (&mirrored, &reserved),
            ir.cidr,
            reservation,
            keys[i].as_deref(),
        )?;
        let class = if keys[i].as_ref().is_some_and(|key| twice.contains(key)) {
            Class::Refuse(
                "the client's key is in more than one reservation of one scope of the run, so the outcome would depend on which is written first (14)".to_owned(),
                None,
            )
        } else {
            class
        };
        let holders = keys[i].as_ref().and_then(|key| cx.ids.get(key));
        let moved = matches!(class, Class::Own(_, true, _) | Class::Refuse(..))
            && holders.is_some_and(|held| held.iter().any(|held| held.windows_key.is_some()));
        let item = reservation.ip.to_string();
        let (row, change, again) = cx.row(view, reservation, &item, class, &mut taken)?;
        diverged |= again;
        out.push(Planned {
            row,
            index: Some(i),
            interface,
            moved,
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
            out.push(Planned::gone(Some(row), None));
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
    out.extend((deletions.into_iter()).map(|change| Planned::gone(None, Some(change))));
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
    use std::collections::BTreeMap;

    use tenko_core::{
        DelegationId, HostId, InterfaceId, Principal, SessionId, UserId,
        ipam::{Interface, Meta, Stamp},
        serde_util::HexBytes,
        text::is_hidden,
    };

    use super::{At, By, Context, Facts, Form, Holder, Verdict, cell, quoted};

    /// One row of the design's table: its cell and the values of each fact it holds. A
    /// combination no row holds is one [`Context::classify`] never produces ([`unreachable`]).
    type Row = (
        u8,
        &'static [At],
        &'static [Holder],
        &'static [By],
        &'static [Form],
        &'static [bool],
        &'static [bool],
    );

    const ANY: &[bool] = &[false, true];
    const NO: &[bool] = &[false];
    /// The forms of an interface that holds S, and of a person's (raw is the run's only).
    const HOLDS: &[Form] = &[Form::Marked, Form::Mac, Form::ClientId, Form::Raw];
    const PERSONS: &[Form] = &[Form::Marked, Form::Mac, Form::ClientId];
    /// B's form when no interface holds S.
    const ELSE: &[Form] = &[Form::Other];
    const RUN: &[By] = &[By::Run, By::RunAll];

    /// The table, as the design writes it (owner decisions: cells 4, 10 and 12).
    const TABLE: &[Row] = &[
        (
            1,
            &[At::Nothing],
            &[Holder::Nowhere],
            &[By::Person],
            &[Form::Other],
            NO,
            NO,
        ),
        (
            2,
            &[At::Nothing],
            &[Holder::Apart],
            &[By::Run],
            HOLDS,
            NO,
            NO,
        ),
        (
            3,
            &[At::Nothing],
            &[Holder::Apart],
            &[By::Person],
            PERSONS,
            NO,
            NO,
        ),
        (
            4,
            &[At::Unbound],
            &[Holder::Nowhere],
            &[By::Person],
            &[Form::Other],
            NO,
            NO,
        ),
        (5, &[At::Unbound], &[Holder::Apart], RUN, HOLDS, NO, NO),
        (
            6,
            &[At::Unbound],
            &[Holder::Apart],
            &[By::Person],
            PERSONS,
            NO,
            NO,
        ),
        (
            7,
            &[At::Bound],
            &[Holder::OnB],
            &[By::RunAll],
            HOLDS,
            ANY,
            NO,
        ),
        (
            8,
            &[At::Bound],
            &[Holder::OnB],
            &[By::Run],
            &[Form::Raw],
            ANY,
            NO,
        ),
        (
            9,
            &[At::Bound],
            &[Holder::OnB],
            &[By::Run, By::Person],
            &[Form::Marked],
            &[true],
            NO,
        ),
        (
            10,
            &[At::Bound],
            &[Holder::OnB],
            &[By::Run, By::Person],
            &[Form::Mac],
            &[true],
            NO,
        ),
        (
            11,
            &[At::Bound],
            &[Holder::OnB],
            &[By::Run, By::Person],
            &[Form::Marked, Form::Mac],
            NO,
            NO,
        ),
        (
            12,
            &[At::Bound],
            &[Holder::OnB],
            &[By::Run, By::Person],
            &[Form::ClientId],
            ANY,
            NO,
        ),
        (
            13,
            &[At::Bound],
            &[Holder::Nowhere],
            &[By::RunAll],
            ELSE,
            ANY,
            &[true],
        ),
        (
            14,
            &[At::Bound],
            &[Holder::Nowhere],
            &[By::RunAll],
            ELSE,
            ANY,
            NO,
        ),
        (
            14,
            &[At::Bound],
            &[Holder::Nowhere],
            &[By::Run, By::Person],
            ELSE,
            ANY,
            ANY,
        ),
        (15, &[At::Bound], &[Holder::Apart], RUN, HOLDS, ANY, NO),
        (
            16,
            &[At::Bound],
            &[Holder::Apart],
            &[By::Person],
            PERSONS,
            ANY,
            NO,
        ),
    ];

    /// Why `classify` never produces `facts`, or none when it can.
    fn unreachable((at, k, by, form, res, alone): Facts) -> Option<&'static str> {
        let bound = at == At::Bound;
        let held = k != Holder::Nowhere;
        [
            (!bound && k == Holder::OnB, "K is B only when B exists"),
            (!bound && (res || alone), "res and alone read B"),
            (
                !bound && !held && (by, form) != (By::Person, Form::Other),
                "no interface to read",
            ),
            (held && form == Form::Other, "K holds S"),
            (
                held && form == Form::Raw && by == By::Person,
                "a raw row is the run's by stamps",
            ),
            (at == At::Nothing && by == By::RunAll, "no address to own"),
            (bound && !held && form != Form::Other, "B holding S is K"),
            (held && alone, "alone is read only without K"),
        ]
        .into_iter()
        .find_map(|(holds, why)| holds.then_some(why))
    }

    /// The table test: every combination of the facts is either one no `classify` gives, or
    /// held by exactly one row of the design's table, and [`cell`] gives that row's cell.
    #[test]
    fn every_combination_of_the_facts_maps_to_one_cell_of_the_table() {
        // No `_`: a new variant fails to compile here until the loops below enumerate it.
        let _ = |by: By, form: Form| match (by, form) {
            (
                By::Person | By::Run | By::RunAll,
                Form::Marked | Form::Mac | Form::ClientId | Form::Raw | Form::Other,
            ) => (),
        };
        let (mut reachable, mut never) = (0, BTreeMap::<&str, usize>::new());
        for at in [At::Nothing, At::Unbound, At::Bound] {
            for k in [Holder::Nowhere, Holder::OnB, Holder::Apart] {
                for by in [By::Person, By::Run, By::RunAll] {
                    for form in [
                        Form::Marked,
                        Form::Mac,
                        Form::ClientId,
                        Form::Raw,
                        Form::Other,
                    ] {
                        for res in [false, true] {
                            for alone in [false, true] {
                                let facts = (at, k, by, form, res, alone);
                                let rows: Vec<u8> = (TABLE.iter())
                                    .filter(|(_, a, h, b, f, r, l)| {
                                        a.contains(&at)
                                            && h.contains(&k)
                                            && b.contains(&by)
                                            && f.contains(&form)
                                            && r.contains(&res)
                                            && l.contains(&alone)
                                    })
                                    .map(|row| row.0)
                                    .collect();
                                if let Some(why) = unreachable(facts) {
                                    assert!(
                                        rows.is_empty(),
                                        "{facts:?} is never produced ({why}): {rows:?}"
                                    );
                                    *never.entry(why).or_default() += 1;
                                } else {
                                    assert_eq!(rows.len(), 1, "{facts:?}: rows {rows:?}");
                                    assert_eq!(cell(facts).0, rows[0], "{facts:?}");
                                    reachable += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        // 540 combinations: the reachable ones, and the others by their first reason.
        assert_eq!(reachable + never.values().sum::<usize>(), 540);
        assert_eq!(reachable, 76, "{never:?}");
        // The cells name their verdicts as the design does.
        for (n, a, h, b, f, r, l) in TABLE {
            let (_, verdict) = cell((a[0], h[0], b[0], f[0], r[0], l[0]));
            let named = match n {
                1 => verdict == Verdict::Create,
                2 | 7 | 13 => verdict == Verdict::Convert,
                9 | 10 => verdict == Verdict::Keep,
                4 | 5 | 8 | 14 | 15 => verdict == Verdict::DeleteR,
                _ => matches!(verdict, Verdict::Conflict(_)),
            };
            assert!(named, "{n}: {verdict:?}");
            // What `classify` takes for granted: a conflict or a kept row has K, a converted
            // row K or B.
            let has_k = !h.contains(&Holder::Nowhere);
            match verdict {
                Verdict::Conflict(_) | Verdict::Keep => assert!(has_k, "{n}"),
                Verdict::Convert => assert!(has_k || a == &[At::Bound], "{n}"),
                Verdict::Create | Verdict::DeleteR => {}
            }
        }
    }

    /// A stamp of `who`: this run, another run, or a person.
    fn by(who: &str, run: DelegationId) -> Stamp {
        let delegation = match who {
            "run" => Some(run),
            "other run" => Some(DelegationId::generate()),
            _ => None,
        };
        let principal = Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: tenko_core::AuthStrength::Passkey,
            delegation,
        };
        Stamp::new("2026-11-01T08:00:00Z".parse().expect("time"), principal)
    }

    /// The form test (stamps × shape): a client identifier alone is the run's earlier raw row
    /// only when the run made and last changed both the interface and its host; a person's
    /// row shaped like a raw row is a person's client identifier, of another key. No shape
    /// makes a row the run's, and the other shapes read the same whoever made them.
    #[test]
    fn only_stamps_make_a_raw_shaped_row_the_runs() {
        let run = DelegationId::generate();
        let cx = Context {
            run: Some(run),
            networks: Vec::new(),
            tenant: None,
            vrf: None,
            ids: std::sync::Arc::default(),
            contents: std::cell::RefCell::default(),
            sitting: None,
        };
        let s = vec![0, 0, 0x5e, 0, 0x53, 1, 2, 3, 4];
        let whos = ["run", "other run", "person"];
        for (shape, expected) in [
            ("raw", (Form::ClientId, s[1..].to_vec())),
            ("marked", (Form::Marked, s.clone())),
            ("c", (Form::ClientId, s.clone())),
            ("mac", (Form::Mac, s[..6].to_vec())),
        ] {
            // The interface and its host each made and last changed by one of `whos`.
            for n in 0..81 {
                let stamps = [whos[n % 3], whos[n / 3 % 3], whos[n / 9 % 3], whos[n / 27]];
                let [made, changed, host_made, host_changed] = stamps;
                let mut meta = Meta::new(by(made, run));
                meta.updated = by(changed, run);
                let mut host = Meta::new(by(host_made, run));
                host.updated = by(host_changed, run);
                let mut interface = Interface {
                    id: InterfaceId::generate(),
                    host: HostId::generate(),
                    name: "eth0".to_owned(),
                    mac: None,
                    duid: None,
                    client_id: None,
                    windows_key: None,
                    meta,
                };
                match shape {
                    "raw" => interface.client_id = Some(HexBytes(s.clone())),
                    "marked" => interface.windows_key = Some(HexBytes(s.clone())),
                    "c" => interface.client_id = Some(HexBytes([&[0xff][..], &s].concat())),
                    _ => {
                        interface.mac =
                            Some(tenko_core::MacAddr::new(s[..6].try_into().expect("six")));
                    }
                }
                let runs = stamps == ["run"; 4];
                let expected = match shape {
                    // The run's row of a client identifier alone is read raw, whatever it
                    // holds: a type octet and S is then another key than S.
                    "raw" if runs => (Form::Raw, s.clone()),
                    "c" if runs => (Form::Raw, [&[0xff][..], &s].concat()),
                    _ => expected.clone(),
                };
                let found = cx.form(&interface, Some(&host));
                assert_eq!(
                    (found.0, found.1),
                    (expected.0, Some(expected.1)),
                    "{shape} {stamps:?}"
                );
            }
            // Without a live host the row is never the run's.
            let mut interface = Interface {
                id: InterfaceId::generate(),
                host: HostId::generate(),
                name: "eth0".to_owned(),
                mac: None,
                duid: None,
                client_id: Some(HexBytes(s.clone())),
                windows_key: None,
                meta: Meta::new(by("run", run)),
            };
            assert_eq!(cx.form(&interface, None).0, Form::ClientId);
            interface.client_id = None;
            assert_eq!(cx.form(&interface, None), (Form::Other, None));
        }
    }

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
