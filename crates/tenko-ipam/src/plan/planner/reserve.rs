//! The check of a DHCP reservation over the state after the commands
//! ([`crate::reserve`], IPAM-18, IPAM-23).
//!
//! Every object the check reads is read with tracking, and the allocation counter of the
//! address's prefix is expected, so a concurrent change of another reservation in the scope
//! (a host's mode, an interface's identity, an address created, moved or rebound) makes the
//! plan stale and the service plans again.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
    ops::Bound,
};

use tenko_core::{
    HostId, MacAddr, PrefixId, RequestCtx, VrfId,
    dhcp::{
        BindingState, codes as dhcp_codes,
        lease::{WINDOWS_KEY_TAG, reserved_key},
        tables::{LEASES, LEASES6, SCOPES},
    },
    ipam::{Address, AssignmentMode, Host, Interface, Prefix, Status, Vrf},
    ir::{LossEntry, SourceLocation},
    serde_util::{HexBytes, to_hex},
};
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use super::{DEFAULT_NAME, IpamPlan, PlanOptions, Planner, status_name};
use crate::{
    error::{IpamError, IpamResult},
    import::codes::{NOT_AS_FILE, RESERVATION_CHANGED},
    net::{Family, bounds, u128_to_ip},
    reserve::{Client, Expected, ReservationCheck, client, identity, mac_in},
    tables::{ADDRESS_IPS, INTERFACES, alloc_counter},
};

/// The client identities of each prefix a plan checked, from [`Planner::clients_of`].
pub(in crate::plan) type Clients = HashMap<PrefixId, Holders>;

/// A reservation: the reserved host, the address and the client.
type Held = (Host, Address, Client);

/// The reservations of one prefix by [`client_group`].
type Holders = HashMap<Vec<u8>, Vec<Held>>;

/// What a row of an import says of a client: the address that it gives the client, if any, with
/// the name of the VRF; and the client by IPv4 and by IPv6.
pub(crate) type Ask = (
    SourceLocation,
    Option<(String, IpAddr)>,
    [Option<Client>; 2],
);

/// The reservations of some prefixes, as the server gives them out.
#[derive(Default)]
struct Reservations {
    held: BTreeMap<(VrfId, IpAddr), Held>,
    /// The addresses in a prefix by identity, and those of the identifiers beside a MAC
    /// address by [`BESIDE`] and that address.
    named: HashMap<(PrefixId, Vec<u8>), BTreeSet<IpAddr>>,
}

/// The tag of a MAC address with an identifier beside it; no identity has it.
const BESIDE: &[u8] = &[3];

impl Reservations {
    /// The address that a client gets in the prefix, `at` if it may be that one. The order is
    /// the server's: the identifier that the client sends, for a client known by a MAC address
    /// alone the one beside that address; for IPv4 Windows' key; the MAC address.
    fn gets(&self, prefix: PrefixId, client: &Client, at: IpAddr) -> Option<IpAddr> {
        let family = Family::of(at);
        let identifies = identifies(&client.0, family);
        let by_mac: &[u8] = if family == Family::V4 { &[0, 1] } else { &[1] };
        let beside = macs(client, family, BESIDE).into_iter();
        // Without option 79 the DHCPv6 server knows no MAC address of a client but its identity's.
        let shown = (client.0.clone(), client.1.filter(|_| family == Family::V4));
        let named = (beside.filter(|_| !identifies))
            .chain(identifies.then(|| client.0.clone()))
            .chain([client_group(&client.0, family)])
            .chain(macs(&shown, family, by_mac))
            .find_map(|name| self.named.get(&(prefix, name)))?;
        named.get(&at).or(named.first()).copied()
    }
}

impl Planner<'_> {
    /// Refuses with `ipam.plan.stale` when the address or its lease is not as the caller saw it.
    /// Both are tracked: a change before the commit makes the plan stale, and the next one looks
    /// again. A lease ends with the state of its row, which is what the lease routes show. No client
    /// has an abandoned address, whichever one its row names.
    pub(super) fn check_expected(&mut self, (vrf, ip, seen): &Expected) -> IpamResult<()> {
        let id = self.ws.get_typed(&ADDRESS_IPS, &(*vrf, *ip), true)?;
        let address = id.map(|(id, _)| self.load::<Address>(id)).transpose()?;
        let address = address.as_ref().map(|(address, _)| address);
        let host = match address.filter(|_| seen.reserved_for.is_some()) {
            Some(address) => self.host_of_address(address)?,
            None => None,
        };
        seen.check_address(*ip, address, host.as_ref())?;
        let row = match ip {
            IpAddr::V4(ip) => (self.ws.get_typed(&LEASES, &(*vrf, *ip), true)?)
                .map(|(row, _)| (row.state, row.client.client_id.unwrap_or(row.client.chaddr))),
            IpAddr::V6(ip) => (self.ws.get_typed(&LEASES6, &(*vrf, *ip), true)?)
                .map(|(row, _)| (row.state, HexBytes(row.duid.as_bytes().to_vec()))),
        };
        let client = row.and_then(|(state, client)| match state {
            BindingState::Active => Some(client),
            BindingState::Abandoned => Some(HexBytes::default()),
            _ => None,
        });
        if seen.leased_to.as_ref().is_some_and(|seen| *seen != client) {
            return Err(IpamError::changed(format!("the lease of {ip}")));
        }
        Ok(())
    }

    /// Fails unless the address is a reservation the `dhcp` role derives on its own: a live
    /// address of status `active` or `planned` on a live interface with a client identity of
    /// a live `reserved` host, in a prefix with a scope, and no other `reserved` host
    /// presenting that identity in the scope.
    pub(super) fn check_reservation(
        &mut self,
        check: &ReservationCheck,
        clients: &mut Clients,
    ) -> IpamResult<()> {
        let address = self.load_live::<Address>(check.address, "address")?;
        let prefix = self.load_live::<Prefix>(address.prefix, "prefix")?;
        if self.ws.get_typed(&SCOPES, &prefix.id, true)?.is_none() {
            return Err(IpamError::new(
                dhcp_codes::SCOPE_NOT_FOUND,
                404,
                format!(
                    "{} has no DHCP scope, so {} cannot be reserved; create the scope first",
                    prefix.cidr, address.ip
                ),
            )
            .titled("The network has no DHCP scope")
            .param("prefix", prefix.id));
        }
        let Some(interface_id) = address.interface else {
            return Err(IpamError::invalid(
                "interface",
                "a reservation needs the address on an interface",
            ));
        };
        let interface = self.load_live::<Interface>(interface_id, "interface")?;
        let host = self.load_live::<Host>(interface.host, "host")?;
        let family = Family::of(address.ip);
        let Some(key) = identity(&interface, family) else {
            let what = match family {
                Family::V4 => "a MAC address or a client identifier",
                Family::V6 => "a DUID or a MAC address",
            };
            return Err(IpamError::new(
                dhcp_codes::RESERVATION_NO_IDENTITY,
                409,
                format!(
                    "interface {} of host {} has no {what}, so no reservation of {} exists (IPAM-18)",
                    interface.name, host.name, address.ip
                ),
            )
            .titled("The interface has no client identity")
            .param("host", host.id)
            .field("mac", dhcp_codes::RESERVATION_NO_IDENTITY));
        };
        if host.mode != AssignmentMode::Reserved || !reserves(address.status) {
            return Err(IpamError::invalid(
                "status",
                "a reservation needs a reserved host and an address of status active or planned",
            ));
        }
        self.ws.expect(&alloc_counter(prefix.id))?;
        if let std::collections::hash_map::Entry::Vacant(slot) = clients.entry(prefix.id) {
            slot.insert(self.clients_of(&prefix)?);
        }
        // IPAM-23: the same identity, or a reservation by Windows' key S and a row whose key
        // is S (all of one group).
        let windows = |identity: &[u8]| identity.first() == Some(&WINDOWS_KEY_TAG);
        let group = clients[&prefix.id].get(&client_group(&key, family));
        let other = group.into_iter().flatten().find(|(other, at, (its, _))| {
            other.id != host.id
                && at.id != address.id
                && (*its == key || windows(&key) || windows(its))
        });
        if let Some((other, ..)) = other {
            return Err(IpamError::new(
                dhcp_codes::RESERVATION_CONFLICT,
                409,
                format!(
                    "host {} already presents this client identity in {} (IPAM-23)",
                    other.name, prefix.cidr
                ),
            )
            .titled("The client is reserved for another host")
            .param("client", to_hex(&key))
            .param("hosts", sorted_pair(host.id, other.id))
            .field("mac", dhcp_codes::RESERVATION_CONFLICT));
        }
        self.check_other_host(&address, host.id)
    }

    /// Warns when the address was on another live host before the plan: a device that has the address
    /// typed in, and not from DHCP, is told nothing and goes on using it. An address that became that
    /// host's reservation after [`commands`](crate::reserve::commands) looked stays one (IPAM-23),
    /// unless the caller named that host.
    fn check_other_host(&mut self, address: &Address, host: HostId) -> IpamResult<()> {
        let mut old = Planner::new(self.ws.view(), self.cx, self.options);
        let was = match old.try_load::<Address>(address.id)? {
            Some((was, _)) => old.host_of_address(&was)?,
            None => None,
        };
        if let Some(was) = was.filter(|was| was.id != host && !was.meta.is_deleted()) {
            let expect = self.options.expect.as_ref();
            let named = expect.and_then(|(.., seen)| seen.reserved_for.flatten());
            if was.mode == AssignmentMode::Reserved && named != Some(was.id) {
                return Err(IpamError::changed(format!("the address {}", address.ip)));
            }
            let (ip, name) = (address.ip, was.name);
            let message = format!(
                "{ip} is taken from host {name}; if the address is set on the device itself, change it there too: until then two devices can have the same address"
            );
            let params = [("ip", ip.to_string()), ("host", name.to_string())];
            let code = dhcp_codes::RESERVATION_OTHER_HOST;
            self.warn(code, message, Some(address.id.into()), &params, false);
        }
        Ok(())
    }

    /// The live `reserved` hosts that present each client identity on an active or planned
    /// address of the prefix, with that address: read once per prefix and plan through the
    /// tracked scan, so a list of checks reads the prefix once and a concurrent change still
    /// makes the plan stale.
    fn clients_of(&mut self, prefix: &Prefix) -> IpamResult<Holders> {
        let family = Family::of(prefix.cidr.addr());
        let (first, last) = bounds(&prefix.cidr);
        let range = KeyRange {
            start: Bound::Included(ADDRESS_IPS.key(&(prefix.vrf, u128_to_ip(family, first)))),
            end: Bound::Included(ADDRESS_IPS.key(&(prefix.vrf, u128_to_ip(family, last)))),
        };
        let mut out = Holders::new();
        for (_, id) in self.ws.scan_typed(&ADDRESS_IPS, &range)? {
            let Some((address, _)) = self.try_load::<Address>(id)? else {
                continue;
            };
            if address.meta.is_deleted() || address.prefix != prefix.id || !reserves(address.status)
            {
                continue;
            }
            let Some(interface_id) = address.interface else {
                continue;
            };
            let Some((interface, _)) = self.try_load::<Interface>(interface_id)? else {
                continue;
            };
            let Some((owner, _)) = self.try_load::<Host>(interface.host)? else {
                continue;
            };
            if interface.meta.is_deleted()
                || owner.meta.is_deleted()
                || owner.mode != AssignmentMode::Reserved
            {
                continue;
            }
            if let Some(client) = client(&interface, family) {
                let group = out.entry(client_group(&client.0, family)).or_default();
                group.push((owner, address, client));
            }
        }
        Ok(out)
    }

    /// The reservations of the prefixes that have a scope. A plan can put another device's MAC
    /// address beside an identifier that stays, so the two are one client only when they stood
    /// together before it or a row has both.
    fn reservations(
        &mut self,
        prefixes: &BTreeSet<PrefixId>,
        rows: &HashSet<&Client>,
    ) -> IpamResult<Reservations> {
        let mut out = Reservations::default();
        for id in prefixes {
            if !self.ws.exists(&SCOPES, id, false)? {
                continue;
            }
            let (prefix, _) = self.load::<Prefix>(*id)?;
            let family = Family::of(prefix.cidr.addr());
            let mut held: Vec<_> = self.clients_of(&prefix)?.into_values().flatten().collect();
            // The server takes the first of each identity.
            held.sort_by_key(|(host, at, _)| (host.id, at.interface, at.id));
            for (host, at, mut held) in held {
                let on = (at.interface).map(|on| self.ws.view().get_typed(&INTERFACES, &on));
                let on = on.transpose()?.flatten();
                let stood = on.and_then(|(on, _)| client(&on, family));
                if stood.as_ref() != Some(&held) && !rows.contains(&held) {
                    held.1 = None;
                }
                let first = !out.named.contains_key(&(*id, held.0.clone()));
                let beside = macs(&held, family, BESIDE).into_iter();
                let beside = beside.filter(|_| identifies(&held.0, family));
                for name in beside.chain([held.0.clone()]).filter(|_| first) {
                    out.named.entry((*id, name)).or_default().insert(at.ip);
                }
                out.held.insert((at.vrf, at.ip), (host, at, held));
            }
        }
        Ok(out)
    }

    /// Who has the reservation of an address, or why nobody has it.
    fn whom(&mut self, all: &Reservations, address: &Address) -> IpamResult<String> {
        let host = self.host_of_address(address)?;
        let why = match (all.held.get(&(address.vrf, address.ip)), host) {
            (Some(held), _) => {
                let other = all.gets(address.prefix, &held.2, address.ip);
                let Some(other) = other.filter(|other| *other != address.ip) else {
                    return Ok(holder(held));
                };
                format!("{} gets {other} in the same network", holder(held))
            }
            _ if !reserves(address.status) => {
                let status = status_name(address.status);
                format!("the DHCP server gives out no address of status `{status}`")
            }
            (_, Some(host)) if host.mode == AssignmentMode::Reserved => {
                let what = "has no MAC address or other identity for DHCP";
                format!("its interface on host {} {what}", host.name)
            }
            (_, Some(host)) => format!("the mode of host {} is not `reserved`", host.name),
            _ => "it is on no host".to_owned(),
        };
        Ok(format!("nobody, because {why}"))
    }
}

/// What a plan does to the DHCP reservations, for the loss report of an import. It reads the
/// outcome and not the cause: which address each client gets before the plan and after it, in
/// the networks that the plan touches or a row names.
pub(crate) fn reservations_told(
    view: &dyn ReadView,
    cx: &RequestCtx,
    plan: &IpamPlan,
    asks: &[Ask],
    vrfs: &HashMap<String, Option<VrfId>>,
) -> IpamResult<Vec<LossEntry>> {
    let options = PlanOptions::default();
    let [mut before, mut after] = [(); 2].map(|()| Planner::new(view, cx, &options));
    after.ws.stage(&plan.mutations);
    after.changes.clone_from(&plan.changes);
    let mut addresses = after.addresses_in_changes()?;
    let mut asked = Vec::new();
    for (row, given, [v4, v6]) in asks {
        // An address that is not imported has an entry of its own.
        if let Some((vrf, ip)) = given
            && let Some(client) = if ip.is_ipv4() { v4 } else { v6 }
            && let Some(Some(vrf)) = vrfs.get(vrf)
            && let Some((id, _)) = after.ws.get_typed(&ADDRESS_IPS, &(*vrf, *ip), false)?
        {
            addresses.insert(id);
            asked.push((row, client, id));
        }
    }
    let mut prefixes = BTreeSet::new();
    for id in addresses {
        for planner in [&mut before, &mut after] {
            prefixes.extend((planner.try_load::<Address>(id)?).map(|(at, _)| at.prefix));
        }
    }
    let rows = asks.iter().flat_map(|ask| ask.2.iter().flatten());
    let rows = rows.collect();
    let was = before.reservations(&prefixes, &rows)?;
    let now = after.reservations(&prefixes, &rows)?;
    let mut told = Vec::new();
    for old @ (_, at, client) in was.held.values() {
        let gets = |all: &Reservations| all.gets(at.prefix, client, at.ip) == Some(at.ip);
        if gets(&was) && !gets(&now) {
            let what = format!("is reserved for {}", holder(old));
            told.push((SourceLocation::default(), RESERVATION_CHANGED, at.id, what));
        }
    }
    for (row, client, id) in asked {
        let (at, _) = after.load::<Address>(id)?;
        let host = after.host_of_address(&at)?;
        if host.is_some_and(|host| host.mode == AssignmentMode::Reserved)
            && after.ws.exists(&SCOPES, &at.prefix, false)?
            && now.gets(at.prefix, client, at.ip) != Some(at.ip)
        {
            let what = client_name(client, Family::of(at.ip)) + " in the file";
            told.push((row.clone(), NOT_AS_FILE, id, format!("is for {what}")));
        }
    }
    (told.into_iter())
        .map(|(location, code, id, what)| {
            let (address, _) = after.load::<Address>(id)?;
            let (ip, whom) = (address.ip, after.whom(&now, &address)?);
            let vrf =
                Some(after.load::<Vrf>(address.vrf)?.0.name).filter(|name| name != DEFAULT_NAME);
            let vrf = vrf.map_or_else(String::new, |name| format!(" in VRF {name}"));
            Ok(LossEntry {
                location,
                code: code.into(),
                detail: format!("{ip}{vrf} {what}; after the import it is reserved for {whom}"),
            })
        })
        .collect()
}

/// Whether an identity is an identifier that the client sends, a client identifier or a DUID,
/// and not a MAC address or Windows' key.
fn identifies(identity: &[u8], family: Family) -> bool {
    identity[0] == u8::from(family == Family::V4)
}

/// `tag` and each MAC address that a client is known by: the one beside its identity and the
/// one in it.
fn macs((identity, mac): &Client, family: Family, tag: &[u8]) -> Vec<Vec<u8>> {
    let beside = mac.map(|mac| mac.octets().to_vec());
    let inside = mac_in(identity, family).map(<[u8]>::to_vec);
    let macs = beside.into_iter().chain(inside);
    macs.map(|mac| [tag, &mac].concat()).collect()
}

/// A client as a person knows it: by the MAC address that is its identity, or the identifier.
fn client_name((identity, _): &Client, family: Family) -> String {
    let mac = mac_in(identity, family).filter(|_| !identifies(identity, family));
    let mac = mac.and_then(|mac| <[u8; 6]>::try_from(mac).ok());
    match (mac, family) {
        (Some(mac), _) => format!("MAC address {}", MacAddr::new(mac)),
        (None, Family::V4) => format!("client identifier {}", to_hex(&identity[1..])),
        (None, Family::V6) => format!("DUID {}", to_hex(&identity[1..])),
    }
}

fn holder((host, address, client): &Held) -> String {
    let client = client_name(client, Family::of(address.ip));
    format!("{client} (host {})", host.name)
}

/// The group of a reserved identity among which IPAM-23 compares: for IPv4 the tag of
/// Windows' key and the identity's [`reserved_key`], so every row a reservation by that key
/// matches is in it; else the identity itself.
fn client_group(identity: &[u8], family: Family) -> Vec<u8> {
    match (family, reserved_key(identity)) {
        (Family::V4, Some(key)) => [&[WINDOWS_KEY_TAG][..], key].concat(),
        _ => identity.to_vec(),
    }
}

/// The statuses of an address that make a reservation.
pub(super) fn reserves(status: Status) -> bool {
    matches!(status, Status::Active | Status::Planned)
}

/// Two hosts, sorted, separated by a comma.
fn sorted_pair(a: HostId, b: HostId) -> String {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    format!("{first},{second}")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tenko_core::{
        PrefixId, Principal, RequestCtx, SessionId, SystemComponent, Timestamp, UserId,
        dhcp::{DdnsPolicy, Scope, codes as dhcp_codes, tables::SCOPES},
    };
    use tenko_store::{MemStore, Store, StoreError, WriteBatch};

    use crate::{
        IpamCommand, IpamService, PlanOptions,
        reserve::{self, ReserveInput, ReserveTarget},
    };

    fn person() -> RequestCtx {
        RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: tenko_core::AuthStrength::Passkey,
            delegation: None,
        })
    }

    /// A new reserved host `name` with the MAC address ending in `last`, at `ip`.
    fn new_host(
        view: &dyn tenko_store::ReadView,
        ip: &str,
        name: &str,
        last: u8,
    ) -> reserve::Reservation {
        let input = ReserveInput {
            ip: Some(ip.parse().expect("ip")),
            new_host: Some(name.parse().expect("name")),
            mac: Some(tenko_core::MacAddr::new([0, 0, 0x5e, 0, 0x53, last])),
            ..ReserveInput::default()
        };
        reserve::commands(view, ReserveTarget::ByValue, &input).expect("commands")
    }

    /// Every listed check runs, each prefix's identities are read once per plan through the
    /// tracked scan, and a reservation committed meanwhile makes a planned list stale.
    #[tokio::test]
    async fn a_plan_checks_every_listed_reservation_with_one_tracked_scan() {
        let store = MemStore::default();
        let ipam = IpamService::with_direct_jobs(Arc::new(store.clone()) as Arc<dyn Store>)
            .expect("service");
        let cx = person();
        let (scoped, bare) = (PrefixId::generate(), PrefixId::generate());
        let prefixes: Vec<IpamCommand> = serde_json::from_value(json!([
            { "op": "create_prefix", "args": { "id": scoped, "cidr": "192.0.2.0/24" } },
            { "op": "create_prefix", "args": { "id": bare, "cidr": "198.51.100.0/24" } }
        ]))
        .expect("commands");
        ipam.execute(&prefixes, &cx, &PlanOptions::default())
            .await
            .expect("prefixes");
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        let stamp =
            tenko_core::ipam::Stamp::new(Timestamp::now(), Principal::system(SystemComponent::Api));
        let scope = Scope {
            prefix: scoped,
            enabled: false,
            lease: None,
            authoritative: None,
            server_id: None,
            ddns: DdnsPolicy::default(),
            shared_network: None,
            restricted: false,
            classes: Vec::new(),
            description: None,
            v6: None,
            created: stamp.clone(),
            updated: stamp,
        };
        batch.put_typed(&SCOPES, &scoped, &scope).expect("scope");
        store.propose(batch).await.expect("commit");

        // The second check alone sees that 198.51.100.10 has no scope: the list is checked.
        let view = ipam.view(None).await.expect("view");
        let (first, second) = (
            new_host(view.as_ref(), "192.0.2.10", "a", 1),
            new_host(view.as_ref(), "198.51.100.10", "b", 2),
        );
        let commands: Vec<_> = first
            .commands
            .iter()
            .chain(&second.commands)
            .cloned()
            .collect();
        let options = PlanOptions {
            reservation: vec![first.check, second.check],
            ..PlanOptions::default()
        };
        let refused = ipam
            .execute(&commands, &cx, &options)
            .await
            .expect_err("refused");
        assert!(refused.is(dhcp_codes::SCOPE_NOT_FOUND), "{refused:?}");

        // Two reservations of one scope in one plan, then a fifth planned from that view: a
        // change of an identity its check read makes it stale.
        let (third, fourth) = (
            new_host(view.as_ref(), "192.0.2.11", "c", 3),
            new_host(view.as_ref(), "192.0.2.12", "d", 4),
        );
        let commands: Vec<_> = third
            .commands
            .iter()
            .chain(&fourth.commands)
            .cloned()
            .collect();
        let options = PlanOptions {
            reservation: vec![third.check, fourth.check],
            ..PlanOptions::default()
        };
        ipam.execute(&commands, &cx, &options)
            .await
            .expect("both reserved");
        let view = ipam.view(None).await.expect("view");
        let fifth = new_host(view.as_ref(), "192.0.2.13", "e", 5);
        let options = PlanOptions {
            reservation: vec![fifth.check],
            ..PlanOptions::default()
        };
        let planned = crate::plan(view.as_ref(), &cx, &options, &fifth.commands).expect("planned");
        // The concurrent change touches only an identity the plan's check read: the MAC
        // address of the third reservation's interface becomes the fifth's. No address
        // changes, so the prefix's allocation counter does not move; the tracked scan does.
        let identity: Vec<IpamCommand> = serde_json::from_value(json!([{
            "op": "update_interface",
            "args": { "id": third.interface, "patch": { "mac": "00:00:5e:00:53:05" } }
        }]))
        .expect("a command");
        ipam.execute(&identity, &cx, &PlanOptions::default())
            .await
            .expect("the other plan");
        let stale = store.propose(planned.to_batch()).await;
        assert!(
            matches!(stale, Err(StoreError::PreconditionFailed(_))),
            "{stale:?}"
        );
    }
}
