//! The addresses a plan takes, against the DHCP leases: a fixed address is never written over
//! another device's lease.
//!
//! An address is *fixed* when DHCP excludes it and reserves it for nobody (`tenko-dhcp`,
//! `config/image.rs`), and *taken* when the plan makes it so; the rows before and after the
//! whole plan are compared here, for every way in. Another device's lease refuses a taken
//! address, and a row that names nobody warns. A new reservation is saved and warns of both.
//! Taking an address off its interface frees it.
//!
//! A lease that DHCP decided before the plan and commits after it expects the scope's row at
//! its old revision, so the plan writes that row again, unchanged, and the commit fails. It does
//! so when it takes an address in a pool or over a lease row, and when a reservation ends: DHCP
//! gives that address outside the pools too, where nothing is left of it for a later plan to see.
//! A reservation that gets another client needs no such write, since the lease rows let one
//! client at a time have the address.
//!
//! A new reservation is judged against the other reservations of its host too: a device with two
//! addresses reserved in one network gets one of them, and the plan says which.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use tenko_core::{
    AddressId, HostId, MacAddr, ObjectKind, PrefixId, Timestamp, VrfId,
    clock::reuse_now,
    dhcp::{
        BindingState, Lease, codes as dhcp_codes,
        lease::{reserved_key, windows_key},
        tables::{LEASES, LEASES6, SCOPES},
    },
    ipam::{Address, AssignmentMode, Host, Interface, Prefix, RangeRole},
};

use super::{Planner, reserve::reserves};
use crate::{
    error::{IpamError, IpamResult, codes},
    net::Family,
    object::IpamObject,
    reserve::identity,
    tables::alloc_counter,
};

/// How many refused addresses the error names.
const NAMED: usize = 20;

/// What DHCP makes of a live address: leased as any other, reserved for a client identity, or
/// given to nobody.
#[derive(PartialEq, Eq)]
pub(super) enum Use {
    Dynamic,
    Reserved(Vec<u8>),
    Fixed,
}

impl Use {
    /// The use of `address` on `interface` of a host of `mode`.
    pub(super) fn of(address: &Address, on: Option<(&Interface, AssignmentMode)>) -> Self {
        match on {
            Some((_, AssignmentMode::Dynamic)) => Self::Dynamic,
            Some((interface, AssignmentMode::Reserved)) if reserves(address.status) => {
                identity(interface, Family::of(address.ip)).map_or(Self::Fixed, Self::Reserved)
            }
            _ => Self::Fixed,
        }
    }
}

/// The lease row at an address, seen from the device that is to have the address.
pub(super) struct Row {
    until: Timestamp,
    abandoned: bool,
    /// Whether it keeps the address from the device.
    pub(super) stands: bool,
    /// Whether it names the device that has the address.
    pub(super) named: bool,
}

/// Whether the lease is the interface's own device's: the same MAC address, or the client of the
/// interface's [`identity`]. As in the engine, Windows' key decides on a row a takeover adopted,
/// which has no hardware address, and for an interface that has nothing else.
fn holds(interface: &Interface, lease: &Lease) -> bool {
    let (client, own) = (lease.client.identity(), identity(interface, Family::V4));
    let mac = interface.mac.map(MacAddr::octets);
    let by_key = lease.is_adopted() || interface.windows_key.is_some();
    let key = windows_key(&client).filter(|_| by_key);
    own.as_ref() == Some(&client)
        || mac.is_some_and(|mac| lease.client.mac() == Some(mac) || key == Some(&mac))
        || (key.is_some() && own.as_deref().and_then(reserved_key) == key)
}

impl Planner<'_> {
    /// Refuses the plan when it takes an address another device has on lease, warns of the
    /// rows that keep an address from its new device, and writes the scopes of the taken
    /// addresses and of the ended reservations again.
    pub(super) fn check_leases(&mut self) -> IpamResult<()> {
        let mut old = Planner::new(self.ws.view(), self.cx, self.options);
        let (mut refused, mut latest) = (Vec::new(), Timestamp::UNIX_EPOCH);
        let mut taken = BTreeMap::<PrefixId, Vec<(IpAddr, bool)>>::new();
        let mut ended = BTreeSet::<PrefixId>::new();
        let mut devices = BTreeSet::<(HostId, PrefixId, Vec<u8>)>::new();
        // A reservation that is asked for is judged also when it is in place.
        let asked: BTreeSet<_> = (self.options.reservation.iter())
            .map(|check| check.address)
            .collect();
        for id in &self.addresses_in_changes()? | &asked {
            let (before, after) = (old.placed(id)?, self.placed(id)?);
            if let Some((was, _, Use::Reserved(_))) = &before
                && !matches!(&after, Some((is, _, Use::Reserved(_))) if is.ip == was.ip)
            {
                ended.insert(was.prefix);
            }
            let Some((address, mut interface, now)) = after else {
                continue;
            };
            let (ip, fixed) = (address.ip, now == Use::Fixed);
            let kept = before.is_some_and(|(before, _, was)| {
                let there = !fixed || before.interface == address.interface;
                before.ip == ip && (address.interface.is_none() || (was == now && there))
            });
            if (kept && !asked.contains(&id)) || now == Use::Dynamic {
                continue;
            }
            if let (Use::Reserved(key), Some(on)) = (&now, &interface) {
                devices.insert((on.host, address.prefix, key.clone()));
            }
            // DHCP keys a reservation by the client identifier or the DUID when there is one: a
            // row of the MAC address alone keeps the address from it.
            let by_id = |i: &Interface| match ip {
                IpAddr::V4(_) => i.client_id.is_some(),
                IpAddr::V6(_) => i.duid.is_some(),
            };
            if !fixed && let Some(i) = interface.as_mut().filter(|i| by_id(i)) {
                i.mac = None;
            }
            let row = self.lease_at(address.vrf, ip, interface.as_ref(), fixed)?;
            if fixed {
                (taken.entry(address.prefix).or_default()).push((ip, row.is_some()));
            }
            let Some(row) = row.filter(|row| row.stands) else {
                continue;
            };
            if fixed && row.named {
                refused.push(ip);
                latest = latest.max(row.until);
                continue;
            }
            let (code, why) = if row.abandoned {
                (
                    codes::WARN_ADDRESS_ABANDONED,
                    "a device answered there or declined it",
                )
            } else {
                (dhcp_codes::RESERVATION_LEASED, "another client leases it")
            };
            let message = format!("{ip} is held until {} at the latest: {why}", row.until);
            let params = [("ip", ip.to_string()), ("until", row.until.to_string())];
            self.warn(code, message, Some(id.into()), &params, false);
        }
        if !refused.is_empty() {
            return Err(leased(refused, latest));
        }
        for (host, prefix, key) in devices {
            self.check_duplicate(host, prefix, &key)?;
        }
        for prefix in ended {
            // Freeing an address is never refused, so a takeover's hold is not asked. A scope that is
            // off has no lease under way, and the takeover that prepares it expects its row.
            if let Some((scope, _)) = self.ws.get_typed(&SCOPES, &prefix, true)?
                && scope.enabled
            {
                self.ws.put_typed(&SCOPES, &prefix, &scope)?;
            }
        }
        for (prefix, taken) in taken {
            // A pool made meanwhile over a taken address makes the plan stale.
            self.ws.expect(&alloc_counter(prefix))?;
            let mut pools = self.ranges_of(prefix, false)?;
            pools.retain(|range| range.role == RangeRole::DhcpPool);
            let pooled = |ip| pools.iter().any(|pool| pool.first <= ip && ip <= pool.last);
            if taken.iter().any(|(ip, row)| *row || pooled(*ip)) {
                let (prefix, _) = self.load::<Prefix>(prefix)?;
                self.rewrite_dhcp_scope(&prefix)?;
            }
        }
        Ok(())
    }

    /// Warns of the addresses of the network that are reserved for the client `key` of the host and
    /// that it never gets: DHCP gives it the first one, by interface and address id (`tenko-dhcp`,
    /// `config/image.rs`). The old and the new address of a move lie in different networks.
    fn check_duplicate(&mut self, host: HostId, prefix: PrefixId, key: &[u8]) -> IpamResult<()> {
        if !self.ws.exists(&SCOPES, &prefix, false)? {
            return Ok(());
        }
        let mut same = Vec::new();
        for on in self.interfaces_of(host, false)? {
            for address in self.addresses_of(on.id, false)? {
                let own = identity(&on, Family::of(address.ip));
                if address.prefix == prefix
                    && reserves(address.status)
                    && own.as_deref() == Some(key)
                {
                    same.push(address);
                }
            }
        }
        let Some((first, others)) = same.split_first() else {
            return Ok(());
        };
        let name = self.load::<Host>(host)?.0.name;
        for other in others {
            let (ip, gets) = (other.ip, first.ip);
            let message = format!(
                "host {name} has {gets} and {ip} reserved in one network: DHCP gives it {gets}, and never {ip}"
            );
            let params = [
                ("ip", ip.to_string()),
                ("gets", gets.to_string()),
                ("host", name.to_string()),
            ];
            let code = dhcp_codes::RESERVATION_DUPLICATE;
            self.warn(code, message, Some(other.id.into()), &params, false);
        }
        Ok(())
    }

    /// The addresses whose use the plan can change: those it changes, and those of a host whose
    /// mode or an interface's identity it changes. One bound there meanwhile makes it stale.
    pub(super) fn addresses_in_changes(&mut self) -> IpamResult<BTreeSet<AddressId>> {
        let keys = |i: &Interface| [Family::V4, Family::V6].map(|family| identity(i, family));
        let (mut addresses, mut hosts) = (BTreeSet::new(), BTreeSet::<HostId>::new());
        for change in &self.changes {
            use IpamObject::{Host, Interface};
            if change.object.kind == ObjectKind::Address {
                addresses.insert(AddressId::from(change.object.id));
            }
            hosts.extend(match (&change.before, &change.after) {
                (Some(Host(was)), Some(Host(is))) if was.mode != is.mode => Some(is.id),
                (Some(Interface(was)), Some(Interface(is))) if keys(was) != keys(is) => {
                    Some(is.host)
                }
                _ => None,
            });
        }
        for host in hosts {
            self.expect_no_new_references(host.into())?;
            for interface in self.interfaces_of(host, false)? {
                self.expect_no_new_references(interface.id.into())?;
                addresses.extend(self.addresses_of(interface.id, false)?.iter().map(|a| a.id));
            }
        }
        Ok(addresses)
    }

    /// The live address with its interface and its use.
    fn placed(&mut self, id: AddressId) -> IpamResult<Option<(Address, Option<Interface>, Use)>> {
        let address = self.try_load::<Address>(id)?.map(|(address, _)| address);
        let Some(address) = address.filter(|address| !address.meta.is_deleted()) else {
            return Ok(None);
        };
        let interface = match address.interface {
            Some(id) => self.try_load::<Interface>(id)?.map(|(row, _)| row),
            None => None,
        };
        let mode = self.host_of_address(&address)?.map(|host| host.mode);
        let usage = Use::of(&address, interface.as_ref().zip(mode));
        Ok(Some((address, interface, usage)))
    }

    /// The lease row at the address, for the device of `interface`, now by the clock DHCP judges
    /// it by. A DHCPv4 row that is abandoned names the device that answered, if any; a DHCPv6
    /// one the client that declined, which is not the device.
    pub(super) fn lease_at(
        &mut self,
        vrf: VrfId,
        ip: IpAddr,
        interface: Option<&Interface>,
        track: bool,
    ) -> IpamResult<Option<Row>> {
        let (until, cltt, state, named, own) = match ip {
            IpAddr::V4(ip) => {
                let Some((row, _)) = self.ws.get_typed(&LEASES, &(vrf, ip), track)? else {
                    return Ok(None);
                };
                let named = row.state != BindingState::Abandoned || row.client.mac().is_some();
                let own = interface.is_some_and(|i| holds(i, &row));
                (row.ends, row.cltt, row.state, named, own)
            }
            IpAddr::V6(ip) => {
                let Some((row, _)) = self.ws.get_typed(&LEASES6, &(vrf, ip), track)? else {
                    return Ok(None);
                };
                let own = interface.is_some_and(|i| {
                    let mac = i.mac.map(MacAddr::octets);
                    i.duid.as_ref() == Some(&row.duid) || (mac.is_some() && mac == row.mac())
                });
                let named = row.state != BindingState::Abandoned;
                (row.ends, row.cltt, row.state, named, own)
            }
        };
        Ok(Some(Row {
            until,
            abandoned: state == BindingState::Abandoned,
            stands: state.holds_address()
                && until > reuse_now(self.cx.now, cltt)
                && !(named && own),
            named,
        }))
    }
}

/// `ipam.address.leased` for `refused`, whose leases end at `until` at the latest.
fn leased(mut refused: Vec<IpAddr>, until: Timestamp) -> IpamError {
    refused.sort_unstable();
    let more = refused.len().saturating_sub(NAMED);
    refused.truncate(NAMED);
    let ip = (refused.iter().map(ToString::to_string).collect::<Vec<_>>()).join(", ");
    let rest = (more > 0).then(|| format!(" and {more} more"));
    let rest = rest.unwrap_or_default();
    let detail = format!(
        "Taken by another device, until {until} at the latest: {ip}{rest}. Reserve the address, choose another one, or wait. If it is this device, enter its MAC address first (IPv6: its DUID). Last resort: release the lease. The device can go on using the address until {until}, also after a release."
    );
    let mut error = IpamError::new(codes::ADDRESS_LEASED, 409, detail)
        .titled("Another device has the address on lease")
        .param("ip", ip)
        .param("until", until)
        .field("ip", codes::ADDRESS_LEASED);
    if more > 0 {
        error = error.param("more", more);
    }
    error
}
