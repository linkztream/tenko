//! The check of a DHCP reservation over the state after the commands
//! ([`crate::reserve`], IPAM-18, IPAM-23).
//!
//! Every object the check reads is read with tracking, and the allocation counter of the
//! address's prefix is expected, so a concurrent change of another reservation in the scope
//! (a host's mode, an interface's identity, an address created, moved or rebound) makes the
//! plan stale and the service plans again. The lease row at the address is read untracked: it
//! only warns, and the `dhcp` role commits leases all the time.

use std::{collections::HashMap, net::IpAddr, ops::Bound};

use tenko_core::{
    AddressId, HostId, PrefixId,
    dhcp::{
        BindingState, ClientKey, codes as dhcp_codes,
        lease::{WINDOWS_KEY_TAG, reserved_key, windows_key},
        tables::{LEASES, SCOPES},
    },
    ipam::{Address, AssignmentMode, Host, Interface, Prefix, Status},
    serde_util::to_hex,
};
use tenko_store::KeyRange;

use super::Planner;
use crate::{
    error::{IpamError, IpamResult},
    net::{Family, bounds, u128_to_ip},
    reserve::{ReservationCheck, identity},
    tables::{ADDRESS_IPS, alloc_counter},
};

/// The client identities of each prefix a plan checked, from [`Planner::clients_of`].
pub(in crate::plan) type Clients = HashMap<PrefixId, Holders>;

/// The reserved hosts of one prefix by [`client_group`], with the address and the identity.
type Holders = HashMap<Vec<u8>, Vec<(Host, AddressId, Vec<u8>)>>;

impl Planner<'_> {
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
        let other = group.into_iter().flatten().find(|(other, at, identity)| {
            other.id != host.id
                && *at != address.id
                && (*identity == key || windows(&key) || windows(identity))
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
        // IPAM-23: another client's lease (or an abandoned row) keeps the address from the
        // reserved client, which is served from the pool until it ends. Read untracked: a lease
        // commit must not stale the plan.
        if let IpAddr::V4(ip) = address.ip
            && let Some((lease, _)) = self.ws.get_typed(&LEASES, &(address.vrf, ip), false)?
            && lease.blocks(self.cx.now)
            && (lease.state == BindingState::Abandoned || !holds(&interface, &lease.client))
        {
            self.warn(
                dhcp_codes::RESERVATION_LEASED,
                format!("{ip} is in use by another client until {}; the reserved client is served from the pool until then and moves to the address at its next renewal after that, or when its current lease ends in a scope that is not authoritative", lease.ends),
                Some(address.id.into()),
                &[("ip", ip.to_string()), ("until", lease.ends.to_string())],
                false,
            );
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
            if let Some(key) = identity(&interface, family) {
                (out.entry(client_group(&key, family)).or_default()).push((owner, address.id, key));
            }
        }
        Ok(out)
    }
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

/// Whether the lease's client is the interface's as the engine keys the reservation: by its
/// client identifier when the interface has one, else by its MAC address, else by Windows'
/// key equal to the client's.
fn holds(interface: &Interface, client: &ClientKey) -> bool {
    match (&interface.client_id, interface.mac, &interface.windows_key) {
        (Some(id), ..) => client.client_id.as_ref() == Some(id),
        (None, Some(mac), _) => client.mac() == Some(mac.octets()),
        (None, None, Some(key)) => windows_key(&client.identity()) == Some(key.0.as_slice()),
        (None, None, None) => false,
    }
}

/// The statuses of an address that make a reservation.
fn reserves(status: Status) -> bool {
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
