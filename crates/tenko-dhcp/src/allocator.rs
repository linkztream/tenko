//! Address allocation (plan sections 2.3 and 2.12): which address a client gets.
//!
//! The order is fixed by the plan: the client's reservation wins while no other client's lease
//! or offer holds it ([`Request::free_reservation`], where a reservation by MAC counts every
//! identity form of its hardware address as the client); then its unexpired lease, by its
//! identity or as the client of a takeover's adopted row by Windows' key
//! ([`Request::own_lease`]); then the address it asks for (option 50 or `ciaddr`) when that
//! one is free; then a free address of a pool. An address is free when it lies in a pool of
//! the scope, is not excluded, is not reserved for another client, no committed lease of
//! another client blocks it, no unexpired offer holds it for another client ([`OfferHold`])
//! and this node owns it ([`PoolOwnership`]). Every lease time comes from [`grant_time`].
//!
//! [`ReferenceAllocator`] walks the pools in address order and is the oracle; WP7.3's
//! allocator walks them in a hashed order (so two nodes in Phase 5 do not collide on the
//! lowest free address) and must agree with it on every rule above. Neither allocates.

use std::net::Ipv4Addr;

use tenko_core::{
    PrefixId, Timestamp,
    dhcp::{
        LeaseTimes,
        lease::{MAX_IDENTITY, reserved_key, windows_key},
    },
};

use crate::{
    image::{ConfigImage, PoolImage, ReservationImage, ScopeImage},
    lease::{LeaseTable, LeaseView, batch::reuse_now},
};

// WP8.4: the class and policy restrictions on which addresses a client may get.
/// Which addresses a client may be given beyond the rules of the module comment: the
/// classes a scope or a pool admits and the address ranges of policies (plan section 2.4,
/// [`crate::class`]). Reservations are not subject to it.
pub trait Admission {
    /// Whether `addr` of `scope` may go to the client.
    fn admits(&self, scope: &ScopeImage, addr: Ipv4Addr) -> bool;

    /// Whether `pool` may give the client any address; a pool it refuses is not walked.
    fn admits_pool(&self, scope: &ScopeImage, pool: &PoolImage) -> bool {
        let _ = (scope, pool);
        true
    }
}

/// No restriction: every address the other rules allow.
#[derive(Debug, Clone, Copy, Default)]
pub struct AdmitAll;

impl Admission for AdmitAll {
    fn admits(&self, _scope: &ScopeImage, _addr: Ipv4Addr) -> bool {
        true
    }
}

impl Admission for crate::class::Decision<'_> {
    fn admits(&self, scope: &ScopeImage, addr: Ipv4Addr) -> bool {
        crate::class::Decision::admits(self, scope, addr)
    }

    fn admits_pool(&self, scope: &ScopeImage, pool: &PoolImage) -> bool {
        crate::class::Decision::admits_pool(self, scope, pool)
    }
}

/// Which addresses this node may hand out (plan section 2.12). On one node every address
/// is the node's ([`SingleNode`]); in Phase 5 the RFC 3074 bucket of the client in load
/// balance, or the backup share in hot standby, answers.
pub trait PoolOwnership: Send + Sync {
    /// Whether this node may offer `addr` of `scope` to the client of `identity`.
    fn owns(&self, scope: PrefixId, addr: Ipv4Addr, identity: &[u8]) -> bool;
}

/// One node: every address is its own.
#[derive(Debug, Clone, Copy, Default)]
pub struct SingleNode;

impl PoolOwnership for SingleNode {
    fn owns(&self, _scope: PrefixId, _addr: Ipv4Addr, _identity: &[u8]) -> bool {
        true
    }
}

/// What the failover partner acknowledged, for [`grant_time`] (Phase 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartnerLimit {
    /// Seconds from now until the end the partner acknowledged for the binding (zero for a
    /// new binding).
    pub acknowledged_secs: u32,
    /// The maximum client lead time.
    pub mclt_secs: u32,
}

/// The lease time to grant (plan section 2.12): the scope's rule for the requested time,
/// and with a failover partner at most the acknowledged end plus the MCLT. On one node
/// `partner` is `None`.
pub fn grant_time(
    times: &LeaseTimes,
    requested: Option<u32>,
    partner: Option<PartnerLimit>,
) -> u32 {
    let granted = times.grant(requested);
    match partner {
        Some(limit) => granted.min(limit.acknowledged_secs.saturating_add(limit.mclt_secs)),
        None => granted,
    }
}

/// Offers held in memory for their lifetime (plan section 2.1): a DISCOVER writes nothing,
/// so the allocator asks the hold whether another client was offered an address.
pub trait OfferHold {
    /// Whether an unexpired offer holds `addr` of `scope` for a client other than
    /// `identity`.
    fn held_for_other(
        &self,
        scope: PrefixId,
        addr: Ipv4Addr,
        identity: &[u8],
        now: Timestamp,
    ) -> bool;
}

/// No offers held.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoOffers;

impl OfferHold for NoOffers {
    fn held_for_other(&self, _: PrefixId, _: Ipv4Addr, _: &[u8], _: Timestamp) -> bool {
        false
    }
}

/// What the allocator reads for one request.
pub struct Request<'a> {
    /// The image.
    pub image: &'a ConfigImage,
    /// The selected scope.
    pub scope: &'a ScopeImage,
    /// The client identity (`ClientKey::identity`).
    pub identity: &'a [u8],
    // WP8.4: the hardware identity for MAC-keyed reservations, and the admission.
    /// The client's hardware identity (`0`, `htype`, `chaddr`), which a reservation keyed by
    /// MAC holds; equal to `identity` for a client without option 61.
    pub hardware: &'a [u8],
    /// The class and policy restrictions ([`AdmitAll`] for none).
    pub admission: &'a dyn Admission,
    /// The address the client asks for.
    pub requested: Option<Ipv4Addr>,
    /// The leases.
    pub leases: &'a dyn LeaseTable,
    /// The offers held.
    pub offers: &'a dyn OfferHold,
    /// The ownership rule.
    pub ownership: &'a dyn PoolOwnership,
    /// Now.
    pub now: Timestamp,
}

impl<'a> Request<'a> {
    /// Whether `addr` may be given to this client: the rules of the module comment.
    pub fn is_free(&self, scope: &ScopeImage, addr: Ipv4Addr) -> bool {
        if !scope.is_dynamic(addr) {
            return false;
        }
        // WP8.4: reserved for another client; the client's own reservation is found by
        // identity or by hardware address.
        if let Some(reservation) = self.image.reserved_at(scope.prefix, addr)
            && !self.is_own(reservation)
        {
            return false;
        }
        !self.taken(scope, addr, None)
            && self.ownership.owns(scope.prefix, addr, self.identity)
            // WP8.4: the classes and the policy ranges.
            && self.admission.admits(scope, addr)
    }

    // WP8.4: reservations by identity or by hardware address.
    /// The client's reservation in the scope or its siblings
    /// ([`ConfigImage::client_reservation`]).
    pub fn reservation(&self) -> Option<&'a ReservationImage> {
        self.image
            .client_reservation(self.scope, self.identity, self.hardware)
    }

    /// The client's reservation while no other client's lease (or abandoned row) or offer
    /// holds its address, as the DHCPv6 allocator takes it; until then the client is served
    /// from the pools like a dynamic one (IPAM-23). For a reservation by MAC, a row or offer
    /// of the same hardware address is the client's whatever its option 61 (RFC 4361 section
    /// 6.3); for one by Windows' key, a row or offer of that key in any form; at every other
    /// address the identity alone decides (RFC 2131 section 4.2).
    pub fn free_reservation(&self) -> Option<&'a ReservationImage> {
        let reservation = self.reservation()?;
        let home = self
            .image
            .siblings(self.scope)
            .find(|s| s.prefix == reservation.scope)?;
        let held = (reservation.by_mac(self.hardware) || reservation.windows_key().is_some())
            .then_some(reservation);
        (!self.taken(home, reservation.addr, held)).then_some(reservation)
    }

    /// Whether another client's blocking lease (or an abandoned row) or unexpired offer holds
    /// `addr` of `scope`. With `held` (the client's reservation by MAC or by Windows' key, at
    /// its address) a row of that hardware address, or of that key, is the client's whatever
    /// its identity form, and the offer is held under the reservation's identity.
    fn taken(&self, scope: &ScopeImage, addr: Ipv4Addr, held: Option<&ReservationImage>) -> bool {
        let row = self.leases.get(scope.vrf, addr);
        let blocks = |lease: &LeaseView<'_>| lease.blocks(reuse_now(self.now, lease.cltt));
        // WP14.2: the client's own row is never taken by an offer: another form of an adopted
        // row's key may hold an offer of it.
        if row
            .as_ref()
            .is_some_and(|lease| blocks(lease) && self.is_client(lease))
        {
            return false;
        }
        row.is_some_and(|lease| blocks(&lease) && !held.is_some_and(|own| holds(own, &lease)))
            || self.offers.held_for_other(
                scope.prefix,
                addr,
                held.map_or(self.identity, |own| own.identity.as_slice()),
                self.now,
            )
    }

    // WP14.2: a takeover's adopted rows ([`tenko_core::dhcp::lease::windows_key`]).
    /// The client's row in `scope`: its bound row by its identity, else the adopted row of
    /// its Windows key, also one that ended but was not yet expired by the expiry round, so
    /// that the client gets that address and its names back.
    pub fn own_lease(&self, scope: &ScopeImage) -> Option<LeaseView<'a>> {
        let bound = |lease: &LeaseView<'_>| lease.is_bound(reuse_now(self.now, lease.cltt));
        self.leases
            .by_client(scope.prefix, self.identity)
            .filter(bound)
            .or_else(|| self.adopted_row(scope.prefix, self.requested))
    }

    /// The adopted row of `scope` of the client's Windows key, bound or not
    /// ([`LeaseTable::adopted_row`]); of several, the one at `at` when given.
    fn adopted_row(&self, scope: PrefixId, at: Option<Ipv4Addr>) -> Option<LeaseView<'a>> {
        let key = windows_key(self.identity)?;
        self.leases.adopted_row(scope, key, at, self.now)
    }

    /// The bound adopted row of `scope` whose client this is by Windows' key: the row the
    /// client holds; of several, the one at `at` when given, else the latest.
    pub fn adopted_holding(&self, scope: PrefixId, at: Option<Ipv4Addr>) -> Option<LeaseView<'a>> {
        self.adopted_row(scope, at)
            .filter(|row| row.is_bound(reuse_now(self.now, row.cltt)))
    }

    /// Whether the client is `lease`'s: by its identity, or as the client of the adopted row
    /// [`Request::adopted_holding`] picks at its address.
    pub fn is_client(&self, lease: &LeaseView<'_>) -> bool {
        if is_client(lease, self.identity) {
            return true;
        }
        // Only a row stored under the client's key can be its adopted row: a pool scan looks
        // the row up for that one alone.
        windows_key(self.identity).is_some_and(|key| lease.client.adopted_key() == Some(key))
            && self
                .adopted_holding(lease.scope, Some(lease.addr))
                .is_some_and(|row| (row.vrf, row.addr) == (lease.vrf, lease.addr))
    }

    /// Whether `reservation` is the client's own: its identity, or the reservation
    /// [`Request::reservation`] picks (by hardware identity or Windows' key). The key tests
    /// come first so that a pool walk past other clients' reservations does no lookup.
    fn is_own(&self, reservation: &ReservationImage) -> bool {
        reservation.identity == self.identity
            || ((reservation.identity == self.hardware
                || reservation
                    .windows_key()
                    .is_some_and(|key| windows_key(self.identity) == Some(key)))
                && self
                    .reservation()
                    .is_some_and(|own| std::ptr::eq(own, reservation)))
    }
}

/// Whether `lease` is held by the client of `reservation`, a reservation by MAC (the same
/// hardware address) or by Windows' key (the same key), whatever its identity form.
fn holds(reservation: &ReservationImage, lease: &LeaseView<'_>) -> bool {
    if let Some(key) = reservation.windows_key() {
        let mut identity = [0u8; MAX_IDENTITY];
        let len = lease.client.identity(&mut identity);
        return reserved_key(&identity[..len]) == Some(key);
    }
    matches!(reservation.identity.as_slice(), [_, htype, chaddr @ ..]
        if *htype == lease.client.htype() && chaddr == lease.client.chaddr())
}

fn is_client(lease: &LeaseView<'_>, identity: &[u8]) -> bool {
    lease.client.is(identity)
}

/// Why the allocator chose an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// The client's reservation.
    Reservation(Ipv4Addr),
    /// The client's unexpired lease.
    Lease(Ipv4Addr),
    /// The address the client asked for.
    Requested(Ipv4Addr),
    /// A free pool address.
    Pool(Ipv4Addr),
}

impl Choice {
    /// The address.
    pub fn addr(self) -> Ipv4Addr {
        match self {
            Self::Reservation(addr)
            | Self::Lease(addr)
            | Self::Requested(addr)
            | Self::Pool(addr) => addr,
        }
    }
}

/// Picks an address for a request.
pub trait Allocator {
    /// The address for the request and why; `None` when the scope and its siblings have
    /// no free address (the request is dropped and counted).
    fn pick(&self, request: &Request<'_>) -> Option<Choice>;
}

/// The reference allocator: the plan's order, pools walked in address order.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReferenceAllocator;

impl Allocator for ReferenceAllocator {
    fn pick(&self, request: &Request<'_>) -> Option<Choice> {
        let image = request.image;
        // WP8.4: by client identity, then by hardware address.
        if let Some(reservation) = request.free_reservation() {
            return Some(Choice::Reservation(reservation.addr));
        }
        for scope in image.siblings(request.scope) {
            if let Some(lease) = request.own_lease(scope)
                && request.is_free(scope, lease.addr)
            {
                return Some(Choice::Lease(lease.addr));
            }
        }
        if let Some(asked) = request.requested {
            for scope in image.siblings(request.scope) {
                if scope.network.contains(&asked) && request.is_free(scope, asked) {
                    return Some(Choice::Requested(asked));
                }
            }
        }
        for scope in image.siblings(request.scope) {
            // WP8.4: the pools the client's classes and policies keep it out of.
            for pool in scope
                .pools
                .iter()
                .filter(|pool| request.admission.admits_pool(scope, pool))
            {
                let (first, last) = (u32::from(pool.first), u32::from(pool.last));
                for raw in first..=last {
                    let addr = Ipv4Addr::from(raw);
                    if request.is_free(scope, addr) {
                        return Some(Choice::Pool(addr));
                    }
                }
            }
        }
        None
    }
}
