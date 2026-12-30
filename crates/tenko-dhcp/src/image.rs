//! The configuration image (plan sections 2.2 to 2.4): what the DORA path reads instead of
//! the store.
//!
//! A [`ConfigImage`] is immutable once built and swapped whole on a change. It holds the
//! enabled DHCPv4 scopes with their pools, exclusions and effective options precompiled
//! (server, shared network and scope merged per code), the reservations derived from IPAM
//! by client identity and by address, the MAC filters, and the classes and policies for the
//! matcher of WP8.4. Every lookup the DORA path makes ([`ConfigImage::select`],
//! [`ConfigImage::reservation`], [`ConfigImage::reserved_at`],
//! [`ScopeImage::is_excluded`], [`ConfigImage::verdict`]) reads the image without
//! allocating.
//!
//! The image is put together with [`ImageBuilder`]. Building it from the rows of a
//! [`DhcpData`](crate::feed::DhcpData) (scopes, IPAM ranges, the addresses of hosts that
//! are not `dynamic`, reserved hosts, option sets) is WP7.4's, which proves its build
//! against a reference over random configurations; WP7.0 fixes the shape the engine (WP7.3)
//! and the allocator read.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};

// WP8.4: the compiled classes and policies.
use crate::class::Matcher;

use ipnet::{IpNet, Ipv4Net};
use tenko_core::{
    HostId, InterfaceId, PrefixId, RangeId, Revision, Timestamp, VrfId,
    dhcp::{
        Class, ClassId, DdnsPolicy, Filter, FilterVerdict, LeaseTimes, OptionDef, OptionValue,
        Policy, SharedNetworkId, filter_verdict,
        lease::{MAX_IDENTITY, WINDOWS_KEY_TAG, reserved_key, windows_key},
    },
};

/// One pool of a scope: an IPAM range of role `dhcp_pool`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolImage {
    /// The range.
    pub range: RangeId,
    /// The first address.
    pub first: Ipv4Addr,
    /// The last address.
    pub last: Ipv4Addr,
    /// The lease times: the pool settings', else the range's `lease_secs`, else the
    /// scope's.
    pub lease: LeaseTimes,
    /// The classes the pool admits; empty: every client the scope admits.
    pub classes: Vec<ClassId>,
    /// The pool's own options (level `pool`), merged over the scope's by the engine.
    pub options: Vec<OptionValue>,
}

impl PoolImage {
    /// Whether `addr` lies in the pool.
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        self.first <= addr && addr <= self.last
    }

    /// The number of addresses.
    pub fn size(&self) -> u64 {
        u64::from(u32::from(self.last)) - u64::from(u32::from(self.first)) + 1
    }
}

// WP14.2 T4w: what the DDNS worker needs of a disabled scope; the role never serves it.
/// The DDNS part of a disabled scope, and where it lies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisabledScope {
    /// The scope's stored DDNS settings.
    pub ddns: DdnsPolicy,
    /// Its domain option as the scope would serve it, merged over the server's and its
    /// shared network's levels: option 15 of a DHCPv4 scope, option 24 of a DHCPv6 one.
    pub domain: Option<OptionValue>,
    /// The network.
    pub network: IpNet,
    /// The shared network: an address of the scope is on the link of its enabled siblings.
    pub shared_network: Option<SharedNetworkId>,
    /// DHCPv6: the relay Interface-Id that would select the scope, as octets.
    pub interface_id: Option<Vec<u8>>,
}

/// One enabled DHCPv4 scope, precompiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeImage {
    /// The prefix.
    pub prefix: PrefixId,
    // WP14.2 T4d-a: the lease fence.
    /// The revision of the scope's row (`dhcp.scopes`) this image was built from: a lease
    /// commit decided on it expects that row unchanged.
    pub revision: Revision,
    /// The prefix's VRF.
    pub vrf: VrfId,
    /// The network.
    pub network: Ipv4Net,
    /// Authoritative (NAK for addresses of other networks).
    pub authoritative: bool,
    /// Only allowed clients are served.
    pub restricted: bool,
    /// The server identifier; none: the listener's address.
    pub server_id: Option<Ipv4Addr>,
    /// The scope's lease times (the server's when it sets none).
    pub lease: LeaseTimes,
    /// The shared network.
    pub shared_network: Option<SharedNetworkId>,
    /// The pools, by first address.
    pub pools: Vec<PoolImage>,
    /// The excluded ranges, sorted and merged: explicit exclusions, the prefix's `reserved`
    /// and `infrastructure` ranges, and the addresses of hosts that are not `dynamic`.
    pub excluded: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// The effective options of the scope: server, shared network and scope merged.
    pub options: Vec<OptionValue>,
    /// The classes the scope admits; empty: every client.
    pub classes: Vec<ClassId>,
    /// DDNS.
    pub ddns: DdnsPolicy,
}

impl ScopeImage {
    /// Whether `addr` is excluded from allocation (the network and broadcast addresses
    /// always are).
    pub fn is_excluded(&self, addr: Ipv4Addr) -> bool {
        if addr == self.network.network() || addr == self.network.broadcast() {
            return true;
        }
        let at = self.excluded.partition_point(|(first, _)| *first <= addr);
        at > 0 && self.excluded[at - 1].1 >= addr
    }

    /// The pool `addr` lies in.
    pub fn pool_of(&self, addr: Ipv4Addr) -> Option<&PoolImage> {
        self.pools.iter().find(|pool| pool.contains(addr))
    }

    /// Whether `addr` may be leased dynamically: inside a pool and not excluded.
    pub fn is_dynamic(&self, addr: Ipv4Addr) -> bool {
        self.pool_of(addr).is_some() && !self.is_excluded(addr)
    }

    /// The first option of `code` in the `dhcp4` space.
    pub fn option(&self, code: u8) -> Option<&OptionValue> {
        self.options
            .iter()
            .find(|value| value.space.is_dhcp4() && value.code == u16::from(code))
    }
}

/// A reservation derived from IPAM (plan section 2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationImage {
    /// The scope.
    pub scope: PrefixId,
    /// The address.
    pub addr: Ipv4Addr,
    /// The host.
    pub host: HostId,
    /// The interface.
    pub interface: InterfaceId,
    /// The client identity (`ClientKey::identity`).
    pub identity: Vec<u8>,
    /// The reservation's options (the interface's option set).
    pub options: Vec<OptionValue>,
}

impl ReservationImage {
    /// Whether the reservation is keyed by the MAC address of `hardware` (`0`, `htype`,
    /// `chaddr`, not all zeros): then it holds every identity form of that hardware address,
    /// its leases and offers included (RFC 4361 section 6.3).
    pub fn by_mac(&self, hardware: &[u8]) -> bool {
        self.identity == hardware && hardware.iter().skip(2).any(|&octet| octet != 0)
    }

    // WP14.2: a reservation imported from Windows keeps Windows' key S.
    /// Windows' key S when the reservation is keyed by it (`tenko_ipam::reserve::identity`):
    /// then it holds every client whose key is S, its leases and offers included.
    pub fn windows_key(&self) -> Option<&[u8]> {
        (self.identity.first() == Some(&WINDOWS_KEY_TAG))
            .then(|| reserved_key(&self.identity))
            .flatten()
    }
}

/// Why a scope was selected for a request (logged at debug level, risk R60).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// The link selection sub-option of option 82 (RFC 3527).
    LinkSelection,
    /// Option 118 (RFC 3011).
    SubnetSelection,
    /// The relay's `giaddr`.
    Giaddr,
    /// The address of the interface the request arrived on.
    Interface,
}

/// The configuration image of the `dhcp` role.
#[derive(Debug, Clone, Default)]
pub struct ConfigImage {
    revision: Revision,
    scopes: Vec<ScopeImage>,
    reservations: Vec<ReservationImage>,
    /// Scope index, then identity, to the reservation's index.
    by_identity: BTreeMap<PrefixId, BTreeMap<Vec<u8>, usize>>,
    /// Address to the reservation's index (one VRF per scope, so the scope qualifies it).
    by_addr: BTreeMap<(PrefixId, Ipv4Addr), usize>,
    /// Whether a reservation is keyed by Windows' key: else the lookups skip that probe.
    has_windows: bool,
    filters: Vec<Filter>,
    classes: Vec<Class>,
    policies: Vec<Policy>,
    // WP8.4: the classes and policies compiled for the DORA path.
    matcher: Matcher,
    // WP9.1: the DHCPv6 scopes and reservations.
    v6: crate::v6::image::Image6,
    // ADR 0027: the clients of move jobs.
    moving: crate::moving::Moving,
    /// The trusted relays (`dhcp.settings.trusted_relays`).
    relays: crate::relay::RelayTrust,
    /// The limits as stored (`dhcp.settings.limits`); the profile fills the unset ones.
    limits: tenko_core::dhcp::DhcpLimits,
    // WP14.2 T4w: kept apart from `scopes`, so a disabled scope is never served.
    /// The DDNS part of each disabled scope of a live network, both families.
    disabled: BTreeMap<PrefixId, DisabledScope>,
    /// When a request of each scope's network last reached the node.
    heard: crate::heard::Heard,
}

impl ConfigImage {
    /// The store revision the image was built from.
    pub fn revision(&self) -> Revision {
        self.revision
    }

    /// The scopes, sorted by network.
    pub fn scopes(&self) -> &[ScopeImage] {
        &self.scopes
    }

    /// The scope with this prefix.
    pub fn scope(&self, prefix: PrefixId) -> Option<&ScopeImage> {
        self.scopes.iter().find(|scope| scope.prefix == prefix)
    }

    /// The DDNS part of the disabled scope with this prefix: its leases keep the names
    /// they hold, as long as its settings still want them, until they end, and get none.
    pub fn disabled(&self, prefix: PrefixId) -> Option<&DisabledScope> {
        self.disabled.get(&prefix)
    }

    /// Whether `addr` lies in a disabled scope of `scope`'s shared network: then it is on
    /// `scope`'s link, and the server has no record of it (RFC 2131 section 4.3.2).
    pub fn disabled_holds(&self, scope: &ScopeImage, addr: Ipv4Addr) -> bool {
        scope.shared_network.is_some_and(|shared| {
            self.disabled.values().any(|disabled| {
                disabled.shared_network == Some(shared)
                    && disabled.network.contains(&IpAddr::V4(addr))
            })
        })
    }

    /// The disabled scopes, both families.
    pub fn disabled_scopes(&self) -> impl Iterator<Item = (PrefixId, &DisabledScope)> {
        self.disabled.iter().map(|(prefix, scope)| (*prefix, scope))
    }

    /// The one disabled scope whose network holds `addr`; none when several do (networks of
    /// more than one VRF, which the address does not tell apart).
    pub fn disabled_at(&self, addr: IpAddr) -> Option<(PrefixId, &DisabledScope)> {
        let mut holders = self
            .disabled_scopes()
            .filter(|(_, scope)| scope.network.contains(&addr));
        holders.next().filter(|_| holders.next().is_none())
    }

    /// Every scope and its network, enabled or not, both families.
    pub fn networks(&self) -> impl Iterator<Item = (PrefixId, IpNet)> {
        let v4 = self.scopes.iter();
        let v6 = self.v6.scopes().iter();
        v4.map(|scope| (scope.prefix, scope.network.into()))
            .chain(v6.map(|scope| (scope.prefix, scope.network.into())))
            .chain(
                self.disabled_scopes()
                    .map(|(prefix, scope)| (prefix, scope.network)),
            )
    }

    /// The scope whose network holds `addr`: the selection by link selection, option 118,
    /// `giaddr` or the receiving interface's address (plan section 2.5). The most specific
    /// network wins when networks nest.
    pub fn select(&self, addr: Ipv4Addr) -> Option<&ScopeImage> {
        self.scopes
            .iter()
            .filter(|scope| scope.network.contains(&addr))
            .max_by_key(|scope| scope.network.prefix_len())
    }

    /// The scopes of the same shared network as `scope`, `scope` first; just `scope` when
    /// it belongs to none.
    pub fn siblings<'a>(&'a self, scope: &'a ScopeImage) -> impl Iterator<Item = &'a ScopeImage> {
        std::iter::once(scope).chain(self.scopes.iter().filter(move |other| {
            other.prefix != scope.prefix
                && scope.shared_network.is_some()
                && other.shared_network == scope.shared_network
        }))
    }

    /// The reservation of a client identity in a scope.
    pub fn reservation(&self, scope: PrefixId, identity: &[u8]) -> Option<&ReservationImage> {
        let index = *self.by_identity.get(&scope)?.get(identity)?;
        self.reservations.get(index)
    }

    /// The reservation that holds an address of a scope.
    pub fn reserved_at(&self, scope: PrefixId, addr: Ipv4Addr) -> Option<&ReservationImage> {
        let index = *self.by_addr.get(&(scope, addr))?;
        self.reservations.get(index)
    }

    /// The filters' verdict on a hardware address (DHCP-08).
    pub fn verdict(&self, mac: &[u8; 6]) -> FilterVerdict {
        filter_verdict(&self.filters, mac)
    }

    /// The classes.
    pub fn classes(&self) -> &[Class] {
        &self.classes
    }

    /// The policies, by scope and order (server-level ones last).
    pub fn policies(&self) -> &[Policy] {
        &self.policies
    }

    /// The reservations.
    pub fn reservations(&self) -> &[ReservationImage] {
        &self.reservations
    }

    // WP8.4: the reservation of a client by its identity or its hardware address, and the
    // compiled matcher. WP14.2: and by Windows' key.
    /// The reservation of a client in a scope, the one home of the lookup order: by its
    /// client identity first (option 61 when it sent one), then by Windows' key
    /// ([`ReservationImage::windows_key`]), then by its hardware identity (`0`, `htype`,
    /// `chaddr`). So a reservation keyed by a client identifier holds only for that
    /// identifier and wins over every other; a reservation imported from Windows holds for a
    /// client whose option 61 without its type octet is its key, whatever the type octet, and
    /// wins over a MAC-keyed one, since that is a match by identifier as on Windows; and a
    /// reservation keyed by MAC holds for a client whose `chaddr` it names whether or not that
    /// client sends option 61 (Windows sends one of type 1). A client without option 61 has
    /// the hardware identity as its identity (`hardware` equals `identity`), so it has no
    /// exact step: Windows' key, its `chaddr`, comes before its MAC-keyed reservation, and the
    /// machine gets one address with and without option 61, as on Windows.
    pub fn reservation_of(
        &self,
        scope: PrefixId,
        identity: &[u8],
        hardware: &[u8],
    ) -> Option<&ReservationImage> {
        (hardware != identity)
            .then(|| self.reservation(scope, identity))
            .flatten()
            .or_else(|| self.by_windows_key(std::iter::once(scope), identity))
            .or_else(|| self.reservation(scope, hardware))
    }

    /// The reservation of a client in `scope` and its shared network's siblings, in the
    /// order of [`ConfigImage::reservation_of`], each step over every sibling first: so a
    /// reservation by client identity in a sibling wins over one by Windows' key in `scope`,
    /// and one by Windows' key anywhere over one by hardware identity.
    pub fn client_reservation<'a>(
        &'a self,
        scope: &'a ScopeImage,
        identity: &[u8],
        hardware: &[u8],
    ) -> Option<&'a ReservationImage> {
        let find = |key: &[u8]| {
            self.siblings(scope)
                .find_map(|sibling| self.reservation(sibling.prefix, key))
        };
        (hardware != identity)
            .then(|| find(identity))
            .flatten()
            .or_else(|| {
                self.by_windows_key(self.siblings(scope).map(|sibling| sibling.prefix), identity)
            })
            .or_else(|| find(hardware))
    }

    /// The first reservation of `scopes` keyed by Windows' key of `identity`: the key is
    /// copied behind its tag into a buffer on the stack, so the lookup does not allocate.
    fn by_windows_key(
        &self,
        mut scopes: impl Iterator<Item = PrefixId>,
        identity: &[u8],
    ) -> Option<&ReservationImage> {
        if !self.has_windows {
            return None;
        }
        // A client identity holds at most `MAX_IDENTITY` octets and its key two fewer, so
        // the tagged key fits; a longer one is no client's.
        let key = windows_key(identity).filter(|key| key.len() < MAX_IDENTITY)?;
        let mut probe = [0u8; MAX_IDENTITY];
        probe[0] = WINDOWS_KEY_TAG;
        probe[1..=key.len()].copy_from_slice(key);
        scopes.find_map(|scope| self.reservation(scope, &probe[..=key.len()]))
    }

    /// The compiled classes and policies.
    pub fn matcher(&self) -> &Matcher {
        &self.matcher
    }

    // WP9.1: the DHCPv6 part.
    /// The DHCPv6 scopes and reservations.
    pub fn v6(&self) -> &crate::v6::image::Image6 {
        &self.v6
    }

    // ADR 0027: the clients of move jobs.
    /// The clients move jobs are moving: their short leases and their activity.
    pub fn moving(&self) -> &crate::moving::Moving {
        &self.moving
    }

    /// The trusted relays.
    pub fn relay_trust(&self) -> &crate::relay::RelayTrust {
        &self.relays
    }

    /// The limits as stored.
    pub fn limits(&self) -> &tenko_core::dhcp::DhcpLimits {
        &self.limits
    }

    /// Takes the activity of the moving clients it keeps from `previous`, the image it
    /// replaces; the server calls it before it installs the image.
    pub fn adopt_activity(&mut self, previous: &ConfigImage) {
        self.moving.adopt(&previous.moving);
    }

    /// Gives every scope the cell that says when its network was last heard: the one of
    /// `previous`, the image it replaces, for the same scope and network, else a new one
    /// since `now`; the server calls it when it takes the image.
    pub fn adopt_heard(&mut self, previous: Option<&ConfigImage>, now: Timestamp) {
        let previous = previous.map(|image| &image.heard);
        self.heard = crate::heard::Heard::of(self.networks(), previous, now);
    }

    /// When a request of each scope's network last reached the node.
    pub fn heard(&self) -> &crate::heard::Heard {
        &self.heard
    }
}

/// Puts a [`ConfigImage`] together.
#[derive(Debug, Default)]
pub struct ImageBuilder {
    image: ConfigImage,
    // WP8.4: the policies' option sets, compiled with them.
    policy_options: BTreeMap<tenko_core::dhcp::PolicyId, Vec<OptionValue>>,
    vendors: crate::class::vendor::Vendors,
    stages: BTreeMap<PrefixId, crate::class::vendor::StageLevels>,
}

impl ImageBuilder {
    /// A builder for the image of `revision`.
    pub fn new(revision: Revision) -> Self {
        Self {
            image: ConfigImage {
                revision,
                ..ConfigImage::default()
            },
            policy_options: BTreeMap::new(),
            vendors: crate::class::vendor::Vendors::default(),
            stages: BTreeMap::new(),
        }
    }

    /// Adds a scope; its pools are sorted and its exclusions sorted and merged.
    pub fn scope(&mut self, mut scope: ScopeImage) -> &mut Self {
        scope.pools.sort_by_key(|pool| pool.first);
        scope.excluded.sort_unstable();
        let mut merged: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::with_capacity(scope.excluded.len());
        for (first, last) in scope.excluded.drain(..) {
            match merged.last_mut() {
                Some(previous)
                    if u64::from(u32::from(first)) <= u64::from(u32::from(previous.1)) + 1 =>
                {
                    previous.1 = previous.1.max(last);
                }
                _ => merged.push((first, last)),
            }
        }
        scope.excluded = merged;
        self.image.scopes.push(scope);
        self.image
            .scopes
            .sort_by_key(|scope| (scope.network.network(), scope.network.prefix_len()));
        self
    }

    /// Records the DDNS part of a disabled scope.
    pub fn disabled(&mut self, prefix: PrefixId, scope: DisabledScope) -> &mut Self {
        self.image.disabled.insert(prefix, scope);
        self
    }

    /// Adds a reservation; a second one for the same identity or address in a scope is
    /// dropped and returned (the image keeps the first; IPAM-23 reports the conflict).
    pub fn reservation(&mut self, reservation: ReservationImage) -> Option<ReservationImage> {
        let identities = self.image.by_identity.entry(reservation.scope).or_default();
        if identities.contains_key(&reservation.identity)
            || self
                .image
                .by_addr
                .contains_key(&(reservation.scope, reservation.addr))
        {
            return Some(reservation);
        }
        let index = self.image.reservations.len();
        self.image.has_windows |= reservation.windows_key().is_some();
        identities.insert(reservation.identity.clone(), index);
        self.image
            .by_addr
            .insert((reservation.scope, reservation.addr), index);
        self.image.reservations.push(reservation);
        None
    }

    // WP9.1: the DHCPv6 part, put together by its own methods.
    /// The DHCPv6 part, to add scopes and reservations to.
    pub fn v6(&mut self) -> &mut crate::v6::image::Image6 {
        &mut self.image.v6
    }

    // ADR 0027: the clients of move jobs.
    /// Sets the clients move jobs are moving.
    pub fn moving<'a>(
        &mut self,
        rows: impl IntoIterator<Item = &'a tenko_core::dhcp::MovingClient>,
    ) -> &mut Self {
        self.image.moving = crate::moving::Moving::of(rows);
        self
    }

    /// Sets the filters.
    pub fn filters(&mut self, filters: Vec<Filter>) -> &mut Self {
        self.image.filters = filters;
        self
    }

    /// Sets the classes.
    pub fn classes(&mut self, classes: Vec<Class>) -> &mut Self {
        self.image.classes = classes;
        self
    }

    /// Sets the policies; they are sorted by scope (scope policies first) and order.
    pub fn policies(&mut self, mut policies: Vec<Policy>) -> &mut Self {
        policies.sort_by_key(|policy| (policy.scope.is_none(), policy.scope, policy.order));
        self.image.policies = policies;
        self
    }

    // WP8.4: a policy's option set, and the matcher compiled at the build.
    /// Sets the option set of a policy (its options when it matches).
    pub fn policy_options(
        &mut self,
        policy: tenko_core::dhcp::PolicyId,
        values: Vec<OptionValue>,
    ) -> &mut Self {
        self.policy_options.insert(policy, values);
        self
    }

    /// Sets the custom option definitions: those of a vendor space with a vendor class say
    /// which clients get the space's values in option 43.
    pub fn option_defs<'a>(&mut self, defs: impl IntoIterator<Item = &'a OptionDef>) -> &mut Self {
        self.vendors = crate::class::vendor::Vendors::compile(defs);
        self
    }

    /// Records the levels a scope's options were merged from (the server's, its shared
    /// network's, its own), where a raw option 43 and a vendor value meet in them: the
    /// more specific level wins between them ([`crate::class::vendor`]).
    pub fn scope_option_levels(
        &mut self,
        prefix: PrefixId,
        levels: [&[OptionValue]; 3],
    ) -> &mut Self {
        if let Some(stage) = crate::class::vendor::stage_levels(levels) {
            self.stages.insert(prefix, stage);
        }
        self
    }

    /// Sets the trusted relays.
    pub fn relays(&mut self, trust: crate::relay::RelayTrust) -> &mut Self {
        self.image.relays = trust;
        self
    }

    /// Sets the stored limits.
    pub fn limits(&mut self, limits: tenko_core::dhcp::DhcpLimits) -> &mut Self {
        self.image.limits = limits;
        self
    }

    /// The image, with the classes and policies compiled into its matcher.
    pub fn build(mut self) -> ConfigImage {
        let options = std::mem::take(&mut self.policy_options);
        self.image.matcher = Matcher::compile(
            &self.image.classes,
            &self.image.policies,
            &self.image.scopes,
            |id| options.get(&id).cloned().unwrap_or_default(),
        );
        let mut vendors = std::mem::take(&mut self.vendors);
        vendors.set_stages(std::mem::take(&mut self.stages));
        self.image.matcher.set_vendors(vendors);
        self.image
    }
}

// WP8.4: the reservation lookup by client identity and hardware address.
#[cfg(test)]
mod tests {
    use tenko_core::{HostId, InterfaceId, PrefixId, RangeId, Revision, VrfId, dhcp::DdnsPolicy};

    use super::*;

    fn scope(prefix: PrefixId, network: &str, shared: Option<SharedNetworkId>) -> ScopeImage {
        let network: Ipv4Net = network.parse().expect("a network");
        ScopeImage {
            prefix,
            revision: Revision::ZERO,
            vrf: VrfId::generate(),
            network,
            authoritative: true,
            restricted: false,
            server_id: None,
            lease: LeaseTimes::default(),
            shared_network: shared,
            pools: vec![PoolImage {
                range: RangeId::generate(),
                first: network.network(),
                last: network.broadcast(),
                lease: LeaseTimes::default(),
                classes: Vec::new(),
                options: Vec::new(),
            }],
            excluded: Vec::new(),
            options: Vec::new(),
            classes: Vec::new(),
            ddns: DdnsPolicy::default(),
        }
    }

    fn reservation(scope: PrefixId, addr: &str, identity: Vec<u8>) -> ReservationImage {
        ReservationImage {
            scope,
            addr: addr.parse().expect("an address"),
            host: HostId::generate(),
            interface: InterfaceId::generate(),
            identity,
            options: Vec::new(),
        }
    }

    #[test]
    fn a_reservation_is_found_by_client_identity_then_by_hardware_address() {
        const MAC: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x20];
        let mut hardware = vec![0, 1];
        hardware.extend(MAC);
        let mut client_id = vec![1, 1];
        client_id.extend(MAC);
        let mut other_id = vec![1, 0xff, 0, 0, 0, 1];
        other_id.extend(MAC);
        let shared = Some(SharedNetworkId::generate());
        let (a, b, c) = (
            PrefixId::generate(),
            PrefixId::generate(),
            PrefixId::generate(),
        );
        let mut builder = ImageBuilder::new(Revision(1));
        builder
            .scope(scope(a, "192.0.2.0/25", shared))
            .scope(scope(b, "192.0.2.128/25", shared))
            .scope(scope(c, "198.51.100.0/24", None));
        // Scope A: the MAC's reservation; scope B: the client identifier's; scope C: the
        // MAC's only.
        for held in [
            reservation(a, "192.0.2.20", hardware.clone()),
            reservation(b, "192.0.2.150", client_id.clone()),
            reservation(c, "198.51.100.20", hardware.clone()),
        ] {
            assert!(builder.reservation(held).is_none());
        }
        let image = builder.build();
        let addr = |found: Option<&ReservationImage>| found.map(|held| held.addr.to_string());
        // A client without option 61 (its identity is its hardware identity).
        assert_eq!(
            addr(image.reservation_of(a, &hardware, &hardware)),
            Some("192.0.2.20".to_owned())
        );
        // A Windows-style client: option 61 of type 1 with the MAC. In scope C only the
        // MAC's reservation exists, and it holds.
        assert_eq!(
            addr(image.reservation_of(c, &client_id, &hardware)),
            Some("198.51.100.20".to_owned())
        );
        // Another identifier from the same MAC: the MAC's reservation holds too.
        assert_eq!(
            addr(image.reservation_of(c, &other_id, &hardware)),
            Some("198.51.100.20".to_owned())
        );
        // A reservation keyed by client identifier holds for that identifier only.
        assert_eq!(image.reservation_of(b, &other_id, &hardware), None);
        assert_eq!(image.reservation_of(b, &hardware, &hardware), None);
        // Across the shared network the client identifier's reservation wins, although
        // the MAC's is in the first sibling.
        let first = image.scope(a).expect("scope A");
        assert_eq!(
            addr(image.client_reservation(first, &client_id, &hardware)),
            Some("192.0.2.150".to_owned())
        );
        assert_eq!(
            addr(image.client_reservation(first, &other_id, &hardware)),
            Some("192.0.2.20".to_owned())
        );
    }

    // WP14.2: the lookup by Windows' key, its own step between identity and hardware.
    /// A reservation by Windows' key S holds for option 61 of any type octet with S and for
    /// a client without option 61 whose `chaddr` is S, in its scope and from a sibling; a
    /// reservation by identity in a sibling wins over it; it wins over one by MAC anywhere,
    /// with and without option 61; of two reservations of one key in a scope the first stays.
    #[test]
    fn a_reservation_by_windows_key_is_found_after_identity_and_before_hardware() {
        const S: [u8; 6] = [0x02, 0x50, 0x4c, 0x00, 0x01, 0x14];
        let tagged = |kind: u8, key: &[u8]| [&[kind][..], key].concat();
        let marked = tagged(WINDOWS_KEY_TAG, &S);
        let bare = [&[0, 1][..], &S].concat();
        let shared = Some(SharedNetworkId::generate());
        let (a, b) = (PrefixId::generate(), PrefixId::generate());
        let built = |held: Vec<ReservationImage>| {
            let mut builder = ImageBuilder::new(Revision(1));
            builder.scope(scope(a, "192.0.2.0/25", shared)).scope(scope(
                b,
                "192.0.2.128/25",
                shared,
            ));
            let dropped: Vec<_> = held
                .into_iter()
                .filter_map(|r| builder.reservation(r))
                .collect();
            (builder.build(), dropped)
        };
        let addr = |found: Option<&ReservationImage>| found.map(|held| held.addr.to_string());
        for home in [a, b] {
            let (image, _) = built(vec![reservation(
                home,
                if home == a {
                    "192.0.2.40"
                } else {
                    "192.0.2.140"
                },
                marked.clone(),
            )]);
            let first = image.scope(a).expect("scope A");
            for identity in [
                tagged(1, &tagged(0, &S)),
                tagged(1, &tagged(0xff, &S)),
                bare.clone(),
            ] {
                let hardware = if identity == bare {
                    bare.clone()
                } else {
                    [&[0, 1][..], &[9; 6]].concat()
                };
                assert!(
                    image
                        .client_reservation(first, &identity, &hardware)
                        .is_some(),
                    "{identity:?}"
                );
                assert!(image.reservation_of(home, &identity, &hardware).is_some());
            }
            assert!(
                image
                    .client_reservation(first, &tagged(1, &tagged(1, &[9; 6])), &bare)
                    .is_none()
            );
        }
        // An identity's reservation in sibling B wins over the key's in A; the key's wins over
        // the MAC's in B, with and without option 61.
        let pc = tagged(1, &tagged(1, &S));
        let (image, _) = built(vec![
            reservation(a, "192.0.2.40", marked.clone()),
            reservation(b, "192.0.2.150", pc.clone()),
            reservation(b, "192.0.2.151", bare.clone()),
        ]);
        let first = image.scope(a).expect("scope A");
        assert_eq!(
            addr(image.client_reservation(first, &pc, &bare)),
            Some("192.0.2.150".to_owned())
        );
        assert_eq!(
            addr(image.client_reservation(first, &bare, &bare)),
            Some("192.0.2.40".to_owned())
        );
        let other = tagged(1, &tagged(0xff, &S));
        assert_eq!(
            addr(image.client_reservation(first, &other, &bare)),
            Some("192.0.2.40".to_owned())
        );
        assert_eq!(
            addr(image.reservation_of(a, &other, &bare)),
            Some("192.0.2.40".to_owned())
        );
        // The second reservation of one key in a scope is dropped.
        let (image, dropped) = built(vec![
            reservation(a, "192.0.2.40", marked.clone()),
            reservation(a, "192.0.2.41", marked.clone()),
        ]);
        assert_eq!(dropped.len(), 1);
        assert_eq!(
            addr(image.reservation_of(a, &bare, &bare)),
            Some("192.0.2.40".to_owned())
        );
    }

    /// Only a reservation keyed by a MAC address that is not all zeros holds the other
    /// identity forms of that hardware address.
    #[test]
    fn a_reservation_by_mac_is_keyed_by_a_hardware_address_that_is_not_zero() {
        let reservation = |identity: &[u8]| ReservationImage {
            scope: PrefixId::generate(),
            addr: "192.0.2.20".parse().expect("an address"),
            host: HostId::generate(),
            interface: InterfaceId::generate(),
            identity: identity.to_vec(),
            options: Vec::new(),
        };
        let (mac, zero) = (
            [0, 1, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x20],
            [0, 1, 0, 0, 0, 0, 0, 0],
        );
        assert!(reservation(&mac).by_mac(&mac));
        assert!(!reservation(&zero).by_mac(&zero));
        let by_client_id = [1, 1, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x20];
        assert!(!reservation(&by_client_id).by_mac(&mac));
    }
}
