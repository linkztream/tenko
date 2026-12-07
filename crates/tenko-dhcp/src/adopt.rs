//! The lease rows a DHCP takeover adopts from a mirrored push: one row per lease at its
//! address, its end mapped to Tenko's clock, the DDNS fields of each row and the skips
//! (`docs/plans/windows-takeover-plan.md` section 2.8). Package T1 of WP14.2 builds it.
//!
//! [`adopt`] reads the scope's configuration and lease rows from a view and returns one
//! [`Change`] per address: the rows, their client index entries and a version precondition
//! on each row, built by [`batch::build`] as the role's own commits are, and the row bytes
//! before and after for the job's before-images. The job writes the images and packs the
//! changes into its chunks; nothing here writes to the store.
//!
//! | Row at the address | What happens |
//! |---|---|
//! | none | put, expected absent |
//! | ended (expired, released, free, a lapsed binding or hold) | replaced |
//! | active, same client | replaced |
//! | the job's own adopted row ([`Input::own`]) | the push wins |
//! | active for another client, or a hold that has not ended | skipped, `held_other` |
//! | any, the address reserved in Tenko for another client | skipped, `reserved_other` |
//!
//! Two clients at one address across the pushes give one `abandoned` hold row without a
//! client until the later end (`conflict`); a declined lease gives a hold row for the
//! decline hold time. A client's other bound row in the scope is ended in the same change,
//! so its index entry points at one row. `leases_per_mac` is not applied: the push's state
//! wins.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use bytes::Bytes;
use ipnet::IpNet;
use tenko_core::{
    NodeId, PrefixId, Timestamp, VrfId,
    dhcp::{
        Adopted, BindingState, ClientKey, DdnsPolicy, DdnsState, Lease, LeaseEventKind, codes,
        lease::{MAX_IDENTITY, write_identity},
        tables::LEASES,
    },
    dns::{DnsName, ZoneId},
    ir::dhcp::{IrClientId, IrLeaseState},
    migrate::{SkippedItem, Snapshot, TakeoverCounts, codes::skip},
    serde_util::HexBytes,
};
use tenko_ipam::tables::{ADDRESS_IPS, ADDRESSES};
use tenko_store::{
    KeyRange, Mutation, ReadView, ReadViewExt as _, StoreError, Versioned, WriteBatch,
};

use crate::{
    config::{ConfigError, ConfigResult, image::build, load::scope_data},
    ddns::dhcid::dhcid,
    image::ScopeImage,
    lease::{
        LeaseIndex, LeaseTable as _, PendingChange,
        batch::{self, BuildError},
        expiry::expired,
    },
    v4::ClientFqdn,
};

/// What the zone side did at a lease's name (plan section 2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Names {
    /// No name was adopted: the worker writes one from option 12 once the scope serves.
    None,
    /// The A or AAAA and DHCID at `forward` and the PTR at `reverse` became `dhcp` records
    /// in `zone`, with Tenko's DHCID of the identity [`identity`] chose against
    /// `windows_dhcid`, the DHCID record Windows wrote there.
    Adopted {
        /// The forward zone.
        zone: ZoneId,
        /// The forward name.
        forward: DnsName,
        /// The PTR's name, when one was adopted.
        reverse: Option<DnsName>,
        /// The DHCID RDATA Windows wrote at `forward`.
        windows_dhcid: HexBytes,
    },
    /// The name was skipped (`mixed_name`, `below_delegation`), listed by the zone side.
    Skipped,
}

/// What one adoption reads besides the store.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// The scope.
    pub scope: PrefixId,
    /// The newest push of each mirror of the scope (both partners of a pair).
    pub pushes: &'a [Snapshot],
    /// What the zone side did per address; an address not listed has [`Names::None`].
    pub names: &'a BTreeMap<Ipv4Addr, Names>,
    /// The addresses whose rows this job already changed: the push wins over them.
    pub own: &'a BTreeSet<Ipv4Addr>,
    /// `[dhcp.decline] hold_secs`, the hold of a declined lease's row.
    pub decline_hold_secs: u32,
    /// The node that writes the rows.
    pub node: NodeId,
}

/// The rows at one address, and a client's other row it ends: one unit of a chunk.
#[derive(Debug, Clone)]
pub struct Change {
    /// The rows, their client index entries and a version precondition on each row.
    pub batch: WriteBatch,
    /// Each row the batch writes, for its before-image.
    pub images: Vec<Image>,
    /// The sequence of the push the change came from.
    pub push_seq: u64,
}

/// A `dhcp.leases` row a [`Change`] writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// The row's key, as `dhcp.leases` encodes it.
    pub key: Bytes,
    /// The row as stored before; none when there was none.
    pub before: Option<Bytes>,
    /// The row the change writes.
    pub after: Bytes,
}

/// The result of [`adopt`].
#[derive(Debug, Clone, Default)]
pub struct Adoption {
    /// The changes, in address order.
    pub changes: Vec<Change>,
    /// The leases skipped and the names left to IPAM, by address.
    pub skipped: Vec<SkippedItem>,
    /// The lease counts; the name counts are the zone side's, except `names_skipped` for the
    /// addresses IPAM names.
    pub counts: TakeoverCounts,
}

impl Adoption {
    /// Lists `addr` with `code` and counts it: a name IPAM keeps, else a lease.
    fn skip(&mut self, addr: Ipv4Addr, code: &str) {
        self.skipped.push(SkippedItem {
            item: addr.to_string(),
            code: code.to_owned(),
        });
        if code == skip::IPAM_NAME {
            self.counts.names_skipped += 1;
        } else {
            self.counts.leases_skipped += 1;
        }
    }
}

/// The client key of a mirrored lease and whether it was guessed (plan section 2.8): an
/// identifier that is not a MAC address is option 61 as the source shows it; a MAC address
/// takes the candidate whose DHCID equals the record Windows wrote at the name
/// (`at_name`), else option 61 of type 1 with the MAC address, guessed.
pub fn identity(client: &IrClientId, at_name: Option<(&DnsName, &[u8])>) -> (ClientKey, bool) {
    let Some(mac) = client.mac else {
        let id = client.client_id.clone().unwrap_or_default();
        // Type 1 and six octets is an Ethernet client: keep its chaddr for the rekey rule.
        let chaddr = match id.0.as_slice() {
            [1, mac @ ..] if mac.len() == 6 => mac.to_vec(),
            _ => Vec::new(),
        };
        let htype = u8::from(!chaddr.is_empty());
        return (
            ClientKey {
                htype,
                chaddr: HexBytes(chaddr),
                client_id: Some(id),
            },
            false,
        );
    };
    let hardware = ClientKey {
        htype: 1,
        chaddr: HexBytes(mac.octets().to_vec()),
        client_id: None,
    };
    let with_id = ClientKey {
        client_id: Some(HexBytes([&[1][..], &mac.octets()].concat())),
        ..hardware.clone()
    };
    match at_name {
        Some((name, record)) if dhcid(&hardware, name) == record => (hardware, false),
        Some((name, record)) if dhcid(&with_id, name) == record => (with_id, false),
        _ => (with_id, true),
    }
}

/// One address's lease as the pushes give it.
struct Wanted {
    /// None for a hold row: a declined lease or two clients.
    client: Option<ClientKey>,
    ends: Timestamp,
    hostname: Option<String>,
    adopted: Adopted,
    conflict: bool,
}

/// The changes that adopt the pushes' leases of `input.scope` at `now`.
///
/// # Errors
///
/// The scope is not a DHCPv4 scope Tenko holds, or the store's error.
pub fn adopt(view: &dyn ReadView, input: &Input<'_>, now: Timestamp) -> ConfigResult<Adoption> {
    let mut data = scope_data(view, input.scope)?;
    // The image leaves a disabled scope out; the takeover's scope is disabled until its
    // commit, and its pools, lease times and reservations are read as if it served.
    if let Some(scope) = data.scopes.get_mut(&input.scope) {
        scope.enabled = true;
    }
    let image = build(&data).image;
    let scope = image.scope(input.scope).ok_or_else(|| {
        ConfigError::not_found(codes::SCOPE_NOT_FOUND, "the DHCPv4 scope", input.scope)
    })?;
    let (mut index, rows) = stored(view, scope)?;
    let wanted = wanted(input, IpNet::V4(scope.network), scope.lease.max_secs, now);
    let mut bound: BTreeMap<Vec<u8>, Vec<Ipv4Addr>> = BTreeMap::new();
    let others = rows
        .iter()
        .filter(|(addr, (lease, _))| lease.is_bound(now) && !wanted.contains_key(addr));
    for (addr, (lease, _)) in others {
        bound
            .entry(lease.client.identity())
            .or_default()
            .push(*addr);
    }
    let mut out = Adoption::default();
    for (addr, want) in &wanted {
        if input.own.contains(addr)
            && rows.get(addr).is_some_and(|(row, _)| {
                Some(&row.client) == want.client.as_ref() && row.ends == want.ends
            })
        {
            continue;
        }
        if let Some(client) = &want.client
            && let Some(reserved) = image.reserved_at(input.scope, *addr)
            && reserved.identity != client.identity()
            && !reserved.by_mac(&hardware(client))
        {
            out.skip(*addr, skip::RESERVED_OTHER);
            continue;
        }
        let (change, ddns, ipam) = pending(view, input, scope, *addr, want, now)?;
        // `held_by_other` decides the table's rows; the job's own row is built as if absent,
        // so the push wins whatever client it holds.
        let previous = rows
            .get(addr)
            .filter(|_| !input.own.contains(addr))
            .map(|(row, _)| row);
        let mut built =
            match batch::build(&change, input.node, previous, |l| index.index_after(l), now) {
                Ok(built) => built,
                Err(BuildError::HeldByOther) => {
                    out.skip(*addr, skip::HELD_OTHER);
                    continue;
                }
                Err(error) => {
                    return Err(ConfigError::new(StoreError::CODEC, 500, error.to_string()));
                }
            };
        built.lease.adopted = Some(want.adopted);
        built.lease.ddns = ddns;
        if ipam {
            out.skip(*addr, skip::IPAM_NAME);
        }
        let mut images = Vec::new();
        seal(
            &mut built.batch,
            &built.lease,
            rows.get(addr).map(|(_, stored)| stored),
            &mut images,
        )?;
        index.apply(built.lease.clone());
        let mut unit = built.batch;
        // Ended as the expiry service ends a row: its `cltt` kept, so the adopted row is
        // the client's latest and the index entry above already points at it.
        let others = want
            .client
            .as_ref()
            .and_then(|c| bound.remove(&c.identity()));
        for other in others.unwrap_or_default() {
            let (row, stored) = &rows[&other];
            let ended = expired(row, input.node, now);
            seal(&mut unit, &ended, Some(stored), &mut images)?;
            index.apply(ended);
        }
        if want.conflict {
            out.skip(*addr, skip::CONFLICT);
        } else if want.client.is_none() {
            out.counts.leases_declined += 1;
        } else {
            out.counts.leases_adopted += 1;
            out.counts.leases_guessed += u32::from(want.adopted.guessed);
        }
        out.changes.push(Change {
            batch: unit,
            images,
            push_seq: want.adopted.sequence,
        });
    }
    Ok(out)
}

/// The scope's stored rows by address, decoded and as read.
type Rows = BTreeMap<Ipv4Addr, (Lease, Versioned)>;

/// The scope's stored rows and the client index over them.
fn stored(view: &dyn ReadView, scope: &ScopeImage) -> ConfigResult<(LeaseIndex, Rows)> {
    let range = KeyRange::between(
        LEASES.key(&(scope.vrf, scope.network.network())),
        LEASES.key(&(scope.vrf, scope.network.broadcast())),
    );
    let mut index = LeaseIndex::default();
    let mut rows = BTreeMap::new();
    for (_, stored) in view.scan(LEASES.name(), range, usize::MAX, false)? {
        let lease = LEASES.decode(&stored.value).map_err(StoreError::from)?;
        index.apply(lease.clone());
        rows.insert(lease.addr, (lease, stored));
    }
    Ok((index, rows))
}

/// The change of `want` at `addr` and the `ddns` block its row carries (design note
/// section 2.4), and whether IPAM names the address.
fn pending(
    view: &dyn ReadView,
    input: &Input<'_>,
    scope: &ScopeImage,
    addr: Ipv4Addr,
    want: &Wanted,
    now: Timestamp,
) -> ConfigResult<(PendingChange, DdnsState, bool)> {
    let hold = ClientKey {
        htype: 0,
        chaddr: HexBytes::default(),
        client_id: None,
    };
    let (client, kind, state) = match &want.client {
        Some(client) => (client, LeaseEventKind::Granted, BindingState::Active),
        None => (&hold, LeaseEventKind::Declined, BindingState::Abandoned),
    };
    let mut change = PendingChange::new(
        kind,
        scope.vrf,
        input.scope,
        addr,
        client.htype,
        &client.chaddr.0,
        client.client_id.as_ref().map(|id| id.0.as_slice()),
        state,
        now,
        want.ends,
    );
    change
        .hostname
        .set(want.hostname.as_deref().unwrap_or_default().as_bytes());
    let mut ddns = DdnsState::default();
    if want.client.is_none() {
        return Ok((change, ddns, false));
    }
    let ipam = ipam_named(view, scope.vrf, addr)?;
    match input.names.get(&addr) {
        Some(Names::Adopted {
            zone,
            forward,
            reverse,
            ..
        }) if !ipam => {
            change.fqdn.set(forward.to_string().as_bytes());
            change.fqdn_flags = Some(ClientFqdn::FLAG_S);
            change.ddns_policy = Some(DdnsPolicy {
                forward_zone: Some(*zone),
                ..scope.ddns.clone()
            });
            ddns = DdnsState {
                forward: Some(forward.clone()),
                reverse: reverse.clone(),
                dhcid: Some(HexBytes(dhcid(client, forward))),
                last_error: None,
                updated: Some(now),
            };
        }
        // A skipped name, or one IPAM keeps: the lease is adopted with DDNS off.
        Some(Names::Skipped) => change.ddns_policy = Some(DdnsPolicy::default()),
        _ if ipam => change.ddns_policy = Some(DdnsPolicy::default()),
        _ => {}
    }
    Ok((change, ddns, ipam))
}

/// The pushes' leases of `scope` by address: the same client's later end, or a hold row
/// for two clients (plan section 2.15). An end is the push's reception plus the source's
/// remaining time (`expires` - `taken_at`, one clock), at most `max_secs`.
fn wanted(
    input: &Input<'_>,
    scope: IpNet,
    max_secs: u32,
    now: Timestamp,
) -> BTreeMap<Ipv4Addr, Wanted> {
    let max = Duration::from_secs(max_secs.into());
    let mut out = BTreeMap::<Ipv4Addr, Wanted>::new();
    for push in input.pushes {
        for lease in push
            .envelope
            .dhcp
            .leases
            .iter()
            .filter(|l| l.scope == scope)
        {
            let IpAddr::V4(addr) = lease.ip else {
                continue;
            };
            let (client, guessed, ends) = match lease.state {
                IrLeaseState::Active | IrLeaseState::ActiveReservation => {
                    let left = lease.expires.map_or(max, |expires| {
                        expires.saturating_since(push.envelope.taken_at).min(max)
                    });
                    let at_name = match input.names.get(&addr) {
                        Some(Names::Adopted {
                            forward,
                            windows_dhcid,
                            ..
                        }) => Some((forward, windows_dhcid.0.as_slice())),
                        _ => None,
                    };
                    let (client, guessed) = identity(&lease.client, at_name);
                    (Some(client), guessed, later(push.received, left))
                }
                IrLeaseState::Declined => (
                    None,
                    false,
                    later(now, Duration::from_secs(input.decline_hold_secs.into())),
                ),
                IrLeaseState::Expired | IrLeaseState::Other => continue,
            };
            let this = Wanted {
                client,
                ends,
                hostname: lease.hostname.clone(),
                adopted: Adopted {
                    mirror: push.mirror,
                    sequence: push.sequence,
                    guessed,
                },
                conflict: false,
            };
            let Some(held) = out.get_mut(&addr) else {
                out.insert(addr, this);
                continue;
            };
            if held.client != this.client {
                held.conflict = true;
                held.client = None;
                held.hostname = None;
            }
            if this.ends > held.ends {
                held.ends = this.ends;
                held.adopted = this.adopted;
                held.hostname = this.hostname.filter(|_| !held.conflict);
            }
            if held.conflict {
                held.adopted.guessed = false;
            }
        }
    }
    out
}

fn later(at: Timestamp, by: Duration) -> Timestamp {
    at.checked_add(by).unwrap_or(at)
}

/// The hardware identity of `client` (`0`, `htype`, `chaddr`), as a reservation by MAC
/// address is keyed.
fn hardware(client: &ClientKey) -> Vec<u8> {
    let mut out = [0u8; MAX_IDENTITY];
    let len = write_identity(client.htype, &client.chaddr.0, None, &mut out);
    out[..len].to_vec()
}

/// Puts `lease` in `batch`, in place of a row [`batch::build`] encoded (the adoption sets
/// fields a client's change does not carry), expects the row as `before` was read, and
/// records its image.
fn seal(
    batch: &mut WriteBatch,
    lease: &Lease,
    before: Option<&Versioned>,
    images: &mut Vec<Image>,
) -> ConfigResult<()> {
    let key = LEASES.key(&(lease.vrf, lease.addr));
    let after = LEASES.encode(lease).map_err(StoreError::from)?;
    batch.mutations.retain(
        |mutation| !matches!(mutation, Mutation::Put { table, key: at, .. } if table == LEASES.name() && *at == key),
    );
    batch.put(LEASES.name().clone(), key.clone(), after.clone());
    batch.expect_version(
        LEASES.name().clone(),
        key.clone(),
        before.map(|stored| stored.revision),
    );
    images.push(Image {
        key,
        before: before.map(|stored| stored.value.clone()),
        after,
    });
    Ok(())
}

/// Whether IPAM names the address: such a lease gets no names from the worker.
///
/// shortcut: the same rule as the DDNS worker's private `ipam_named`
/// (`ddns/worker.rs`); once that is `pub(crate)` this goes and the call reads it.
fn ipam_named(view: &dyn ReadView, vrf: VrfId, addr: Ipv4Addr) -> ConfigResult<bool> {
    let Some((id, _)) = view.get_typed(&ADDRESS_IPS, &(vrf, IpAddr::V4(addr)))? else {
        return Ok(false);
    };
    Ok(view
        .get_typed(&ADDRESSES, &id)?
        .is_some_and(|(address, _)| address.dns_name.is_some()))
}
