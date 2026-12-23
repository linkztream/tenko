//! The lease rows a DHCP takeover adopts from a mirrored push: one row per lease at its
//! address, its end mapped to Tenko's clock, the DDNS fields of each row and the skips
//! (`docs/plans/windows-takeover-plan.md` section 2.8). Package T1 of WP14.2 builds it;
//! T1b splits it into the steps the takeover job runs per chunk.
//!
//! [`plan`] reads the pushes once per step: the partners' merge, the mapped ends and the
//! addresses this job wrote that no push holds any more ([`Plan::absent`]). Per chunk, in one
//! view ([`Scope::read`]): [`admit`] decides each lease against the stored rows for the
//! identity the caller decided, and [`stage`] returns one [`Change`] per admitted address:
//! the rows, their client index entries and a version precondition on each row, built by
//! [`batch::build`] as the role's own commits are, and the row bytes before and after for
//! the job's before-images. [`end`] ends this job's rows at [`Plan::absent`], [`restore`]
//! puts a rollback's rows back. Nothing here writes to the store.
//!
//! | Row at the address | What happens |
//! |---|---|
//! | none | put, expected absent |
//! | ended (expired, released, free, a lapsed binding or hold) | replaced |
//! | active, same client | replaced |
//! | the job's own adopted row ([`Input::own`]) | the push wins |
//! | active for another client, or a hold that has not ended | skipped, `held_other` |
//! | any, the address reserved in Tenko for another client | skipped, `reserved_other` |
//! | any, the address neither reserved for the client nor in a pool Tenko leases from | skipped, `outside_pool` |
//!
//! The last two hold for a client's lease, also at the job's own row, which then stays as it
//! is; a hold row takes no address from anybody.
//!
//! Two clients at one address across the pushes (by the pushed client identifier) give one
//! `abandoned` hold row without a client until the later end (`conflict`); a declined lease
//! gives a hold row for the decline hold time. A client's other bound row in the scope is
//! ended in the same change, so its index entry points at one row. `leases_per_mac` is not
//! applied: the push's state wins.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use bytes::Bytes;
use ipnet::IpNet;
use tenko_core::{
    JobId, MirrorId, NodeId, PrefixId, Principal, Revision, SystemComponent, Timestamp,
    dhcp::{
        Adopted, BindingState, ClientKey, DdnsPolicy, DdnsState, Lease, LeaseEventKind, LeaseRef,
        codes,
        lease::{MAX_CHADDR, reserved_key, windows_key},
        tables::LEASES,
    },
    dns::{DnsName, ZoneId},
    error::codes::INTERNAL,
    ir::dhcp::{IrClientId, IrLeaseState},
    migrate::{
        ImageKind, SkippedItem, Snapshot, TakeoverCounts, TakeoverImage,
        codes::{MIRROR_INVALID, skip},
        tables::TAKEOVER_IMAGES,
    },
    serde_util::HexBytes,
};
use tenko_store::{Mutation, ReadView, StoreError, Versioned, WriteBatch};

use crate::{
    config::{
        ConfigError, ConfigResult,
        image::build,
        load::{address_range, switched_on},
    },
    ddns::{dhcid::dhcid, worker::ipam_named},
    image::{ConfigImage, ReservationImage, ScopeImage},
    lease::{
        LeaseIndex, LeaseTable as _, PendingChange, TextBytes,
        batch::{self, BuildError, held_by_other, reuse_now},
        expiry::expired,
        table::IndexUpdate,
    },
    v4::ClientFqdn,
};

/// What the zone side did at a lease's name (plan section 2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Names {
    /// No name was adopted: the worker writes one from option 12 once the scope serves.
    None,
    /// The A or AAAA and DHCID at `forward` and the PTR at `reverse` became `dhcp` records
    /// in `zone`: the DHCID record Windows wrote there verified the identity [`identity`]
    /// restored.
    Adopted {
        /// The forward zone.
        zone: ZoneId,
        /// The forward name.
        forward: DnsName,
        /// The PTR's name, when one was adopted.
        reverse: Option<DnsName>,
    },
    /// Only the PTR at `reverse`, naming `forward`, became `dhcp`: nothing stood at the
    /// forward name (`ddns`: the worker writes it), or it is another client's (DDNS off: the
    /// worker removes the PTR).
    Ptr {
        /// The forward name the PTR names.
        forward: DnsName,
        /// The PTR's name.
        reverse: DnsName,
        /// Whether the lease keeps the scope's DDNS.
        ddns: bool,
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
    /// The addresses of this job's lease images: the push wins over a row there that still
    /// carries the adopted mark of one of `pushes`' mirrors.
    pub own: &'a BTreeSet<Ipv4Addr>,
    /// `[dhcp.decline] hold_secs`, the hold of a declined lease's row.
    pub decline_hold_secs: u32,
    /// The node that writes the rows.
    pub node: NodeId,
}

/// The client key of a lease and whether it was guessed: [`identity`]'s result, decided
/// once per lease by the caller.
pub type Identity = (ClientKey, bool);

/// One address's lease as the pushes give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// The address.
    pub addr: Ipv4Addr,
    /// The client as pushed; none for a hold row (a declined lease, or two clients).
    pub client: Option<IrClientId>,
    /// The host name: the later end's, none on a conflict.
    pub hostname: Option<String>,
    /// The end on Tenko's clock (design note section 2.4).
    pub ends: Timestamp,
    /// The mirror and sequence of the push of the later end; `guessed` is set from the
    /// identity when the row is staged.
    pub mark: Adopted,
    /// Two clients at the address across the pushes.
    pub conflict: bool,
}

/// The pushes' leases of a scope, decided once per step.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// The leases, in address order.
    pub leases: Vec<Planned>,
    /// Their addresses.
    pub merged: BTreeSet<Ipv4Addr>,
    /// The addresses of [`Input::own`] that no push holds any more.
    pub absent: BTreeSet<Ipv4Addr>,
}

/// What [`admit`] decided for a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// A row is written; `ipam` says IPAM names the address (DDNS off, the name listed).
    Write {
        /// IPAM names the address.
        ipam: bool,
    },
    /// The job's own row already holds the lease: nothing is written, the lease counts.
    Unchanged {
        /// The stored row's mark says the identity was guessed.
        guessed: bool,
    },
    /// Skipped with the code.
    Skip(&'static str),
}

/// The rows at one address, and a client's other row it ends: one unit of a chunk.
#[derive(Debug, Clone)]
pub struct Change {
    /// The address.
    pub addr: Ipv4Addr,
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

/// The tally of a pass of the takeover job, and its changes.
#[derive(Debug, Clone, Default)]
pub struct Adoption {
    /// The changes, in address order.
    pub changes: Vec<Change>,
    /// What was skipped, with the reasons: the skipped leases and names, and the PTRs left
    /// beside an adopted name, which no count holds (so the list can be longer than
    /// `leases_skipped` and `names_skipped` together).
    pub skipped: Vec<SkippedItem>,
    /// The lease counts; the name counts are the zone side's, except `names_skipped` for the
    /// addresses IPAM names.
    pub counts: TakeoverCounts,
}

impl Adoption {
    /// Lists `item` with `code` and counts it: a name IPAM keeps or the zone side skipped
    /// (`name`), else a lease.
    pub fn skip(&mut self, item: String, code: &str, name: bool) {
        self.list(item, code);
        if name {
            self.counts.names_skipped += 1;
        } else {
            self.counts.leases_skipped += 1;
        }
    }

    /// Lists `item` with `code` without a count: a PTR left beside its lease's name.
    pub fn list(&mut self, item: String, code: &str) {
        self.skipped.push(SkippedItem {
            item,
            code: code.to_owned(),
        });
    }

    /// Counts `lease` as [`admit`] decided it, with the identity's `guessed`.
    pub fn tally(&mut self, lease: &Planned, admit: Admit, guessed: bool) {
        match admit {
            Admit::Skip(code) => self.skip(lease.addr.to_string(), code, false),
            Admit::Unchanged { guessed } => {
                self.counts.leases_adopted += 1;
                self.counts.leases_guessed += u32::from(guessed);
            }
            Admit::Write { ipam } => {
                if ipam {
                    self.skip(lease.addr.to_string(), skip::IPAM_NAME, true);
                } else if !fits(lease.hostname.as_deref()) {
                    self.skip(lease.addr.to_string(), skip::INVALID_NAME, true);
                }
                if lease.conflict {
                    self.skip(lease.addr.to_string(), skip::CONFLICT, false);
                } else if lease.client.is_none() {
                    self.counts.leases_declined += 1;
                } else {
                    self.counts.leases_adopted += 1;
                    self.counts.leases_guessed += u32::from(guessed);
                }
            }
        }
    }
}

/// The client key of a mirrored lease and whether it was guessed (plan section 2.8).
/// Windows keeps every client as its key S, option 61 without its type octet, else the
/// `chaddr` (the push's MAC address or identifier octets). The type octet is restored from
/// the type code of the DHCID Windows wrote at the lease's name (`at_name`; an empty record
/// for a set of other than one record): 0 is no option 61 with `htype` 1 and `chaddr` S, 1
/// is option 61 `01` and S, 2 is `ff` and S, each taken only when the record's digest
/// verifies for it. Otherwise option 61 `01` and S, guessed. Every form is one of
/// [`crate::lease::ADOPTED_FORMS`], whose rows match any form of S while bound. A verified
/// record proves only that Windows registered the name for the client it keys as S.
pub fn identity(client: &IrClientId, at_name: Option<(&DnsName, &[u8])>) -> (ClientKey, bool) {
    // The push refuses an empty identifier (`ir::mirror`), so S is never empty.
    let key = client.mac.map_or_else(
        || client.client_id.clone().unwrap_or_default().0,
        |mac| mac.octets().to_vec(),
    );
    let tagged = |kind: u8| ClientKey {
        htype: 0,
        chaddr: HexBytes::default(),
        client_id: Some(HexBytes([&[kind][..], &key].concat())),
    };
    let restored = match at_name {
        Some((_, [0, 0, ..])) if key.len() <= MAX_CHADDR => ClientKey {
            htype: 1,
            chaddr: HexBytes(key.clone()),
            client_id: None,
        },
        Some((_, [0, 2, ..])) => tagged(0xff),
        _ => tagged(1),
    };
    match at_name {
        Some((name, record)) if dhcid(&restored, name) == record => (restored, false),
        _ => (tagged(1), true),
    }
}

/// Whether `reserved` is `client`'s: its key ([`reserved_key`]) is the lease's. Admitted
/// rather than skipped: a skipped lease's names keep the origin's DHCID, which refuses DDNS
/// at the client's next address, so the name would stay on the old one. The push has
/// no `chaddr` for a lease with option 61: when a MAC reservation of the client's `chaddr`
/// holds another address and the reservation here is a legacy row rather than one by
/// Windows' key (which the engine serves first), the engine serves the MAC's, the renewal
/// at the adopted address gets no answer (the scope is not authoritative), and the old row
/// stays until its end.
fn reserved_for(reserved: &ReservationImage, client: &ClientKey) -> bool {
    windows_key(&client.identity()).is_some_and(|key| holds_key(reserved, key))
}

/// Whether `reserved` is held by the client Windows keys as `key`.
pub fn holds_key(reserved: &ReservationImage, key: &[u8]) -> bool {
    reserved_key(&reserved.identity) == Some(key)
        // Rows mirrored before the mirror stored Windows' key keep it as option 61 data;
        // this goes when the mirror switches to the stored key.
        || reserved.identity.strip_prefix(&[1]) == Some(key)
}

/// The scope's configuration as if it served: the image leaves a disabled scope out, and
/// the takeover's scope is disabled until its commit.
fn image(view: &dyn ReadView, scope: PrefixId) -> ConfigResult<ConfigImage> {
    let image = build(&switched_on(view, scope)?).image;
    held(&image, scope)?;
    Ok(image)
}

fn held(image: &ConfigImage, scope: PrefixId) -> ConfigResult<&ScopeImage> {
    image
        .scope(scope)
        .ok_or_else(|| ConfigError::not_found(codes::SCOPE_NOT_FOUND, "the DHCPv4 scope", scope))
}

/// The scope's configuration and every stored row of it, read in one view: what a chunk
/// decides and builds against. The whole scope, not the chunk's addresses: the client index
/// entry a change moves is the best of all the client's rows in the scope, and the previous
/// holder of an address may have its next best row anywhere in it.
///
/// One read serves one [`stage`] or [`restore`]: its rows keep the revisions read, so a
/// second call on it would expect rows the first one changed at their old revisions. Read
/// it again for each chunk and after any refused batch; a second call is refused.
pub struct Scope {
    id: PrefixId,
    image: ConfigImage,
    rows: BTreeMap<Ipv4Addr, (Lease, Versioned)>,
    index: LeaseIndex,
    spent: bool,
}

impl Scope {
    /// Reads `scope` from `view`.
    ///
    /// # Errors
    ///
    /// The scope is not a DHCPv4 scope Tenko holds, or the store's error.
    pub fn read(view: &dyn ReadView, scope: PrefixId) -> ConfigResult<Self> {
        let image = image(view, scope)?;
        let at = held(&image, scope)?;
        let range = address_range(at.vrf, at.network.network(), at.network.broadcast());
        let mut index = LeaseIndex::default();
        let mut rows = BTreeMap::new();
        for (_, stored) in view.scan(LEASES.name(), range, usize::MAX, false)? {
            let lease = LEASES.decode(&stored.value).map_err(StoreError::from)?;
            index.apply(lease.clone());
            rows.insert(lease.addr, (lease, stored));
        }
        Ok(Self {
            id: scope,
            image,
            rows,
            index,
            spent: false,
        })
    }

    /// Marks the read used by a [`stage`] or a [`restore`]; refuses a second use.
    fn spend(&mut self) -> ConfigResult<()> {
        if std::mem::replace(&mut self.spent, true) {
            return Err(ConfigError::new(
                INTERNAL,
                500,
                "a scope read serves one stage or restore: read it again",
            ));
        }
        Ok(())
    }

    fn scope(&self) -> &ScopeImage {
        self.image.scope(self.id).expect("checked by read()")
    }
}

/// The pushes' leases of `input.scope` at `now`, merged and mapped (design note section 2.4).
///
/// # Errors
///
/// A lease at an address the scope cannot lease refuses the push (`migrate.mirror.invalid`);
/// the scope is not a DHCPv4 scope Tenko holds; the store's error.
pub fn plan(view: &dyn ReadView, input: &Input<'_>, now: Timestamp) -> ConfigResult<Plan> {
    let image = image(view, input.scope)?;
    let wanted = wanted(input, held(&image, input.scope)?, now)?;
    let merged: BTreeSet<_> = wanted.keys().copied().collect();
    Ok(Plan {
        absent: input.own.difference(&merged).copied().collect(),
        leases: wanted.into_values().collect(),
        merged,
    })
}

/// What [`admit`] and [`stage`] both decide from the stored row.
struct Judged<'a> {
    admit: Admit,
    /// The row a change replaces, as `batch::build` reads it: none for the job's own row.
    previous: Option<&'a Lease>,
    ends: Timestamp,
}

fn judge<'a>(
    view: &dyn ReadView,
    scope: &'a Scope,
    input: &Input<'_>,
    lease: &Planned,
    client: Option<&ClientKey>,
    now: Timestamp,
) -> ConfigResult<Judged<'a>> {
    let stored = scope.rows.get(&lease.addr).map(|(row, _)| row);
    let own = input.own.contains(&lease.addr) && stored.is_some_and(|row| marked(input, row));
    // The same client's binding is never shortened below what Tenko holds for it, own row
    // or not: a re-run with the same push would otherwise cut the end it wrote.
    let ends = stored
        .filter(|row| client == Some(&row.client))
        .filter(|row| row.blocks(reuse_now(now, row.cltt)))
        .map_or(lease.ends, |row| lease.ends.max(row.ends));
    let previous = stored.filter(|_| !own);
    let judged = |admit| Judged {
        admit,
        previous,
        ends,
    };
    // First, also for the job's own row: IPAM may have given the address away since step 3.
    if let Some(client) = client {
        match scope.image.reserved_at(input.scope, lease.addr) {
            Some(reserved) if !reserved_for(reserved, client) => {
                return Ok(judged(Admit::Skip(skip::RESERVED_OTHER)));
            }
            // The engine refuses the client's renewal there: the row would only hold the
            // address until its end. The client's names stay the origin's, at this address,
            // until a person releases them.
            None if !scope.scope().is_dynamic(lease.addr) => {
                return Ok(judged(Admit::Skip(skip::OUTSIDE_POOL)));
            }
            _ => {}
        }
    }
    // Known: only the client and the end are compared, as the rows' other fields follow
    // from them in a disabled scope.
    if own
        && let Some(row) = stored
        && client == Some(&row.client)
        && ends == row.ends
    {
        let guessed = row.adopted.is_some_and(|mark| mark.guessed);
        return Ok(judged(Admit::Unchanged { guessed }));
    }
    // `held_by_other` decides the table's rows; the job's own row is built as if absent, so
    // the push wins whatever client it holds. A hold row's change belongs to no client,
    // which `held_by_other` lets end any binding: it stops here at a row that blocks.
    let blocking = previous.is_some_and(|row| row.blocks(reuse_now(now, row.cltt)));
    let change = change(scope.scope(), input.scope, lease, client, now);
    if (client.is_none() && blocking) || held_by_other(&change, previous, now) {
        return Ok(judged(Admit::Skip(skip::HELD_OTHER)));
    }
    // Read once by `admit` and again by `stage`: two point reads per lease, kept for one
    // rule in one place.
    let ipam = client.is_some() && ipam_named(view, scope.scope().vrf, lease.addr.into())?;
    Ok(judged(Admit::Write { ipam }))
}

/// Whether `row` carries the adopted mark of one of `input`'s pushes' mirrors.
fn marked(input: &Input<'_>, row: &Lease) -> bool {
    row.adopted
        .is_some_and(|mark| input.pushes.iter().any(|push| push.mirror == mark.mirror))
}

/// Decides `lease` for the identity `id` (none for a hold row) against `scope`'s stored
/// rows: the skips that depend on the stored row or the identity.
///
/// # Errors
///
/// The store's error.
pub fn admit(
    view: &dyn ReadView,
    scope: &Scope,
    input: &Input<'_>,
    lease: &Planned,
    id: Option<&Identity>,
    now: Timestamp,
) -> ConfigResult<Admit> {
    Ok(judge(view, scope, input, lease, id.map(|(key, _)| key), now)?.admit)
}

/// The changes that write `entries` (each a lease, the identity decided for it, and what
/// the zone side did at its name) into `scope`'s rows, in order. Each identity is taken as
/// given; an entry [`admit`] does not admit for writing is refused, which in the view
/// `admit` read cannot happen; so is an identity that does not match the lease (one for a
/// hold row, none for a client). Within the call each change builds on the client index of
/// the ones before; `scope` serves this one call (see [`Scope`]).
///
/// # Errors
///
/// `sys.internal` for an entry `admit` would not write or of the wrong shape, and for a
/// `scope` already used; a row that does not encode; the store's error.
pub fn stage(
    view: &dyn ReadView,
    scope: &mut Scope,
    input: &Input<'_>,
    plan: &Plan,
    entries: &[(Planned, Option<Identity>, Names)],
    now: Timestamp,
) -> ConfigResult<Vec<Change>> {
    scope.spend()?;
    let mut bound = BTreeMap::<Vec<u8>, Vec<Ipv4Addr>>::new();
    for (addr, (lease, _)) in &scope.rows {
        if lease.is_bound(now) && !plan.merged.contains(addr) {
            bound
                .entry(lease.client.identity())
                .or_default()
                .push(*addr);
        }
    }
    let mut out = Vec::with_capacity(entries.len());
    for (lease, id, names) in entries {
        if id.is_some() != lease.client.is_some() {
            return Err(refused(lease.addr, "has an identity of the wrong shape"));
        }
        let client = id.as_ref().map(|(key, _)| key);
        let Judged {
            admit,
            previous,
            ends,
        } = judge(view, scope, input, lease, client, now)?;
        let Admit::Write { ipam } = admit else {
            return Err(refused(lease.addr, "is not admitted for writing"));
        };
        let mut change = change(scope.scope(), input.scope, lease, client, now);
        let ddns = client.and_then(|c| ddns(&mut change, scope.scope(), c, names, ipam, now));
        // The client's other bound rows end in the same unit, so the index skips them.
        let others = client
            .and_then(|c| bound.remove(&c.identity()))
            .unwrap_or_default();
        let ended: Vec<_> = others
            .iter()
            .map(|other| (scope.rows[other].0.vrf, *other))
            .collect();
        let built = batch::build(
            &change,
            input.node,
            previous,
            |l| scope.index.index_after(l, &ended),
            now,
        );
        let mut built = match built {
            Ok(built) => built,
            Err(BuildError::HeldByOther) => return Err(refused(lease.addr, "is held")),
            Err(error) => return Err(ConfigError::new(StoreError::CODEC, 500, error.to_string())),
        };
        built.lease.adopted = Some(Adopted {
            guessed: id.as_ref().is_some_and(|(_, guessed)| *guessed),
            ..lease.mark
        });
        built.lease.ends = ends;
        // The job's own row is built as if absent: the names recorded at the address stay,
        // so the worker still removes the last client's names.
        if previous.is_none()
            && let Some((row, _)) = scope.rows.get(&lease.addr)
        {
            built.lease.ddns = row.ddns.clone();
        }
        // A recorded name other than the adopted one stays recorded, as one row holds one
        // name: the worker then removes it under its DHCID, the only remover left once the
        // job made it `dhcp`, and finds the adopted name already the client's by its DHCID.
        if let Some(ddns) = ddns
            && built
                .lease
                .ddns
                .forward
                .as_ref()
                // A PTR-only adoption carries no DHCID and never replaces a recorded name.
                .is_none_or(|held| ddns.dhcid.is_some() && Some(held) == ddns.forward.as_ref())
        {
            built.lease.ddns = ddns;
        }
        let mut images = Vec::new();
        let stored = scope.rows.get(&lease.addr).map(|(_, stored)| stored);
        seal(&mut built.batch, &built.lease, stored, &mut images)?;
        scope.index.apply(built.lease.clone());
        let mut unit = built.batch;
        // Ended as the expiry service ends a row, its `cltt` kept: the index entry above,
        // built with these rows ended, already names the adopted row.
        for other in others {
            let (row, stored) = &scope.rows[&other];
            let ended = expired(row, input.node, now);
            seal(&mut unit, &ended, Some(stored), &mut images)?;
            scope.index.apply(ended);
        }
        out.push(Change {
            addr: lease.addr,
            batch: unit,
            images,
            push_seq: lease.mark.sequence,
        });
    }
    Ok(out)
}

fn refused(addr: Ipv4Addr, why: &str) -> ConfigError {
    ConfigError::new(
        INTERNAL,
        500,
        format!("the lease at {addr} {why} in the view it was admitted in"),
    )
}

/// The changes that end this job's rows at `plan.absent`: a row there that still holds its
/// address and carries the mark of one of `input`'s mirrors ends now, as the expiry service
/// ends it, so the worker removes the names Windows deleted since. The changes expect the
/// rows at the revisions `scope` read: after a refused batch, read it again and recompute.
/// Known and not fixed: a marked row whose end a later Tenko binding set is ended too.
///
/// # Errors
///
/// A row that does not encode.
pub fn end(
    scope: &mut Scope,
    input: &Input<'_>,
    plan: &Plan,
    now: Timestamp,
) -> ConfigResult<Vec<Change>> {
    scope.spend()?;
    let mut out = Vec::new();
    for addr in &plan.absent {
        let Some((row, stored)) = scope.rows.get(addr) else {
            continue;
        };
        if !marked(input, row) || !row.blocks(reuse_now(now, row.cltt)) {
            continue;
        }
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
        let mut images = Vec::new();
        seal(
            &mut batch,
            &expired(row, input.node, now),
            Some(stored),
            &mut images,
        )?;
        out.push(Change {
            addr: *addr,
            batch,
            images,
            push_seq: row.adopted.map_or(0, |mark| mark.sequence),
        });
    }
    Ok(out)
}

/// The changes that put back the rows of `job`'s lease images (each the row's key, the
/// image and its revision) in `scope` (design note section 2.6). A row still byte-equal to
/// what the job wrote, or ended since and carrying the job's mark (one of `mirrors`, the
/// image's push), gets its row from before, or is deleted when there was none, with its
/// client index entries; any other row is left and its address returned. Every image is
/// deleted, expected at its revision. `scope` serves this one call (see [`Scope`]): after a
/// refused batch, read the scope and the images left again.
///
/// # Errors
///
/// A key or row that does not decode or encode; `sys.internal` for a `scope` already used.
pub fn restore(
    scope: &mut Scope,
    job: JobId,
    mirrors: &BTreeSet<MirrorId>,
    images: &[(Bytes, TakeoverImage, Revision)],
    now: Timestamp,
) -> ConfigResult<(Vec<Change>, Vec<Ipv4Addr>)> {
    scope.spend()?;
    let (mut out, mut left) = (Vec::new(), Vec::new());
    for (key, image, revision) in images {
        let (vrf, addr) = LEASES.decode_key(key).map_err(StoreError::from)?;
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
        let image_key = (job, ImageKind::Lease, key.to_vec());
        batch.expect_typed(&TAKEOVER_IMAGES, &image_key, Some(*revision));
        batch.delete_typed(&TAKEOVER_IMAGES, &image_key);
        let current = scope.rows.get(&addr).filter(|(row, stored)| {
            TakeoverImage::row_hash(Some(&stored.value)) == image.after_hash
                // The job's row aged by the expiry service: nobody else writes a row with the
                // job's mark in a disabled scope.
                || (row.state == BindingState::Expired
                    && row.adopted.is_some_and(|mark| {
                        mirrors.contains(&mark.mirror) && mark.sequence == image.push_seq
                    }))
        });
        let Some((row, stored)) = current else {
            left.push(addr);
            out.push(Change {
                addr,
                batch,
                images: Vec::new(),
                push_seq: image.push_seq,
            });
            continue;
        };
        batch.expect_version(LEASES.name().clone(), key.clone(), Some(stored.revision));
        if let Some(bytes) = &image.before {
            let before = LEASES.decode(&bytes.0).map_err(StoreError::from)?;
            batch::stage_index(&mut batch, scope.index.index_after(&before, &[]))?;
            // The stored bytes, not a new encoding: byte-equal also for a row an older
            // release wrote.
            batch.put(LEASES.name().clone(), key.clone(), bytes.0.clone());
            // Taken first: the index keeps a row with a later `cltt`, the job's.
            scope.index.take(vrf, addr);
            scope.index.apply(before);
        } else {
            batch.delete(LEASES.name().clone(), key.clone());
            let (prefix, identity) = (row.scope, row.client.identity());
            let best = |index: &LeaseIndex| {
                index.by_client(prefix, &identity).map(|view| LeaseRef {
                    vrf: view.vrf,
                    addr: view.addr,
                })
            };
            let was = best(&scope.index);
            scope.index.take(vrf, addr);
            let target = best(&scope.index);
            if target != was {
                let update = IndexUpdate {
                    scope: prefix,
                    identity,
                    target,
                };
                batch::stage_index(&mut batch, vec![update])?;
            }
        }
        out.push(Change {
            addr,
            batch,
            images: Vec::new(),
            push_seq: image.push_seq,
        });
    }
    Ok((out, left))
}

/// The change of `lease` at its address for `client` (none: a hold row).
fn change(
    scope: &ScopeImage,
    prefix: PrefixId,
    lease: &Planned,
    client: Option<&ClientKey>,
    now: Timestamp,
) -> PendingChange {
    let hold = ClientKey {
        htype: 0,
        chaddr: HexBytes::default(),
        client_id: None,
    };
    let (client, kind, state) = match client {
        Some(client) => (client, LeaseEventKind::Granted, BindingState::Active),
        None => (&hold, LeaseEventKind::Declined, BindingState::Abandoned),
    };
    let mut change = PendingChange::new(
        kind,
        scope.vrf,
        prefix,
        lease.addr,
        client.htype,
        &client.chaddr.0,
        client.client_id.as_ref().map(|id| id.0.as_slice()),
        state,
        now,
        lease.ends,
    );
    // A name option 12 cannot hold is dropped, never cut: `tally` lists it.
    if let Some(hostname) = lease.hostname.as_deref().filter(|name| fits(Some(name))) {
        change.hostname.set(hostname.as_bytes());
    }
    change
}

/// Whether `hostname` fits option 12 (`TextBytes`) whole.
fn fits(hostname: Option<&str>) -> bool {
    !TextBytes::default().set(hostname.unwrap_or_default().as_bytes())
}

/// Sets the DDNS fields of `client`'s `change` and returns the `ddns` block its row carries
/// (design note section 2.4).
fn ddns(
    change: &mut PendingChange,
    scope: &ScopeImage,
    client: &ClientKey,
    names: &Names,
    ipam: bool,
    now: Timestamp,
) -> Option<DdnsState> {
    match names {
        Names::Adopted {
            zone,
            forward,
            reverse,
            ..
        } if !ipam => {
            change.fqdn.set(forward.to_string().as_bytes());
            change.fqdn_flags = Some(ClientFqdn::FLAG_S);
            change.ddns_policy = Some(DdnsPolicy {
                forward_zone: Some(*zone),
                ..scope.ddns.clone()
            });
            Some(DdnsState {
                forward: Some(forward.clone()),
                reverse: reverse.clone(),
                dhcid: Some(HexBytes(dhcid(client, forward))),
                last_error: None,
                updated: Some(now),
            })
        }
        Names::Ptr {
            forward,
            reverse,
            ddns,
        } if !ipam => {
            if !ddns {
                change.ddns_policy = Some(DdnsPolicy::default());
            }
            Some(DdnsState {
                forward: Some(forward.clone()),
                reverse: Some(reverse.clone()),
                dhcid: None,
                last_error: None,
                updated: Some(now),
            })
        }
        Names::None if !ipam => None,
        // A skipped name, or one IPAM keeps: the lease is adopted with DDNS off.
        _ => {
            change.ddns_policy = Some(DdnsPolicy::default());
            None
        }
    }
}

/// The pushes' leases of `scope` by address: the same client (by the pushed identifier)
/// keeps the later end, two clients give a hold row (plan section 2.15). An end is the
/// push's reception plus the source's remaining time (`expires` - `taken_at`, one clock).
///
/// # Errors
///
/// A lease at an address the scope cannot lease (outside it, its network or broadcast
/// address): the push is invalid.
fn wanted(
    input: &Input<'_>,
    scope: &ScopeImage,
    now: Timestamp,
) -> ConfigResult<BTreeMap<Ipv4Addr, Planned>> {
    let (net, first, last) = (
        IpNet::V4(scope.network),
        scope.network.network(),
        scope.network.broadcast(),
    );
    // Never cut to Tenko's maximum: a lease ending early in Tenko would give its address to
    // a second client while the first still uses it. `u32::MAX` keeps a hostile end finite.
    let longest = Duration::from_secs(u32::MAX.into());
    let mut out = BTreeMap::<Ipv4Addr, Planned>::new();
    for push in input.pushes {
        let leases = push.envelope.dhcp.leases.iter().enumerate();
        for (at, lease) in leases.filter(|(_, l)| l.scope == net) {
            let addr = match lease.ip {
                IpAddr::V4(addr) if net.contains(&lease.ip) && addr != first && addr != last => {
                    addr
                }
                _ => {
                    return Err(ConfigError::new(
                        MIRROR_INVALID,
                        422,
                        format!("the lease at {} is not an address of the scope", lease.ip),
                    )
                    .param("path", format!("dhcp.leases[{at}].ip"))
                    .param("reason", "not an address of the scope"));
                }
            };
            let (client, ends) = match lease.state {
                IrLeaseState::Active | IrLeaseState::ActiveReservation => {
                    let left = lease.expires.map_or(
                        Duration::from_secs(scope.lease.max_secs.into()),
                        |expires| {
                            expires
                                .saturating_since(push.envelope.taken_at)
                                .min(longest)
                        },
                    );
                    let ends = later(push.received, left);
                    // Run out since the push: the source's expired lease, which has no row.
                    if ends <= now {
                        continue;
                    }
                    (Some(lease.client.clone()), ends)
                }
                IrLeaseState::Declined => (
                    None,
                    later(now, Duration::from_secs(input.decline_hold_secs.into())),
                ),
                IrLeaseState::Expired | IrLeaseState::Other => continue,
            };
            let this = Planned {
                addr,
                client,
                ends,
                hostname: lease.hostname.clone(),
                mark: Adopted {
                    mirror: push.mirror,
                    sequence: push.sequence,
                    guessed: false,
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
            }
            let mut hostname = this.hostname;
            if this.ends > held.ends {
                held.ends = this.ends;
                held.mark = this.mark;
                std::mem::swap(&mut held.hostname, &mut hostname);
            }
            // The later end's host name wins; a push without one keeps the other's.
            held.hostname = held.hostname.take().or(hostname);
            if held.conflict {
                held.hostname = None;
            }
        }
    }
    Ok(out)
}

fn later(at: Timestamp, by: Duration) -> Timestamp {
    at.checked_add(by).unwrap_or(at)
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
