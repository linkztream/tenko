//! The DNS side of a DHCP takeover: the source's A, AAAA, DHCID and PTR records of an adopted
//! lease become `dhcp` records, and a rollback puts back what nobody changed since
//! (`docs/plans/windows-takeover-plan.md` section 2.8, WP14.2 design note section 2.7).
//!
//! [`ZoneService::stage_adopt`] stages, into the takeover job's batch, the conversion of the
//! names of a chunk of leases and the before-image of every RRset it changes
//! (`migrate.takeover_images`, written "expect absent": the first before-image wins). It
//! passes over two refusals of the write path ([`super::records`]): a change of a `transfer`
//! RRset, and a `dhcp` RRset beside `transfer` or `dynamic` data. The takeover is the frozen
//! names' intended end, so it converts whole RRsets and nothing else:
//!
//! | At the lease's name | Result |
//! |---|---|
//! | Nothing | [`Adoption::Absent`] |
//! | Outside the zone, or at its apex | skipped `foreign_name` |
//! | In a child zone Tenko serves, or at or below an NS set of the zone | skipped `below_delegation` |
//! | A CNAME | skipped `cname` |
//! | Any type beside A, AAAA and DHCID | skipped `mixed_name` |
//! | No DHCID | skipped `no_dhcid` |
//! | No A (AAAA) RRset holding the lease's address and no other | skipped `other_addresses` |
//! | The A (AAAA) or the DHCID of an origin other than `transfer`, `dynamic` or `dhcp` | skipped `origin` |
//! | Otherwise | the A (AAAA) and the DHCID become `dhcp`, the DHCID Tenko's; the PTR where [`crate::placement::ptr_place`] puts it, when it names the lease's name alone |
//!
//! Each RRset keeps its TTL, and loses the key and principal of the update that wrote it.
//! A zone that would be written while it is signed refuses the whole chunk
//! (`migrate.takeover.signed_zone`). Each zone the chunk changes gets one serial step with
//! its journal entry, and the batch expects the zone row as read. A re-run finds the RRsets
//! it wrote by their image and writes nothing; an RRset a privileged update changed since is
//! adopted again, its first before-image kept. The owner row of every name it converts
//! (`dns.name_owners`) is deleted in the same batch, with its image: an adopted name belongs
//! to its lease, so only privileged principals change it from then on.
//!
//! [`ZoneService::stage_restore`] stages the compensation of RRsets: one still byte-equal to
//! what the takeover wrote gets its before-image back, byte for byte; one changed or deleted
//! since (Windows' update, a person) is left and its name returned for the restore's audit.
//! A name's owner row comes back, byte for byte, only when none of the name's RRsets is left.
//! The images restored or left are deleted in the same batch.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use tenko_core::{
    JobId, RequestCtx, Revision, TableName,
    dns::{
        DnsName, DnssecMode, NameOwnerKey, Origin, Rdata, RecordData, RrSet, RrSetKey, Rtype,
        ScopeName, Zone, ZoneId, ZoneKind,
        tables::{NAME_OWNERS, RRSETS, ZONES},
    },
    ipam::Stamp,
    migrate::{
        ImageKind, TakeoverImage,
        codes::{TAKEOVER_SIGNED_ZONE, skip},
        tables::TAKEOVER_IMAGES,
    },
    serde_util::HexBytes,
};
use tenko_store::{Mutation, ReadView, ReadViewExt as _, Versioned, WriteBatch};

use super::{
    ZoneError, ZoneResult, ZoneService, journal,
    records::{self, Diff},
    stage_change, stage_put,
};
use crate::placement::{self, Zones};

/// The DHCID record type (RFC 4701).
const DHCID: Rtype = Rtype(49);

/// One adopted lease's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseName {
    /// The lease's address.
    pub addr: IpAddr,
    /// The name, by the takeover's name rule, in the scope's forward zone.
    pub name: DnsName,
    /// Tenko's DHCID of the lease row's client at `name` (RFC 4701 RDATA).
    pub dhcid: Vec<u8>,
}

/// What [`ZoneService::stage_adopt`] did with a lease's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Adoption {
    /// The A or AAAA and the DHCID are `dhcp`; so is the PTR at `reverse` when there is one.
    Adopted {
        /// The PTR's owner name.
        reverse: Option<DnsName>,
    },
    /// Nothing stands at the name.
    Absent,
    /// Not adopted, with the reason (one of `migrate.skip.*`).
    Skipped(&'static str),
}

/// A stored RRset with its encoded value and revision.
struct Stored {
    set: RrSet,
    bytes: Bytes,
    revision: Revision,
}

impl Stored {
    fn decode(versioned: Versioned) -> ZoneResult<Self> {
        Ok(Self {
            set: RRSETS.decode(&versioned.value)?,
            bytes: versioned.value,
            revision: versioned.revision,
        })
    }
}

fn stored(view: &dyn ReadView, key: &RrSetKey) -> ZoneResult<Option<Stored>> {
    view.get(RRSETS.name(), &RRSETS.key(key))?
        .map(Stored::decode)
        .transpose()
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

fn rrset_key(zone: ZoneId, name: &DnsName, rtype: Rtype) -> RrSetKey {
    RrSetKey {
        zone,
        scope: ScopeName::DEFAULT,
        name: name.clone(),
        rtype,
    }
}

/// Refuses a zone the takeover may not write: a signed one, whose signatures cover the
/// records, or one that is not primary.
fn writable(zone: &Zone) -> ZoneResult<()> {
    if zone.dnssec.mode != DnssecMode::Off {
        return Err(ZoneError::new(
            TAKEOVER_SIGNED_ZONE,
            409,
            format!("{}: a takeover adopts no name in a signed zone", zone.name),
        )
        .param("zone", zone.name.as_str()));
    }
    if zone.kind != ZoneKind::Primary {
        return Err(ZoneError::zone_invalid(
            "kind",
            "a takeover adopts names only in a primary zone",
        ));
    }
    Ok(())
}

/// What a takeover converts: the source's frozen and updated names, and its own on a re-run.
fn adoptable(origin: Origin) -> bool {
    matches!(origin, Origin::Transfer | Origin::Dynamic | Origin::Dhcp)
}

/// One chunk's adoption while it is planned.
struct Plan<'a> {
    view: &'a dyn ReadView,
    zones: Zones,
    frozen: &'a BTreeSet<ZoneId>,
    job: JobId,
    push_seq: u64,
    stamp: Stamp,
    batch: &'a mut WriteBatch,
    diffs: BTreeMap<ZoneId, Vec<Diff>>,
    /// The names whose owner the chunk cleared.
    owners: BTreeSet<NameOwnerKey>,
}

impl Plan<'_> {
    fn adopt(&mut self, zone: &Zone, lease: &LeaseName) -> ZoneResult<Adoption> {
        let name = &lease.name;
        if name == &zone.name || !name.is_subdomain_of(&zone.name) {
            return Ok(Adoption::Skipped(skip::FOREIGN_NAME));
        }
        if self
            .zones
            .answering(name)
            .is_some_and(|holder| holder.id != zone.id)
            || self.delegated(zone, name)?
        {
            return Ok(Adoption::Skipped(skip::BELOW_DELEGATION));
        }
        let range = super::rrset_range(zone.id, Some(&ScopeName::DEFAULT), Some(name));
        let sets = (self.view.scan(RRSETS.name(), range, usize::MAX, false)?)
            .into_iter()
            .map(|(_, versioned)| Stored::decode(versioned))
            .collect::<ZoneResult<Vec<_>>>()?;
        if sets.is_empty() {
            return Ok(Adoption::Absent);
        }
        let (family, address) = match lease.addr {
            IpAddr::V4(address) => (Rtype::A, RecordData::A { address }),
            IpAddr::V6(address) => (Rtype::AAAA, RecordData::Aaaa { address }),
        };
        let find = |rtype: Rtype| sets.iter().find(|stored| stored.set.rtype == rtype);
        let skipped = if find(Rtype::CNAME).is_some() {
            Some(skip::CNAME)
        } else if sets
            .iter()
            .any(|stored| ![Rtype::A, Rtype::AAAA, DHCID].contains(&stored.set.rtype))
        {
            Some(skip::MIXED_NAME)
        } else if find(DHCID).is_none() {
            Some(skip::NO_DHCID)
        } else if find(family).is_none_or(|stored| stored.set.rdata != [Rdata::from_data(&address)])
        {
            Some(skip::OTHER_ADDRESSES)
        } else if [family, DHCID]
            .into_iter()
            .any(|rtype| find(rtype).is_some_and(|stored| !adoptable(stored.set.origin)))
        {
            Some(skip::ORIGIN)
        } else {
            None
        };
        if let Some(code) = skipped {
            return Ok(Adoption::Skipped(code));
        }
        let tenko = Rdata::from_data(&RecordData::Unknown {
            rtype: DHCID,
            data: HexBytes(lease.dhcid.clone()),
        });
        for stored in &sets {
            match stored.set.rtype {
                DHCID => self.convert(stored, vec![tenko.clone()])?,
                rtype if rtype == family => self.convert(stored, stored.set.rdata.clone())?,
                _ => {}
            }
        }
        Ok(Adoption::Adopted {
            reverse: self.ptr(lease)?,
        })
    }

    /// Whether an NS set of `zone` stands at `name` or between it and the apex.
    fn delegated(&self, zone: &Zone, name: &DnsName) -> ZoneResult<bool> {
        let mut at = Some(name.clone());
        while let Some(owner) = at.filter(|owner| owner != &zone.name) {
            let key = RRSETS.key(&rrset_key(zone.id, &owner, Rtype::NS));
            if self.view.get(RRSETS.name(), &key)?.is_some() {
                return Ok(true);
            }
            at = owner.parent();
        }
        Ok(false)
    }

    /// Converts the PTR of the lease's address where Tenko answers it from, when it names
    /// the lease's name and nothing else; its owner name.
    fn ptr(&mut self, lease: &LeaseName) -> ZoneResult<Option<DnsName>> {
        let view = self.view;
        let rows = |key: &RrSetKey| -> ZoneResult<Option<Vec<RecordData>>> {
            Ok(match view.get_typed(&RRSETS, key)? {
                Some((set, _)) => Some(set.records()?),
                None => None,
            })
        };
        let place = placement::ptr_place(
            &rows,
            &self.zones,
            self.frozen,
            lease.addr,
            &ScopeName::DEFAULT,
        )?;
        let Ok((zone, owner)) = place else {
            return Ok(None);
        };
        let target = Rdata::from_data(&RecordData::Ptr {
            target: lease.name.clone(),
        });
        let Some(ptr) = stored(view, &rrset_key(zone, &owner, Rtype::PTR))?
            .filter(|ptr| adoptable(ptr.set.origin) && ptr.set.rdata == [target])
        else {
            return Ok(None);
        };
        if let Some(zone) = self.zones.get(zone) {
            writable(zone)?;
        }
        self.convert(&ptr, ptr.set.rdata.clone())?;
        Ok(Some(owner))
    }

    /// Stages `old` as a `dhcp` RRset of `rdata` with its image, and clears the name's owner.
    fn convert(&mut self, old: &Stored, rdata: Vec<Rdata>) -> ZoneResult<()> {
        let key = old.set.key();
        let encoded = RRSETS.key(&key);
        let found = self.view.get_typed(
            &TAKEOVER_IMAGES,
            &(self.job, ImageKind::RrSet, encoded.to_vec()),
        )?;
        // A re-run finds its own write unchanged and leaves it.
        if found
            .as_ref()
            .is_some_and(|(image, _)| image.after_hash.0 == sha256(&old.bytes))
        {
            return Ok(());
        }
        let first = found.is_none();
        let new = RrSet {
            rdata,
            origin: Origin::Dhcp,
            key: None,
            principal: None,
            updated: self.stamp.clone(),
            ..old.set.clone()
        };
        stage_put(self.batch, Some((&old.set, old.revision)), &new)?;
        let after = RRSETS.encode(&new)?;
        self.image(ImageKind::RrSet, &encoded, found, Some(&old.bytes), &after)?;
        self.clear_owner(&key, first)?;
        self.diffs.entry(key.zone).or_default().push(Diff {
            key,
            before: Some(old.set.clone()),
            after: Some(new),
        });
        Ok(())
    }

    /// Deletes the owner row of the name of `key`, once per name: an adopted name belongs to
    /// its lease, and whoever owned it changes its `dhcp` records no more (plan section 2.8).
    /// `first` says the name is adopted for the first time; on an adoption again an owner
    /// row found was written since, so the name had none before.
    fn clear_owner(&mut self, key: &RrSetKey, first: bool) -> ZoneResult<()> {
        let owner = NameOwnerKey {
            zone: key.zone,
            scope: key.scope.clone(),
            name: key.name.clone(),
        };
        let encoded = NAME_OWNERS.key(&owner);
        if !self.owners.insert(owner) {
            return Ok(());
        }
        let Some(row) = self.view.get(NAME_OWNERS.name(), &encoded)? else {
            return Ok(());
        };
        let found = self.view.get_typed(
            &TAKEOVER_IMAGES,
            &(self.job, ImageKind::Owner, encoded.to_vec()),
        )?;
        self.batch.expect_version(
            NAME_OWNERS.name().clone(),
            encoded.clone(),
            Some(row.revision),
        );
        self.batch
            .delete(NAME_OWNERS.name().clone(), encoded.clone());
        let before = first.then_some(&row.value);
        self.image(ImageKind::Owner, &encoded, found, before, &[])
    }

    /// Stages the image of a row at `key` the chunk changes from `before` to `after` (empty:
    /// deleted). The first before-image wins: an adoption again keeps `found`'s and records
    /// its own write.
    fn image(
        &mut self,
        kind: ImageKind,
        key: &Bytes,
        found: Option<(TakeoverImage, Revision)>,
        before: Option<&Bytes>,
        after: &[u8],
    ) -> ZoneResult<()> {
        let image_key = (self.job, kind, key.to_vec());
        let (before, expect) = match found {
            Some((image, revision)) => (image.before, Some(revision)),
            None => (before.map(|bytes| HexBytes(bytes.to_vec())), None),
        };
        let image = TakeoverImage {
            before,
            after_hash: HexBytes(sha256(after)),
            push_seq: self.push_seq,
        };
        self.batch
            .expect_typed(&TAKEOVER_IMAGES, &image_key, expect);
        self.batch.put_typed(&TAKEOVER_IMAGES, &image_key, &image)?;
        Ok(())
    }
}

/// An image read for its restore, with its delete staged.
struct Taken {
    image: TakeoverImage,
    current: Option<Versioned>,
    /// The row is still what the takeover wrote (absent for a deletion).
    unchanged: bool,
}

/// Reads the image of the row at `key` in `table` and the row, and stages the image's
/// delete; none when there is no image (restored before a crash).
fn take(
    view: &dyn ReadView,
    batch: &mut WriteBatch,
    (job, kind): (JobId, ImageKind),
    table: &TableName,
    key: &Bytes,
) -> ZoneResult<Option<Taken>> {
    let image_key = (job, kind, key.to_vec());
    let Some((image, revision)) = view.get_typed(&TAKEOVER_IMAGES, &image_key)? else {
        return Ok(None);
    };
    batch.expect_typed(&TAKEOVER_IMAGES, &image_key, Some(revision));
    batch.delete_typed(&TAKEOVER_IMAGES, &image_key);
    let current = view.get(table, key)?;
    let bytes = current.as_ref().map_or(&[][..], |row| &row.value[..]);
    Ok(Some(Taken {
        unchanged: sha256(bytes) == image.after_hash.0,
        image,
        current,
    }))
}

impl ZoneService {
    /// Stages the adoption of the names of `leases` in the forward zone `zone` into `batch`,
    /// planned on `view`, for the takeover job `job` from the push `push_seq` (the module's
    /// rules); `frozen` are the RFC 2317 zones IPAM keeps no longer, as the DDNS worker reads
    /// them. One result per lease, in order. On an error the batch is the caller's to drop.
    ///
    /// # Errors
    ///
    /// `dns.zone.not_found`, `migrate.takeover.signed_zone`, `dns.zone.invalid` for a zone
    /// that is not primary, `sys.internal` when `batch` already appends to the journal of a
    /// zone it changes, or the store's error.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one chunk of a job's step"
    )]
    pub fn stage_adopt(
        &self,
        view: &dyn ReadView,
        cx: &RequestCtx,
        (job, push_seq): (JobId, u64),
        zone: ZoneId,
        frozen: &BTreeSet<ZoneId>,
        leases: &[LeaseName],
        batch: &mut WriteBatch,
    ) -> ZoneResult<Vec<Adoption>> {
        let forward = Self::zone(view, zone)?.zone;
        writable(&forward)?;
        let mut plan = Plan {
            view,
            zones: Zones::new(Self::zones(view)?.into_iter().map(|row| row.zone)),
            frozen,
            job,
            push_seq,
            stamp: Stamp::new(cx.now, cx.principal.clone()),
            batch,
            diffs: BTreeMap::new(),
            owners: BTreeSet::new(),
        };
        let adoptions = leases
            .iter()
            .map(|lease| plan.adopt(&forward, lease))
            .collect::<ZoneResult<_>>()?;
        let Plan { diffs, batch, .. } = plan;
        self.stage_steps(view, cx, diffs, batch)?;
        Ok(adoptions)
    }

    /// Stages the compensation of the names of `keys` that the takeover job `job` changed
    /// (the module's rules) into `batch`, planned on `view`: each name's A, AAAA, DHCID and PTR
    /// images whichever of its keys is named, so a chunk may split a name's keys, and its owner
    /// row, put back only when none of the name's RRsets is left. Returns the names left,
    /// sorted; an RRset or owner without an image (restored before a crash) is passed over.
    ///
    /// # Errors
    ///
    /// `sys.internal` when `batch` already appends to the journal of a zone it changes, or
    /// the store's error.
    pub fn stage_restore(
        &self,
        view: &dyn ReadView,
        cx: &RequestCtx,
        job: JobId,
        keys: &[RrSetKey],
        batch: &mut WriteBatch,
    ) -> ZoneResult<Vec<DnsName>> {
        let mut names: BTreeMap<NameOwnerKey, BTreeSet<RrSetKey>> = BTreeMap::new();
        for key in keys {
            let owner = NameOwnerKey {
                zone: key.zone,
                scope: key.scope.clone(),
                name: key.name.clone(),
            };
            let sets = names.entry(owner).or_default();
            sets.insert(key.clone());
            sets.extend(
                [Rtype::A, Rtype::AAAA, DHCID, Rtype::PTR].map(|rtype| RrSetKey {
                    rtype,
                    ..key.clone()
                }),
            );
        }
        let mut diffs: BTreeMap<ZoneId, Vec<Diff>> = BTreeMap::new();
        let mut left = BTreeSet::new();
        for (owner, sets) in names {
            let mut kept = true;
            for key in sets {
                let encoded = RRSETS.key(&key);
                let Some(taken) = take(
                    view,
                    batch,
                    (job, ImageKind::RrSet),
                    RRSETS.name(),
                    &encoded,
                )?
                else {
                    continue;
                };
                if !taken.unchanged {
                    left.insert(key.name.clone());
                    kept = false;
                    continue;
                }
                let current = taken.current.map(Stored::decode).transpose()?;
                let before = match &taken.image.before {
                    Some(bytes) => Some(RRSETS.decode(&bytes.0)?),
                    None => None,
                };
                let old = current
                    .as_ref()
                    .map(|current| (&current.set, current.revision));
                stage_change(batch, &key, old, before.as_ref())?;
                // The stored bytes, not a new encoding: byte-equal also for a row an older
                // release wrote.
                if let (Some(bytes), Some(Mutation::Put { value, .. })) = (
                    taken.image.before,
                    batch.mutations.iter_mut().rev().find(|mutation| {
                        matches!(mutation, Mutation::Put { table, key, .. } if table == RRSETS.name() && *key == encoded)
                    }),
                ) {
                    *value = bytes.0.into();
                }
                diffs.entry(key.zone).or_default().push(Diff {
                    key,
                    before: current.map(|current| current.set),
                    after: before,
                });
            }
            // A name left is no longer the takeover's to judge: its owner stays as it is now.
            let encoded = NAME_OWNERS.key(&owner);
            if let Some(taken) = take(
                view,
                batch,
                (job, ImageKind::Owner),
                NAME_OWNERS.name(),
                &encoded,
            )? && kept
                && taken.unchanged
                && let Some(bytes) = taken.image.before
            {
                let revision = taken.current.map(|row| row.revision);
                batch.expect_version(NAME_OWNERS.name().clone(), encoded.clone(), revision);
                batch.put(NAME_OWNERS.name().clone(), encoded, bytes.0);
            }
        }
        self.stage_steps(view, cx, diffs, batch)?;
        Ok(left.into_iter().collect())
    }

    /// One serial step with its journal entry per zone whose served data `diffs` change,
    /// and the expectation of each zone row.
    fn stage_steps(
        &self,
        view: &dyn ReadView,
        cx: &RequestCtx,
        diffs: BTreeMap<ZoneId, Vec<Diff>>,
        batch: &mut WriteBatch,
    ) -> ZoneResult<()> {
        let stamp = Stamp::new(cx.now, cx.principal.clone());
        let appended = journal::appended_scopes(batch);
        for (id, diffs) in diffs {
            let row = Self::zone(view, id)?;
            batch.expect_typed(&ZONES, &id, Some(row.revision));
            let (removed, added) = records::journal_diff(diffs.iter());
            if removed.is_empty() && added.is_empty() {
                continue;
            }
            // A second step from the same SOA would write its journal entry at the same key,
            // and the first change would be lost to IXFR.
            if appended.iter().any(|(zone, _)| *zone == id) {
                return Err(ZoneError::new(
                    tenko_core::error::codes::INTERNAL,
                    500,
                    format!("the batch already holds a change of zone {}", row.zone.name),
                ));
            }
            records::stage_serial_step(
                batch,
                view,
                &row.zone,
                &ScopeName::DEFAULT,
                &stamp,
                self.config.journal,
                removed,
                added,
            )?;
        }
        Ok(())
    }
}
