//! The act that makes open names static (`POST /dns/zones/{id}/make-static`, `docs/dns.md`
//! section 10.7). A record set with the origin `ad` and no owner is open: the computer account
//! that is called like the name takes it in a zone with name ownership. A flip of 0.0.12 or
//! 0.0.13, an approved Windows import and a released owner leave such sets.
//!
//! | The RRset | After the act |
//! |---|---|
//! | `ad`, at a name with an owner | `dynamic`: the owner's, who could change it before |
//! | Every other `ad` | `manual`, without a key and a principal |
//! | `dynamic`, at a name without an owner | `manual` like that, only when the request says `dynamic` and the name holds no DHCID (its DHCP server's); else it stays and `left` counts it |
//! | Every other | unchanged, `dynamic` at a locator or wildcard name too, which keeps no owner |
//!
//! An owner whose hold runs or has ended counts as none. The zone serves the same records
//! before and after, so the serial and the journal stay.
//!
//! The write closes the list that a person read: it names that list's digest, and it expects
//! each listed RRset and each listed name's owner as the plan read them, an absent owner too.
//! A set that changed, or a name that got an owner, makes it plan again, and the new list has
//! another digest. One write takes the first sets in the order of their keys, within
//! [`super::FLIP_MAX`], [`super::FLIP_MAX_RECORDS`], [`super::FLIP_MAX_BYTES`] and the store's
//! batch; `more` counts the rest for the next one.

use tenko_core::{
    ObjectRef, Principal, RequestCtx, Revision, SystemComponent,
    audit::{AuditDraft, Digest},
    codec::cbor::canonical_sha256,
    dns::{
        MadeStatic, NameOwner, NameOwnerKey, Origin, RrSet, RrSetKey, Zone, ZoneId, ZoneKind,
        ZoneMakeStatic, ZoneMakeStaticReport, audit, codes,
        tables::{NAME_OWNERS, RRSETS, ZONES},
    },
    ipam::Stamp,
};
use tenko_store::{ReadView, ReadViewExt, WriteBatch};

use super::{
    DHCID, FLIP_MAX, FLIP_MAX_BYTES, FLIP_MAX_RECORDS, Planned, ZoneError, ZoneResult, ZoneService,
    blocking, check_kind, each, ownership, stage_put,
};

/// The names an audit record lists; `unlisted` counts the rest.
const AUDITED_NAMES: usize = 100;

/// What one RRset adds to the store's batch besides its stored value and its key: the names of
/// the tables, two counters, two revisions, a longer origin and a longer stamp. An upper bound:
/// [`plan`] asserts it.
const PER_SET: usize = 256;

/// What one write still takes.
struct Room {
    sets: usize,
    records: usize,
    bytes: usize,
    batch: usize,
}

impl Room {
    /// Takes an RRset of `stored` bytes under a key of `key` bytes, or closes the room: the
    /// sets after one that did not fit wait too, so that a write takes the first ones. A `first`
    /// set is always taken, or a set past the bounds could never be closed.
    ///
    /// The batch is measured from what the store holds, not from what is written: a stamp has
    /// another length in the write than in the dry run, and both must list the same sets.
    fn takes(&mut self, records: usize, stored: usize, key: usize, first: bool) -> bool {
        let left = |(room, takes): (usize, usize)| room.checked_sub(takes);
        // Its key stands in the batch twice, and once more for the owner of its name.
        let batch = stored + 3 * key + PER_SET;
        let next = [
            (self.sets, 1),
            (self.records, records),
            (self.bytes, stored),
            (self.batch, batch),
        ]
        .map(left);
        let [Some(sets), Some(records), Some(bytes), Some(batch)] = next else {
            self.sets = 0;
            return first;
        };
        *self = Self {
            sets,
            records,
            bytes,
            batch,
        };
        true
    }
}

/// The name the scan stands at, with its owner's row.
struct Node {
    key: NameOwnerKey,
    owner: Option<(NameOwner, Revision)>,
    /// Whether the batch expects the owner's row already.
    expected: bool,
}

/// Whether an approved Windows import wrote an `ad` RRset: the job engine runs an import, and
/// a person's request everything else that writes the origin `ad`.
fn is_imported(rrset: &RrSet) -> bool {
    rrset.origin == Origin::Ad
        && matches!(
            rrset.updated.by,
            Principal::System {
                component: SystemComponent::Jobs,
                ..
            }
        )
}

/// The digest of a list: the zone, the form, and each set's scope, name, type, TTL, data and
/// outcome.
fn digest(zone: ZoneId, dynamic: bool, sets: &[MadeStatic]) -> ZoneResult<String> {
    let sets: Vec<_> = sets
        .iter()
        .map(|MadeStatic { rrset, owner, .. }| {
            (
                &rrset.scope,
                &rrset.name,
                rrset.rtype,
                rrset.ttl,
                &rrset.rdata,
                owner,
            )
        })
        .collect();
    Ok(Digest(canonical_sha256(&(zone, dynamic, sets))?).to_string())
}

/// The refusal of a write that did not close the list `digest`, which stands now.
fn changed(zone: ZoneId, digest: &str, detail: &str) -> ZoneError {
    ZoneError::new(codes::ZONE_MAKE_STATIC_CHANGED, 409, detail)
        .param("id", zone.to_string())
        .param("digest", digest)
}

/// Lists the open RRsets of the zone in one report and stages their change into `batch`, as
/// many as one write takes; `batch_bytes` is what the store takes in one batch.
fn list(
    view: &dyn ReadView,
    zone: &Zone,
    make: &ZoneMakeStatic,
    stamp: &Stamp,
    (batch, batch_bytes): (&mut WriteBatch, usize),
) -> ZoneResult<ZoneMakeStaticReport> {
    let mut report = ZoneMakeStaticReport {
        zone: zone.id,
        dry_run: make.dry_run,
        rrsets: 0,
        to_owner: 0,
        imported: 0,
        left: 0,
        more: 0,
        digest: String::new(),
        sets: Vec::new(),
        revision: None,
    };
    let mut room = Room {
        sets: FLIP_MAX,
        records: FLIP_MAX_RECORDS,
        bytes: FLIP_MAX_BYTES,
        // A quarter is left for the job's own rows, as an import leaves it.
        batch: batch_bytes / 4 * 3,
    };
    let mut node: Option<Node> = None;
    each(view, zone.id, |key, stored, rrset, revision| {
        if !matches!(rrset.origin, Origin::Ad | Origin::Dynamic) {
            return Ok(true);
        }
        if node
            .as_ref()
            .is_none_or(|at| at.key.name != rrset.name || at.key.scope != rrset.scope)
        {
            let key = ownership::owner_key(zone.id, &rrset.scope, &rrset.name);
            node = Some(Node {
                owner: view.get_typed(&NAME_OWNERS, &key)?,
                key,
                expected: false,
            });
        }
        let Some(node) = node.as_mut() else {
            return Ok(true);
        };
        let owner = node
            .owner
            .as_ref()
            .map(|(owner, _)| owner)
            .filter(|owner| owner.hold_until.is_none());
        if rrset.origin == Origin::Dynamic {
            if owner.is_some() || ownership::keeps_no_owner(&zone.name, &rrset.name) {
                return Ok(true);
            }
            if !make.dynamic || holds_dhcid(view, &rrset)? {
                report.left += 1;
                return Ok(true);
            }
        }
        if !room.takes(rrset.rdata.len(), stored, key.len(), report.sets.is_empty()) {
            report.more += 1;
            return Ok(true);
        }
        let mut next = rrset.clone();
        next.updated = stamp.clone();
        if owner.is_some() {
            next.origin = Origin::Dynamic;
            report.to_owner += 1;
        } else {
            next.origin = Origin::Manual;
            (next.key, next.principal) = (None, None);
            report.rrsets += 1;
        }
        report.imported += u32::from(is_imported(&rrset));
        stage_put(batch, Some((&rrset, revision)), &next)?;
        if !node.expected {
            let read = node.owner.as_ref().map(|(_, revision)| *revision);
            batch.expect_typed(&NAME_OWNERS, &node.key, read);
            node.expected = true;
        }
        report.sets.push(MadeStatic {
            owner: owner.map(|owner| owner.principal.clone()),
            rrset,
            revision,
        });
        Ok(true)
    })?;
    report.digest = digest(zone.id, make.dynamic, &report.sets)?;
    Ok(report)
}

/// Plans the act or its dry run, which writes nothing.
fn plan(
    view: &dyn ReadView,
    cx: &RequestCtx,
    id: ZoneId,
    make: &ZoneMakeStatic,
    batch_bytes: usize,
) -> ZoneResult<Planned<ZoneMakeStaticReport>> {
    let row = ZoneService::zone(view, id)?;
    let zone = row.zone;
    check_kind(&zone, ZoneKind::Primary)?;
    if make.dynamic && zone.update.kerberos.is_none() {
        return Err(ownership::owner_off(&zone));
    }
    let stamp = Stamp::new(cx.now, cx.principal.clone());
    let mut batch = WriteBatch::for_request(cx);
    batch.expect_typed(&ZONES, &id, Some(row.revision));
    let report = list(view, &zone, make, &stamp, (&mut batch, batch_bytes))?;
    if make.dry_run {
        return Ok(Planned::nothing(report));
    }
    if make.approve.as_ref() != Some(&report.digest) {
        return Err(changed(
            id,
            &report.digest,
            "the names to make static are not the ones approved: the zone changed since the list was read; read it again",
        ));
    }
    if report.sets.is_empty() {
        return Ok(Planned::nothing(report));
    }
    batch.audit(audited(cx, &zone, make, &report));
    debug_assert!(
        report.sets.len() == 1 || batch.payload_size() <= batch_bytes,
        "the room of one write is measured too large"
    );
    let summary = format!(
        "make {} open RRsets of zone {} static",
        report.sets.len(),
        zone.name
    );
    Ok(Planned::write(
        report,
        batch,
        summary,
        vec![ObjectRef::from(id)],
    ))
}

/// Whether the name of `rrset` holds a DHCID: its DHCP server's name.
fn holds_dhcid(view: &dyn ReadView, rrset: &RrSet) -> ZoneResult<bool> {
    let key = RrSetKey {
        rtype: DHCID,
        ..rrset.key()
    };
    Ok(view.get_typed(&RRSETS, &key)?.is_some())
}

/// The audit record of the write.
fn audited(
    cx: &RequestCtx,
    zone: &Zone,
    make: &ZoneMakeStatic,
    report: &ZoneMakeStaticReport,
) -> AuditDraft {
    let names: Vec<String> = report
        .sets
        .iter()
        .take(AUDITED_NAMES)
        .map(|set| format!("{}/{}", set.rrset.name, set.rrset.rtype))
        .collect();
    AuditDraft::success(audit::ZONE_MAKE_STATIC, vec![ObjectRef::from(zone.id)])
        .with_source_ip(cx.source_ip)
        .with_context("name", zone.name.as_str())
        .with_context("dynamic", make.dynamic.to_string())
        .with_context("digest", report.digest.clone())
        .with_context("rrsets", report.rrsets.to_string())
        .with_context("to_owner", report.to_owner.to_string())
        .with_context("imported", report.imported.to_string())
        .with_context("left", report.left.to_string())
        .with_context("more", report.more.to_string())
        .with_context("unlisted", (report.sets.len() - names.len()).to_string())
        .with_context("names", names.join(", "))
}

impl ZoneService {
    /// Makes the names static that a flip of 0.0.12 or 0.0.13, an approved Windows import or
    /// a released owner left open (the module's rules); a dry run lists them. Audited as
    /// `dns.zone.make_static`.
    ///
    /// # Errors
    ///
    /// `dns.zone.invalid` naming `approve` for a write without one, `dns.zone.not_found`,
    /// `dns.zone.flip.not_primary`, `dns.zone.flip.catalog`, `dns.owner.off` for `dynamic` in a
    /// zone without Kerberos settings, `dns.zone.make_static.changed` with the `digest` that
    /// stands now when the approved list is not the one the zone has (or the job engine answers
    /// with an earlier job of the idempotency key of `cx`), [`super::FLIP_BUSY`], or a store or
    /// job error.
    pub async fn make_static(
        &self,
        cx: &RequestCtx,
        id: ZoneId,
        make: &ZoneMakeStatic,
    ) -> ZoneResult<ZoneMakeStaticReport> {
        if !make.dry_run && make.approve.is_none() {
            return Err(ZoneError::zone_invalid(
                "approve",
                "a write names the `digest` of the list it closes, which a dry run answers",
            ));
        }
        let permit = self.flips.take(make.dry_run)?;
        let batch_bytes = self.store.max_batch_bytes();
        let (mut report, written) = self
            .execute_async(cx, |view| {
                let (cx, make) = (cx.clone(), make.clone());
                blocking(&permit, move || {
                    plan(view.as_ref(), &cx, id, &make, batch_bytes)
                })
            })
            .await?;
        if written.is_some_and(|written| written.replayed) {
            return Err(changed(
                id,
                &report.digest,
                "an earlier request used this idempotency key, and this one wrote nothing; send it again with another key",
            ));
        }
        report.revision = written.map(|written| written.revision);
        Ok(report)
    }
}
