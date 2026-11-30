//! Access lists (`dns.acls`): named lists of prefixes, TSIG keys and `any` for transfers,
//! updates and queries; the first entry that matches decides.
//!
//! A list has a unique name (1 to 64 characters, compared without case) and at most
//! [`MAX_ENTRIES`] entries. A list named by a zone (transfer or update policy) or by a view
//! (its recursion access list) cannot be deleted (`dns.acl.in_use`). Every change is an inline job with its `dns.acl.*` audit
//! record.

use tenko_core::{
    ObjectRef, RequestCtx, Revision,
    audit::{AuditAction, AuditDraft},
    dns::{
        Acl, AclEntry, AclId, TransferPolicy, View, Zone, audit, codes,
        tables::{ACLS, VIEWS, ZONES},
    },
    error::codes as sys,
    migrate::codes::{RUN_ACL, RUN_TRANSFER},
};
use tenko_store::{KeyRange, ReadView, ReadViewExt, WriteBatch};

use super::{Planned, Written, ZoneError, ZoneResult, ZoneService, check_expect};
use crate::xfr::access::{run_exception, run_hosts};

/// Entries one list holds at most.
pub const MAX_ENTRIES: usize = 1_000;

/// A new access list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAcl {
    /// A unique name.
    pub name: String,
    /// The entries, in order.
    pub entries: Vec<AclEntry>,
    /// Free text.
    pub description: Option<String>,
}

/// Changes to an access list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AclChange {
    /// The name.
    pub name: Option<String>,
    /// The entries.
    pub entries: Option<Vec<AclEntry>>,
    /// Free text; an empty string clears it.
    pub description: Option<String>,
}

/// An access list as read, with what names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclRow {
    /// The list.
    pub acl: Acl,
    /// The zones and views that name it (`zone:<name>`, `view:<name>`).
    pub used_by: Vec<String>,
    /// The revision of the row.
    pub revision: Revision,
}

fn invalid(field: &str, reason: &str) -> ZoneError {
    ZoneError::new(sys::INVALID_VALUE, 400, format!("{field}: {reason}"))
        .param("field", field)
        .param("reason", reason)
}

fn check(acl: &Acl) -> ZoneResult<()> {
    let name = acl.name.as_str();
    if name.trim() != name || name.is_empty() || name.chars().count() > 64 {
        return Err(invalid(
            "name",
            "1 to 64 characters without surrounding spaces",
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(invalid("name", "control characters are not allowed"));
    }
    if acl.entries.len() > MAX_ENTRIES {
        return Err(invalid(
            "entries",
            "an access list has at most 1000 entries",
        ));
    }
    // WP13.0: the rules of an entry (the principal pattern of a Kerberos entry).
    for entry in &acl.entries {
        entry
            .validate()
            .map_err(|problem| invalid("entries", &problem.to_string()))?;
    }
    Ok(())
}

fn not_found(id: AclId) -> ZoneError {
    ZoneError::new(
        codes::ACL_NOT_FOUND,
        404,
        format!("access list {id} does not exist"),
    )
    .param("id", id.to_string())
}

fn names_acl(zone: &Zone, id: AclId) -> bool {
    zone.transfer.allow.contains(&id) || zone.update.allowed.contains(&id)
}

/// Whether `new` holds an entry `old` does not.
fn adds(new: &[AclEntry], old: &[AclEntry]) -> bool {
    new.iter().any(|entry| !old.contains(entry))
}

impl ZoneService {
    /// Every access list, by name.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn acls(view: &dyn ReadView) -> ZoneResult<Vec<AclRow>> {
        let zones: Vec<Zone> = view
            .scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?
            .into_iter()
            .map(|(_, zone, _)| zone)
            .collect();
        let views = recursion_views(view)?;
        let mut rows: Vec<AclRow> = view
            .scan_typed(&ACLS, KeyRange::all(), usize::MAX, false)?
            .into_iter()
            .map(|(_, acl, revision)| AclRow {
                used_by: used_by(&zones, &views, acl.id),
                acl,
                revision,
            })
            .collect();
        rows.sort_by(|a, b| {
            a.acl
                .name
                .to_lowercase()
                .cmp(&b.acl.name.to_lowercase())
                .then(a.acl.id.cmp(&b.acl.id))
        });
        Ok(rows)
    }

    /// One access list.
    ///
    /// # Errors
    ///
    /// `dns.acl.not_found`, or the store's error.
    pub fn acl(view: &dyn ReadView, id: AclId) -> ZoneResult<AclRow> {
        let (acl, revision) = view.get_typed(&ACLS, &id)?.ok_or_else(|| not_found(id))?;
        let zones: Vec<Zone> = view
            .scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?
            .into_iter()
            .map(|(_, zone, _)| zone)
            .collect();
        let views = recursion_views(view)?;
        Ok(AclRow {
            used_by: used_by(&zones, &views, id),
            acl,
            revision,
        })
    }

    /// Creates an access list.
    ///
    /// # Errors
    ///
    /// `sys.invalid_value` for a bad or taken name, or a store or job error.
    pub async fn create_acl(&self, cx: &RequestCtx, new: NewAcl) -> ZoneResult<(Acl, Written)> {
        let acl = Acl {
            id: AclId::generate(),
            name: new.name,
            entries: new.entries,
            description: new
                .description
                .map(|text| text.trim().to_owned())
                .filter(|text| !text.is_empty()),
        };
        check(&acl)?;
        let (acl, written) = self
            .execute(cx, |view| {
                unique_name(view, &acl)?;
                let mut batch = WriteBatch::for_request(cx);
                stage_create(cx, &mut batch, &acl)?;
                Ok(Planned::write(
                    acl.clone(),
                    batch,
                    format!("create access list {}", acl.name),
                    vec![ObjectRef::from(acl.id)],
                ))
            })
            .await?;
        Ok((acl, written.ok_or_else(super::internal_nothing_written)?))
    }

    /// Changes an access list; with `expect`, only the row at that revision. A takeover run's
    /// list that lets the run's zones transfer without TSIG ([`run_exception`]) only loses
    /// entries.
    ///
    /// # Errors
    ///
    /// `dns.acl.not_found`, `sys.invalid_value`, `dns.acl.run_list` for an entry added to such
    /// a list, 412 when `expect` is stale, or a store or job error.
    pub async fn update_acl(
        &self,
        cx: &RequestCtx,
        id: AclId,
        change: AclChange,
        expect: Option<Revision>,
    ) -> ZoneResult<(Acl, Option<Written>)> {
        self.execute(cx, |view| {
            let (before, revision) = view.get_typed(&ACLS, &id)?.ok_or_else(|| not_found(id))?;
            check_expect(expect, revision)?;
            let mut acl = before.clone();
            if let Some(name) = &change.name {
                acl.name.clone_from(name);
            }
            if let Some(entries) = &change.entries {
                acl.entries.clone_from(entries);
            }
            if let Some(description) = &change.description {
                acl.description =
                    Some(description.trim().to_owned()).filter(|text| !text.is_empty());
            }
            check(&acl)?;
            if acl == before {
                return Ok(Planned::nothing(acl));
            }
            // A run's list in force only narrows: an added entry would widen its exception.
            if adds(&acl.entries, &before.entries) {
                let zones = view.scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?;
                let zones = zones
                    .iter()
                    .filter(|(_, zone, _)| run_exception(zone) == Some(id));
                let zones: Vec<String> = zones.map(|(_, zone, _)| zone.name.to_string()).collect();
                if !zones.is_empty() {
                    let detail = RUN_LIST.replace("{name}", &before.name);
                    let refused = ZoneError::new(codes::ACL_RUN_LIST, 409, detail);
                    return Err(refused.param("zones", zones.join(",")));
                }
            }
            unique_name(view, &acl)?;
            let mut batch = WriteBatch::for_request(cx);
            batch.expect_typed(&ACLS, &id, Some(revision));
            batch.put_typed(&ACLS, &id, &acl)?;
            batch.audit(
                AuditDraft::success(audit::ACL_UPDATE, vec![ObjectRef::from(id)])
                    .with_source_ip(cx.source_ip)
                    .with_context("name", acl.name.clone()),
            );
            Ok(Planned::write(
                acl.clone(),
                batch,
                format!("change access list {}", acl.name),
                vec![ObjectRef::from(id)],
            ))
        })
        .await
    }

    /// Deletes an access list no zone and no view names.
    ///
    /// # Errors
    ///
    /// `dns.acl.not_found`, `dns.acl.in_use`, 412 when `expect` is stale, or a store or job
    /// error.
    pub async fn delete_acl(
        &self,
        cx: &RequestCtx,
        id: AclId,
        expect: Option<Revision>,
    ) -> ZoneResult<Written> {
        let ((), written) = self
            .execute(cx, |view| {
                let row = Self::acl(view, id)?;
                check_expect(expect, row.revision)?;
                if !row.used_by.is_empty() {
                    return Err(ZoneError::new(
                        codes::ACL_IN_USE,
                        409,
                        format!(
                            "access list {} is named by {}",
                            row.acl.name,
                            row.used_by.join(", ")
                        ),
                    )
                    .param("id", id.to_string())
                    .param("by", row.used_by.join(",")));
                }
                let mut batch = WriteBatch::for_request(cx);
                batch.expect_typed(&ACLS, &id, Some(row.revision));
                batch.delete_typed(&ACLS, &id);
                // A zone that starts to name the list meanwhile makes the batch stale.
                for (zone_id, _, revision) in
                    view.scan_typed(&ZONES, KeyRange::all(), usize::MAX, false)?
                {
                    batch.expect_typed(&ZONES, &zone_id, Some(revision));
                }
                // WP6.4: and so does a view that starts to name it for recursion.
                for (view_id, _, revision) in
                    view.scan_typed(&VIEWS, KeyRange::all(), usize::MAX, false)?
                {
                    batch.expect_typed(&VIEWS, &view_id, Some(revision));
                }
                batch.audit(
                    AuditDraft::success(audit::ACL_DELETE, vec![ObjectRef::from(id)])
                        .with_source_ip(cx.source_ip)
                        .with_context("name", row.acl.name.clone()),
                );
                Ok(Planned::write(
                    (),
                    batch,
                    format!("delete access list {}", row.acl.name),
                    vec![ObjectRef::from(id)],
                ))
            })
            .await?;
        written.ok_or_else(super::internal_nothing_written)
    }
}

fn used_by(zones: &[Zone], views: &[View], id: AclId) -> Vec<String> {
    let mut names: Vec<String> = zones
        .iter()
        .filter(|zone| names_acl(zone, id))
        .map(|zone| format!("zone:{}", zone.name))
        .collect();
    names.sort();
    // WP6.4: the views that name the list for recursion (`View.recursion`).
    let mut by_views: Vec<String> = views
        .iter()
        .filter(|view| view.recursion == Some(id))
        .map(|view| format!("view:{}", view.name))
        .collect();
    by_views.sort();
    names.extend(by_views);
    names
}

// WP6.4: the views, for `used_by`.
fn recursion_views(view: &dyn ReadView) -> ZoneResult<Vec<View>> {
    Ok(view
        .scan_typed(&VIEWS, KeyRange::all(), usize::MAX, false)?
        .into_iter()
        .map(|(_, row, _)| row)
        .collect())
}

/// The refusal of a run's flip of a zone a person changed.
const CHANGED: &str = "a person changed this zone since the takeover run created it, so the run's flip does not set its transfer settings and the domain controllers cannot copy the zone from Tenko: if you ended the run's exception, flip the zone in Tenko yourself, which keeps the settings as they are; otherwise run the script's reverse and start the takeover again, since only a new run's flip sets them";

/// The refusal of a run's flip whose list holds a person's entries.
const OTHER_ENTRIES: &str = "the takeover run's access list holds an entry that is not an address of the plan's domain controllers: remove that entry, then run the script again";

/// The refusal of an edit that adds an entry to a run's list in force; `{name}` is its name.
const RUN_LIST: &str = "the access list {name} can only lose entries while its run's zones transfer to it without TSIG";

/// Stages the audit record `action` (`dns.transfer.exception_start` or `_end`) of `zone` and
/// the run's list `list`, by which its run's domain controllers transfer it without TSIG
/// ([`run_exception`]); the list's id is the run's.
pub(super) fn stage_exception(
    cx: &RequestCtx,
    batch: &mut WriteBatch,
    zone: &Zone,
    list: &Acl,
    action: AuditAction,
) {
    let addresses: Vec<String> = run_hosts(list).map(|host| host.to_string()).collect();
    let objects = vec![ObjectRef::from(zone.id), ObjectRef::from(list.id)];
    batch.audit(
        AuditDraft::success(action, objects)
            .with_source_ip(cx.source_ip)
            .with_context("run", list.id.to_string())
            .with_context("list", list.name.clone())
            .with_context("zone", zone.name.as_str())
            .with_context("addresses", addresses.join(",")),
    );
}

/// The refusal of a run's flip whose list's name a person's list holds; `{name}` is the name.
const TAKEN: &str = "a person's access list has the name {name}, which the takeover run's flip gives its own list: rename that list, then run the script again";

/// Stages into a takeover run's flip to primary ([`super::flip`]) the run's list and the zone's
/// transfer settings `run`: the list is created with its audit record when absent, else read
/// with entries among the run's (a person may have removed some) and put again as read, so
/// that an edit planned meanwhile fails its revision; the zone's settings replace only the
/// ones its create gave it while it is `fresh` (no write since), or the run's own. Returns the
/// list as stored.
pub(super) fn stage_run(
    view: &dyn ReadView,
    cx: &RequestCtx,
    batch: &mut WriteBatch,
    (zone, (acl, transfer)): (&mut Zone, &(Acl, TransferPolicy)),
    fresh: bool,
) -> ZoneResult<Acl> {
    // A person's write ends the exception, the defaults included: only the run's create counts.
    if zone.transfer != *transfer && !(fresh && zone.transfer == TransferPolicy::default()) {
        let refused = ZoneError::new(RUN_TRANSFER, 409, CHANGED);
        return Err(refused.param("zone", zone.name.as_str()));
    }
    zone.transfer = transfer.clone();
    let Some((stored, revision)) = view.get_typed(&ACLS, &acl.id)? else {
        check(acl)?;
        if name_taken(view, acl)? {
            let refused = ZoneError::new(RUN_ACL, 409, TAKEN.replace("{name}", &acl.name));
            return Err(refused.param("name", acl.name.clone()));
        }
        stage_create(cx, batch, acl)?;
        return Ok(acl.clone());
    };
    if adds(&stored.entries, &acl.entries) {
        return Err(ZoneError::new(RUN_ACL, 409, OTHER_ENTRIES).param("name", stored.name));
    }
    batch.expect_typed(&ACLS, &acl.id, Some(revision));
    batch.put_typed(&ACLS, &acl.id, &stored)?;
    Ok(stored)
}

/// Stages the creation of `acl` with its audit record.
fn stage_create(cx: &RequestCtx, batch: &mut WriteBatch, acl: &Acl) -> ZoneResult<()> {
    batch.expect_typed(&ACLS, &acl.id, None);
    batch.put_typed(&ACLS, &acl.id, acl)?;
    batch.audit(
        AuditDraft::success(audit::ACL_CREATE, vec![ObjectRef::from(acl.id)])
            .with_source_ip(cx.source_ip)
            .with_context("name", acl.name.clone()),
    );
    Ok(())
}

fn unique_name(view: &dyn ReadView, acl: &Acl) -> ZoneResult<()> {
    if name_taken(view, acl)? {
        return Err(invalid("name", "an access list of this name exists"));
    }
    Ok(())
}

fn name_taken(view: &dyn ReadView, acl: &Acl) -> ZoneResult<bool> {
    Ok(view
        .scan_typed(&ACLS, KeyRange::all(), usize::MAX, false)?
        .into_iter()
        .any(|(id, other, _)| id != acl.id && other.name.to_lowercase() == acl.name.to_lowercase()))
}
