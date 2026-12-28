//! The hold of a DHCP takeover on a network: the one home of the rules that tell whether a
//! takeover, its revert or its restore holds a scope or a zone against a person's write. They
//! live here, below the DHCP configuration service, because IPAM's renumbering of a prefix asks
//! them too; `tenko_dhcp::config` re-exports them.
//!
//! | Rule | Reads |
//! |---|---|
//! | [`open_job_targeting`] | the `jobs.by_state` rows of the states not final, one `jobs.by_target` point read for each, and the record of a hit |
//! | [`served`] | every row of `dhcp.scopes`, and the prefix of each one switched on |
//! | [`open_job_overlapping`] | the `jobs.by_state` rows of the states not final; only when one is there, every row of `ipam.prefix_cidrs`, a `jobs.by_target` point read for each open job and each prefix that overlaps, and the record of a hit |
//! | [`governing_row`] | every row of `migrate.takeovers` (never purged) |
//! | [`scope_held`] | the first and the third above; for a `silencing` or `reverted` row the `jobs.by_target` row of the prefix and the row's job, then the prefix, the default VRF's two name rows and its `ipam.prefix_cidrs` row of the network |
//!
//! A writer that read before a job was submitted judged the scope unheld. The start of a
//! takeover window writes each scope row again in the batch of its job, so every writer that
//! expects the scope row's revision is stale after it, plans again and is refused: a scope's
//! update and deletion, an exclusion, a pool's settings and their deletion, the option set of
//! the scope, of a pool in it or of a policy of it, set or cleared, a policy of the scope,
//! IPAM's renumbering, its writes of a `dhcp_pool` range of the prefix and a fixed address it
//! takes in such a pool or over a lease row, and the chunks of the takeover's prepare that
//! write or delete reservations. The end of a reservation expects the row too, but is saved when
//! planned again: freeing an address is never refused. A zone's own row is not written by the
//! start: a zone write after it is judged by the window's later checks.

use ipnet::IpNet;
use tenko_core::{
    JobId, ObjectRef, PrefixId, Revision, VrfId,
    codec::encode_key,
    dhcp::tables::SCOPES,
    ipam::PrefixRole,
    migrate::{Takeover, TakeoverState, jobs::HOLDING, tables::TAKEOVERS},
};
use tenko_jobs::{
    JobKind, JobState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_store::{KeyRange, ReadView, ReadViewExt, StoreError};

use crate::tables::{PREFIX_CIDRS, PREFIXES, TENANT_NAMES, VRF_NAMES};

/// The governing takeover row of the scope `cidr`: among the rows of `migrate.takeovers`
/// whose `scope` is `cidr`, every `RolledBack` row ignored (a rolled-back window restored the
/// state before it), the one with the highest store revision, never ordered by `at` (a clock
/// step can order `at` wrongly). None when no such row.
///
/// # Errors
///
/// The store's error.
pub fn governing_row(
    view: &dyn ReadView,
    cidr: ipnet::IpNet,
) -> Result<Option<(Takeover, Revision)>, StoreError> {
    let rows = view.scan_typed(&TAKEOVERS, KeyRange::all(), usize::MAX, false)?;
    Ok(rows
        .into_iter()
        .filter(|(_, row, _)| row.scope == cidr && row.state != TakeoverState::RolledBack)
        .max_by_key(|(_, _, revision)| *revision)
        .map(|(_, row, revision)| (row, revision)))
}

/// The DHCPv4 scopes the server answers, in every VRF, as (prefix, network): each
/// `dhcp.scopes` row switched on whose prefix is live, a network and of IPv4, the gate of
/// the scopes of the DHCP image. The server picks a scope by address alone, so a scope of
/// any VRF answers the addresses of its network.
///
/// # Errors
///
/// The store's error.
pub fn served(view: &dyn ReadView) -> Result<Vec<(PrefixId, IpNet)>, StoreError> {
    let mut served = Vec::new();
    for (prefix, scope, _) in view.scan_typed(&SCOPES, KeyRange::all(), usize::MAX, false)? {
        if scope.enabled
            && let Some((row, _)) = view.get_typed(&PREFIXES, &prefix)?
            && !row.meta.is_deleted()
            && row.role == PrefixRole::Network
            && matches!(row.cidr, IpNet::V4(_))
        {
            served.push((prefix, row.cidr));
        }
    }
    Ok(served)
}

/// The `served` scopes other than `own` whose network equals `network` or lies inside it,
/// and with `around` also those that hold it: each answers addresses of `network`, so Tenko
/// is not silent for it; without `around`, each wins addresses of `network` over a scope of
/// `network` itself. Read `served` once for many networks.
pub fn answering(
    served: &[(PrefixId, IpNet)],
    network: IpNet,
    own: Option<PrefixId>,
    around: bool,
) -> Vec<PrefixId> {
    served
        .iter()
        .filter(|(prefix, cidr)| {
            Some(*prefix) != own && (network.contains(cidr) || (around && cidr.contains(&network)))
        })
        .map(|(prefix, _)| *prefix)
        .collect()
}

/// The detail of the refusal of a takeover step of `network` that [`answering`] stops. It names
/// no other scope: the caller may not see it, and finds it in the scope list.
pub fn answered_detail(network: IpNet) -> String {
    format!(
        "another Tenko scope, in some VRF, answers addresses of {network}: GET /api/v1/dhcp/scopes lists the scopes you may read by network in every VRF, those at, around and inside {network} among them; switch that scope off, then run the takeover"
    )
}

/// The open job on the scope `prefix`: a job not final of a kind in `HOLDING` (a takeover,
/// revert or restore job) whose targets hold `ObjectRef::from(prefix)`, matched by kind and
/// targets only (a revert or restore job stores no parameters).
///
/// # Errors
///
/// The store's error.
pub fn open_job_on(view: &dyn ReadView, prefix: PrefixId) -> Result<Option<JobId>, StoreError> {
    open_job_targeting(view, &ObjectRef::from(prefix))
}

/// The open job not final of a kind in `HOLDING` whose targets hold `target`: the rule of
/// [`open_job_on`] for any object, a zone included. It goes over the jobs not final
/// (`jobs.by_state`), so its reads follow the open jobs of the node and not the object's
/// history, asks `jobs.by_target` (written for every target at submission) for
/// each, and decodes only the record of a hit, so the record of another object's job is
/// never read.
///
/// # Errors
///
/// The store's error.
pub fn open_job_targeting(
    view: &dyn ReadView,
    target: &ObjectRef,
) -> Result<Option<JobId>, StoreError> {
    for id in open_jobs(view)? {
        if targeted(view, *target, id)? && holding(view, id)? {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// The jobs not final, by state then id, from `jobs.by_state` alone: no record is decoded.
fn open_jobs(view: &dyn ReadView) -> Result<Vec<JobId>, StoreError> {
    let mut open = Vec::new();
    for state in JobState::ALL
        .into_iter()
        .filter(|state| !state.is_terminal())
    {
        let range = KeyRange::prefix(encode_key(&state));
        for ((_, id), (), _) in view.scan_typed(&BY_STATE, range, usize::MAX, false)? {
            open.push(id);
        }
    }
    Ok(open)
}

/// Whether the job `id` is of a kind in `HOLDING`: its record is decoded, so ask it only of a
/// job that targets the object asked about.
fn holding(view: &dyn ReadView, id: JobId) -> Result<bool, StoreError> {
    Ok(view
        .get_typed(&JOBS, &id)?
        .is_some_and(|(job, _)| HOLDING.map(JobKind::from_static).contains(&job.spec.kind)))
}

/// The open job of [`open_job_on`] on a prefix, of any VRF, whose network equals `cidr`,
/// holds it or lies inside it: a scope switched on at `cidr` would answer addresses of that
/// job's network. The open jobs are read first, so with none open no prefix is read; else
/// each prefix that overlaps is asked against each open job by `jobs.by_target`, and only
/// the record of a hit is decoded, so the record of a job of another object is never read.
///
/// # Errors
///
/// The store's error.
pub fn open_job_overlapping(view: &dyn ReadView, cidr: IpNet) -> Result<Option<JobId>, StoreError> {
    let open = open_jobs(view)?;
    if open.is_empty() {
        return Ok(None);
    }
    for ((_, network), prefix, _) in
        view.scan_typed(&PREFIX_CIDRS, KeyRange::all(), usize::MAX, false)?
    {
        if !(network.contains(&cidr) || cidr.contains(&network)) {
            continue;
        }
        for id in &open {
            if targeted(view, ObjectRef::from(prefix), *id)? && holding(view, *id)? {
                return Ok(Some(*id));
            }
        }
    }
    Ok(None)
}

/// The detail of the refusal of a switch-on at `cidr` that [`open_job_overlapping`] finds.
/// It names no other network: the caller may not see it.
pub fn overlap_detail(cidr: IpNet) -> String {
    format!(
        "an open takeover, revert or restore job of a network that overlaps {cidr} holds it: switch the scope on once that job has ended"
    )
}

/// Whether the job `id` was submitted with `target` among its targets.
fn targeted(view: &dyn ReadView, target: ObjectRef, id: JobId) -> Result<bool, StoreError> {
    Ok(view
        .get(BY_TARGET.name(), &BY_TARGET.key(&(target, id)))?
        .is_some())
}

/// The VRF named `default` of the tenant named `default`, when it exists: the VRF of every
/// takeover row, since a mirror finds Tenko's scope of a network there.
///
/// # Errors
///
/// The store's error.
pub fn default_vrf(view: &dyn ReadView) -> Result<Option<VrfId>, StoreError> {
    let default = "default".to_owned();
    let Some((tenant, _)) = view.get_typed(&TENANT_NAMES, &default)? else {
        return Ok(None);
    };
    Ok(view
        .get_typed(&VRF_NAMES, &(tenant, default))?
        .map(|(vrf, _)| vrf))
}

/// Whether a takeover holds the scope of `prefix` (network `cidr`) against a person's
/// write, and why: `job` while [`open_job_on`] finds a job; else `silencing` or `reverted`
/// when the [`governing_row`] is in that state and is the row of this prefix; else none (a
/// governing `Done` lets a person change a taken-over scope). Every guard of a scope write
/// asks this and nothing else.
///
/// The row is of this prefix when its own job targeted the prefix (the row's network by id,
/// asked before any name); else when the prefix is of the [`default_vrf`], where every row
/// lies; else when no VRF is the default or the default VRF has no prefix of `cidr`, since
/// which network the row means cannot be told after a rename; else it is the row of the
/// default VRF's own prefix of `cidr`, and does not hold this one.
///
/// # Errors
///
/// The store's error.
pub fn scope_held(
    view: &dyn ReadView,
    prefix: PrefixId,
    cidr: ipnet::IpNet,
) -> Result<Option<&'static str>, StoreError> {
    if open_job_on(view, prefix)?.is_some() {
        return Ok(Some("job"));
    }
    let Some((row, _)) = governing_row(view, cidr)? else {
        return Ok(None);
    };
    let Some(reason) = row_reason(row.state) else {
        return Ok(None);
    };
    if targeted(view, ObjectRef::from(prefix), row.job)? {
        return Ok(Some(reason));
    }
    let vrf = view.get_typed(&PREFIXES, &prefix)?.map(|(row, _)| row.vrf);
    let Some(default) = default_vrf(view)? else {
        return Ok(Some(reason));
    };
    if vrf == Some(default) || view.get_typed(&PREFIX_CIDRS, &(default, cidr))?.is_none() {
        return Ok(Some(reason));
    }
    Ok(None)
}

/// The row part of [`scope_held`] for the network `cidr` of the default VRF: `silencing` or
/// `reverted` when the [`governing_row`] is in that state, else none. Alone it judges a
/// network that has no prefix yet, which no job can target.
///
/// # Errors
///
/// The store's error.
pub fn network_held(
    view: &dyn ReadView,
    cidr: ipnet::IpNet,
) -> Result<Option<&'static str>, StoreError> {
    Ok(governing_row(view, cidr)?.and_then(|(row, _)| row_reason(row.state)))
}

/// The reason a governing row in `state` holds for: `silencing` or `reverted`, else none.
fn row_reason(state: TakeoverState) -> Option<&'static str> {
    match state {
        TakeoverState::Silencing => Some("silencing"),
        TakeoverState::Reverted => Some("reverted"),
        _ => None,
    }
}

/// The detail of the refusal of a write to the scope of `cidr` that [`scope_held`] holds
/// for `reason`. True for a stuck `Silencing` row too: it promises no end of the hold.
pub fn held_detail(cidr: ipnet::IpNet, reason: &str) -> String {
    if reason == "reverted" {
        format!(
            "{cidr} was reverted to its source server: its scope is not switched on, created, deleted or moved to another network"
        )
    } else if reason == "job" {
        format!(
            "an open takeover, revert or restore job of {cidr} holds it (see that network's job under Jobs): it cannot be changed while the job is open"
        )
    } else {
        format!(
            "a takeover of {cidr} holds it ({reason}; see the takeover, revert or restore job of that network under Jobs): it cannot be changed while the hold stands"
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use tenko_core::{Principal, SystemComponent, TableName, VrfId};
    use tenko_store::{CounterKey, MemStore, ReadConsistency, Store, Versioned, WriteBatch};

    use super::*;

    /// A view that records the tables read through it.
    struct Recorded {
        inner: Arc<dyn ReadView>,
        tables: Mutex<Vec<TableName>>,
    }

    impl Recorded {
        fn read(&self, table: &TableName) -> bool {
            self.tables
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(table)
        }

        fn note(&self, table: &TableName) {
            self.tables
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(table.clone());
        }
    }

    impl ReadView for Recorded {
        fn revision(&self) -> Revision {
            self.inner.revision()
        }

        fn get(&self, table: &TableName, key: &[u8]) -> Result<Option<Versioned>, StoreError> {
            self.note(table);
            self.inner.get(table, key)
        }

        fn scan(
            &self,
            table: &TableName,
            range: KeyRange,
            limit: usize,
            reverse: bool,
        ) -> Result<Vec<(bytes::Bytes, Versioned)>, StoreError> {
            self.note(table);
            self.inner.scan(table, range, limit, reverse)
        }

        fn counter(&self, counter: &CounterKey) -> Result<u64, StoreError> {
            self.inner.counter(counter)
        }
    }

    async fn recorded(store: &MemStore) -> Recorded {
        Recorded {
            inner: store.read(ReadConsistency::Local).await.expect("view"),
            tables: Mutex::new(Vec::new()),
        }
    }

    /// A switch-on with no open job reads no prefix: the open jobs are asked first. With one
    /// open (its record absent, so it holds nothing) the prefixes are read, which shows the
    /// record above is the one that tells.
    #[tokio::test]
    async fn a_switch_on_with_no_open_job_reads_no_prefix() {
        let store = MemStore::default();
        let principal = Principal::system(SystemComponent::Api);
        let at = "2026-12-01T12:00:00Z".parse().expect("time");
        let network: IpNet = "192.0.2.0/24".parse().expect("cidr");
        let mut batch = WriteBatch::new(principal.clone(), at);
        batch
            .put_typed(
                &PREFIX_CIDRS,
                &(VrfId::generate(), network),
                &PrefixId::generate(),
            )
            .expect("cidr row");
        store.propose(batch).await.expect("seed");
        let view = recorded(&store).await;
        assert_eq!(open_job_overlapping(&view, network).expect("asked"), None);
        assert!(!view.read(PREFIX_CIDRS.name()), "no prefix read");

        let mut batch = WriteBatch::new(principal, at);
        batch
            .put_typed(&BY_STATE, &(JobState::Waiting, JobId::generate()), &())
            .expect("state row");
        store.propose(batch).await.expect("an open job");
        let view = recorded(&store).await;
        assert_eq!(open_job_overlapping(&view, network).expect("asked"), None);
        assert!(view.read(PREFIX_CIDRS.name()), "the prefixes read");
    }
}
