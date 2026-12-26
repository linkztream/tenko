//! The lease change as store batches (plan section 2.1, ADR 0019 point 3, ADR 0030, ADR
//! 0031): the lease row and the client index rows it moves, committed before the ACK as one
//! transaction with one revision; and the history row derived from it, built at the same
//! time against the same row but written by the asynchronous writer ([`super::derived`])
//! once the lease committed, with the revision of that commit.
//!
//! [`build`] runs on the committer's side, after the hand-off: it completes a
//! [`PendingChange`] into the row with the fields of the row held before
//! ([`PendingChange::to_lease`]), refuses a change that would take an address another
//! client still holds (the last guard of "no address on two clients"), and writes:
//!
//! | Batch | Table | Key | Value |
//! |---|---|---|---|
//! | synchronous | `dhcp.leases` | VRF, address | the row after the change |
//! | synchronous | `dhcp.leases.by_client` | scope, client identity | the client's lease (its active row, then its latest); the previous holder's entry moved or removed |
//! | derived | `dhcp.history` | time, VRF, address | the lean event ([`HistoryRow`]): the event, the state and its end, the scope, the client identity, the node and the lease row's revision |
//!
//! No IPAM observation fact is written (ADR 0031): the lease table is the observation
//! source `dhcp:<node>`, which IPAM reads through its lease view
//! (`tenko_ipam::observe::dhcp::LeaseFacts`).
//!
//! The principal is `system:dhcp`; the role's lease commits are not audited one by one (the
//! history is their record, `docs/dhcp-contracts.md` section 7).

use tenko_core::{
    NodeId, Principal, Revision, SystemComponent, Timestamp,
    dhcp::{
        BindingState, HistoryRow, Lease, LeaseEvent, LeaseEventKind, lease::reserved_key, tables,
    },
};
use tenko_store::{StoreError, WriteBatch};

use super::{PendingChange, table::IndexUpdate};

/// Why a change was not turned into a batch.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// Another client holds the address until its end (`dhcp.lease.state`): the request is
    /// not answered, and no address goes to two clients.
    #[error("the address is held by another client")]
    HeldByOther,
    /// A row did not encode.
    #[error("the lease change did not encode: {0}")]
    Encode(String),
}

/// A built change: the synchronous batch, the history event and the row it writes.
#[derive(Debug, Clone)]
pub struct LeaseBatch {
    /// The synchronous batch: the lease row and the client index rows (DHCP-17).
    pub batch: WriteBatch,
    /// The history event of the change, for the asynchronous writer once `batch` committed
    /// ([`LeaseBatch::derived`], ADR 0030 and ADR 0031).
    pub history: LeaseEvent,
    /// The lease row after the change, for the table once the batch commits.
    pub lease: Lease,
}

impl LeaseBatch {
    /// The derived batch of the change once its lease row committed at `revision`: the
    /// lean history row, which names that revision.
    ///
    /// # Errors
    ///
    /// The row does not encode.
    pub fn derived(&self, revision: Revision) -> Result<WriteBatch, StoreError> {
        history_batch(&self.history, Some(revision), self.batch.proposed_at)
    }
}

/// A batch of the lean history row of `event`, naming the lease row's `revision` (`None`:
/// the row is written in the lease row's own batch), proposed at `now`.
///
/// # Errors
///
/// The row does not encode.
pub fn history_batch(
    event: &LeaseEvent,
    revision: Option<Revision>,
    now: Timestamp,
) -> Result<WriteBatch, StoreError> {
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    put_history(&mut batch, event, revision)?;
    Ok(batch)
}

/// Adds the lean history row of `event` to `batch`, naming the lease row's `revision`
/// (`None`: the lease row is written in `batch` itself).
///
/// # Errors
///
/// The row does not encode.
pub fn put_history(
    batch: &mut WriteBatch,
    event: &LeaseEvent,
    revision: Option<Revision>,
) -> Result<(), StoreError> {
    let mut row = HistoryRow::of(event);
    if let HistoryRow::Lean(lean) = &mut row {
        lean.revision = revision;
    }
    batch.put_typed(&tables::HISTORY, &(event.at, event.vrf, event.addr), &row)?;
    Ok(())
}

/// The time by which a binding of client time `cltt` is judged at `now`. While the clock guard
/// holds what expires, a binding whose client time is not later than the look that saw the last
/// step, nor than a start since, is judged earlier by the distance to the clock's lowest place in
/// the hold (`tenko_core::clock::forward_hold`), also after the clock came back: it can be from
/// that slower clock, so the step ends it no sooner. A binding written since is judged at `now`,
/// however long the hold lasts. A time out of range reads as the Unix epoch.
pub(crate) fn reuse_now(now: Timestamp, cltt: Timestamp) -> Timestamp {
    match tenko_core::clock::forward_hold() {
        Some((forward, read)) if cltt <= read => {
            now.checked_sub(forward).unwrap_or(Timestamp::UNIX_EPOCH)
        }
        _ => now,
    }
}

/// Whether `previous` stops `change`: another client's binding (or abandoned address) that
/// has not ended at `now`, judged by `reuse_now`. An operator's reclaim may take it.
pub fn held_by_other(change: &PendingChange, previous: Option<&Lease>, now: Timestamp) -> bool {
    let Some(previous) = previous else {
        return false;
    };
    let now = reuse_now(now, previous.cltt);
    if change.kind == LeaseEventKind::Reclaimed || !previous.blocks(now) {
        return false;
    }
    // WP8.5: a DECLINE's change belongs to no client (the engine checked that the decliner
    // holds the binding), so it may end an active binding; it never replaces an abandoned
    // row.
    if change.kind == LeaseEventKind::Declined
        && previous.state == tenko_core::dhcp::BindingState::Active
    {
        return false;
    }
    // RFC 4361 section 6.3: a reservation by MAC replaces its own hardware address's row
    // under another identity form; the flag alone never replaces another one's.
    if change.reserved_by_mac
        && previous.client.htype == change.htype
        && previous.client.chaddr.0 == change.chaddr.as_slice()
    {
        return false;
    }
    // WP14.2: the client of an adopted row by Windows' key, checked against the row held at
    // the commit.
    if change.is_adopted_client_of(previous) {
        return false;
    }
    let mut identity = [0u8; tenko_core::dhcp::lease::MAX_IDENTITY];
    let len = change.identity(&mut identity);
    let held = previous.client.identity();
    // WP14.2: a reservation by Windows' key replaces its own key's row in another form; the
    // flag alone never replaces another key's.
    if change.reserved_by_key
        && reserved_key(&identity[..len]).is_some_and(|key| reserved_key(&held) == Some(key))
    {
        return false;
    }
    held != identity[..len]
}

/// Builds the batch of one lease change. `previous` is the row the table holds for the
/// address, `index` the client index entries the change moves
/// ([`LeaseIndex::index_after`](super::LeaseIndex::index_after)), `now` the proposer's
/// clock.
///
/// # Errors
///
/// [`BuildError::HeldByOther`] for an address another client holds, [`BuildError::Encode`]
/// when a row does not encode.
pub fn build(
    change: &PendingChange,
    node: NodeId,
    previous: Option<&Lease>,
    index: impl FnOnce(&Lease) -> Vec<IndexUpdate>,
    now: Timestamp,
) -> Result<LeaseBatch, BuildError> {
    if held_by_other(change, previous, now) {
        return Err(BuildError::HeldByOther);
    }
    let lease = lease_of(change, node, previous);
    let encode = |error: StoreError| BuildError::Encode(error.to_string());
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    batch
        .put_typed(&tables::LEASES, &(lease.vrf, lease.addr), &lease)
        .map_err(encode)?;
    stage_index(&mut batch, index(&lease)).map_err(encode)?;
    let mut history = change.to_event(node);
    history.at = lease.cltt;
    Ok(LeaseBatch {
        batch,
        history,
        lease,
    })
}

/// The row after `change` in place of `previous`, the row held at its address. Its event
/// is keyed after the address's last one ([`last_event`]), so the table's rule (the later
/// `cltt` wins) and the store agree even if the clock stepped back, and its history row
/// never takes an older event's key. Its end stays the one the client was told.
pub(crate) fn lease_of(change: &PendingChange, node: NodeId, previous: Option<&Lease>) -> Lease {
    let mut lease = change.to_lease(node, previous);
    if let Some(previous) = previous {
        lease.cltt = after(
            lease.cltt,
            last_event(previous.state, previous.cltt, previous.ends),
        );
        lease.granted = lease.granted.map(|granted| granted.min(lease.cltt));
    }
    lease
}

/// The rows a change ends: one bound row per client in a scope, as the takeover's adoption
/// keeps it (`crate::adopt`). `rows` are the client's rows in the change's scope; when the
/// change leaves its client active, each of them that is active at another address ends as
/// the expiry service ends a row ([`ending`], wall clock: the change's own time), with its
/// expired event. The caller writes them in the batch of the change, so a follower applies
/// them from the batch alone.
pub fn end_other<'r>(
    change: &PendingChange,
    rows: impl IntoIterator<Item = &'r Lease>,
    node: NodeId,
) -> Vec<(Lease, LeaseEvent)> {
    if change.state != BindingState::Active {
        return Vec::new();
    }
    let mut identity = [0u8; tenko_core::dhcp::lease::MAX_IDENTITY];
    let len = change.identity(&mut identity);
    rows.into_iter()
        .filter(|held| {
            held.state == BindingState::Active
                && (held.vrf, held.addr) != (change.vrf, change.addr)
                && held.scope == change.scope
                && held.client.identity() == identity[..len]
        })
        .map(|held| {
            let (end, at) = ending(held.cltt, held.ends, change.cltt);
            let row = super::expiry::expired(held, node, end);
            let event = LeaseEvent::of(&row, LeaseEventKind::Expired, at);
            (row, event)
        })
        .collect()
}

/// An operator's release of the bound row `held` at `now` (`dhcp.lease.release`): the row
/// ends at its event, keyed after the row's last one, so a clock stepped back keeps the
/// address's history in order; its client time stays.
pub fn reclaim(held: &Lease, node: NodeId, now: Timestamp) -> (Lease, LeaseEvent) {
    let at = after(now, last_event(held.state, held.cltt, held.ends));
    let row = Lease {
        state: BindingState::Released,
        ends: at,
        node,
        ..held.clone()
    };
    let event = LeaseEvent::of(&row, LeaseEventKind::Reclaimed, at);
    (row, event)
}

/// The time of the last event of a row in `state` with client time `cltt` and end `ends`:
/// its client time, or for an expired or released row the time [`ending`] or [`reclaim`]
/// wrote its event at (an overestimate for a row an older version wrote, which is safe; a
/// client's release ends at its own time, which this never passes).
pub(crate) fn last_event(state: BindingState, cltt: Timestamp, ends: Timestamp) -> Timestamp {
    if matches!(state, BindingState::Expired | BindingState::Released) {
        just_after(cltt).max(ends)
    } else {
        cltt
    }
}

/// The key of an event at `at` on an address whose last event was at `last`: `at`, or one
/// nanosecond after `last` when `at` is not later (the clock stepped back).
pub(crate) fn after(at: Timestamp, last: Timestamp) -> Timestamp {
    at.max(just_after(last))
}

/// The end and the expired event time of a bound row of client time `cltt` and told end
/// `ends`, ended at `wall`: it ends when it was ended, never later than the client was told,
/// and its event comes after the row's last one.
pub(crate) fn ending(cltt: Timestamp, ends: Timestamp, wall: Timestamp) -> (Timestamp, Timestamp) {
    let end = wall.min(ends);
    (end, after(end, cltt))
}

/// One nanosecond after `time`: the client time of a change that replaces a row of client
/// time `time` and was not stamped later. At the end of the time range, which no clock
/// reaches, it stays `time`: the history row then replaces the older one, as before.
pub(crate) fn just_after(time: Timestamp) -> Timestamp {
    time.checked_add(std::time::Duration::from_nanos(1))
        .unwrap_or(time)
}

/// Stages the client index entries `updates` into `batch`: a put of each target, a delete
/// of each entry left without one. They carry no expectation: no write is decided on a
/// `by_client` entry, and `held_by_other` keeps two clients off one address.
pub(crate) fn stage_index(
    batch: &mut WriteBatch,
    updates: Vec<IndexUpdate>,
) -> Result<(), StoreError> {
    for update in updates {
        let key = (update.scope, update.identity);
        match update.target {
            Some(target) => {
                batch.put_typed(&tables::LEASES_BY_CLIENT, &key, &target)?;
            }
            None => {
                batch.delete_typed(&tables::LEASES_BY_CLIENT, &key);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tenko_core::{PrefixId, VrfId, clock::testing::hold_jump, dhcp::BindingState};

    use super::*;

    fn at(now: Timestamp, secs: i64) -> Timestamp {
        Timestamp::from_unix_nanos(now.unix_nanos() + i128::from(secs) * 1_000_000_000)
            .expect("a time")
    }

    /// Client `client` (an RFC 7042 MAC address) takes 192.0.2.10 from `cltt` to `ends`.
    fn change(scope: PrefixId, client: u8, cltt: Timestamp, ends: Timestamp) -> PendingChange {
        PendingChange::new(
            LeaseEventKind::Granted,
            VrfId(uuid::Uuid::nil()),
            scope,
            Ipv4Addr::new(192, 0, 2, 10),
            1,
            &[0x00, 0x00, 0x5e, 0x00, 0x53, client],
            None,
            BindingState::Active,
            cltt,
            ends,
        )
    }

    #[test]
    fn a_forward_hold_keeps_another_clients_address_from_before_the_jump() {
        let (scope, now) = (PrefixId::generate(), Timestamp::now());
        // A jump of a minute whose last trusted reading was 200 s ago: the hold has lasted
        // more than twice the jump. Client 1's bindings ended 30 s and 10 s ago by the wall
        // clock: one written before the jump, one written 150 s ago, during the hold.
        let row =
            |cltt, ends| change(scope, 1, at(now, cltt), at(now, ends)).to_lease(NodeId(1), None);
        let (old, new) = (row(-3_630, -30), row(-150, -10));
        let other = change(scope, 2, now, at(now, 3_600));
        let jump = hold_jump(60_000, at(now, -200));
        assert!(held_by_other(&other, Some(&old), now));
        assert!(
            !held_by_other(&other, Some(&new), now),
            "written during the hold"
        );
        drop(jump);
        assert!(!held_by_other(&other, Some(&old), now));
        // Any amount: the time saturates instead of wrapping or panicking.
        let _far = hold_jump(i64::MAX, now);
        assert_eq!(reuse_now(now, Timestamp::UNIX_EPOCH), Timestamp::UNIX_EPOCH);
    }

    /// A reservation by MAC replaces the row of its own hardware address under another
    /// option 61 only with the flag, and never a row of another hardware address.
    #[test]
    fn only_a_flagged_change_replaces_a_row_of_its_own_hardware_address() {
        let (scope, now) = (PrefixId::generate(), Timestamp::now());
        let row = change(scope, 1, now, at(now, 3_600)).to_lease(NodeId(1), None);
        let mut os = change(scope, 1, now, at(now, 3_600));
        os.client_id =
            Some(crate::lease::InlineBytes::new(&[1, 0x00, 0x00, 0x5e, 0x00, 0x53, 1]).0);
        assert!(held_by_other(&os, Some(&row), now), "no flag");
        os.reserved_by_mac = true;
        assert!(!held_by_other(&os, Some(&row), now));
        let mut other = change(scope, 2, now, at(now, 3_600));
        other.reserved_by_mac = true;
        assert!(held_by_other(&other, Some(&row), now), "another chaddr");
    }

    // WP14.2: a reservation by Windows' key.
    /// A reservation by Windows' key S replaces its own key's row under another type octet
    /// or with no option 61 only with the flag, and never a row of another key.
    #[test]
    fn only_a_flagged_change_replaces_a_row_of_its_own_windows_key() {
        let (scope, now) = (PrefixId::generate(), Timestamp::now());
        let with_id = |client: u8, id: &[u8]| {
            let mut change = change(scope, client, now, at(now, 3_600));
            change.client_id = Some(crate::lease::InlineBytes::new(id).0);
            change
        };
        let key = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f];
        let row = with_id(1, &[&[0][..], &key].concat()).to_lease(NodeId(1), None);
        let mut own = with_id(2, &[&[1][..], &key].concat());
        assert!(held_by_other(&own, Some(&row), now), "no flag");
        own.reserved_by_key = true;
        assert!(!held_by_other(&own, Some(&row), now));
        // A row without option 61 whose `chaddr` is the key is the key's too.
        let bare = PendingChange::new(
            LeaseEventKind::Granted,
            row.vrf,
            scope,
            row.addr,
            1,
            &key,
            None,
            BindingState::Active,
            now,
            at(now, 3_600),
        )
        .to_lease(NodeId(1), None);
        assert!(!held_by_other(&own, Some(&bare), now));
        let mut other = with_id(1, &[1, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x99]);
        other.reserved_by_key = true;
        assert!(held_by_other(&other, Some(&row), now), "another key");
    }

    /// A new client at the address carries the DDNS outcome recorded for the last one, so
    /// the worker removes those names also after it starts again.
    #[test]
    fn a_new_client_keeps_the_names_recorded_for_the_last_one() {
        let (scope, now) = (PrefixId::generate(), Timestamp::now());
        let mut first = change(scope, 1, now, at(now, 3_600)).to_lease(NodeId(1), None);
        first.ddns.forward = tenko_core::dns::DnsName::new("printer.example.test").ok();
        let next = change(scope, 2, now, at(now, 3_600)).to_lease(NodeId(1), Some(&first));
        assert_ne!(next.client, first.client);
        assert_eq!(next.ddns, first.ddns);
    }

    #[test]
    fn after_a_backward_step_the_stored_end_is_the_end_the_client_was_told() {
        let (scope, now) = (PrefixId::generate(), Timestamp::now());
        let first = change(scope, 1, at(now, 60), at(now, 3_660)).to_lease(NodeId(1), None);
        // The clock stepped back a minute: the renewal's client time lies before the row's.
        let renewal = change(scope, 1, now, at(now, 3_600));
        let built = build(&renewal, NodeId(1), Some(&first), |_| Vec::new(), now).expect("built");
        assert_eq!(
            built.lease.cltt,
            nanos_after(at(now, 60), 1),
            "never back in client time"
        );
        assert_eq!(
            (built.lease.ends, built.history.ends),
            (at(now, 3_600), at(now, 3_600))
        );
    }

    fn nanos_after(time: Timestamp, nanos: i128) -> Timestamp {
        Timestamp::from_unix_nanos(time.unix_nanos() + nanos).expect("a time")
    }

    /// A change stamped at or before the client time of the row it replaces (a backward
    /// step, or two workers whose changes of one address commit in reverse order) gets a
    /// client time one nanosecond after that row's, so its history row has a key of its own
    /// and never overwrites the older event; its end stays the one the client was told.
    #[test]
    fn a_change_at_or_before_the_rows_client_time_gets_a_history_key_of_its_own() {
        let (scope, now) = (PrefixId::generate(), Timestamp::now());
        let first = change(scope, 1, now, at(now, 3_600)).to_lease(NodeId(1), None);
        let key = |event: &LeaseEvent| (event.at, event.vrf, event.addr);
        let first_key = (first.cltt, first.vrf, first.addr);
        for cltt in [now, at(now, -1)] {
            let renewal = change(scope, 1, cltt, at(now, 7_200));
            let built =
                build(&renewal, NodeId(1), Some(&first), |_| Vec::new(), now).expect("built");
            assert_eq!(
                built.lease.cltt,
                nanos_after(now, 1),
                "exactly one nanosecond on"
            );
            assert_eq!(built.history.at, built.lease.cltt);
            assert_ne!(key(&built.history), first_key);
            assert_eq!(
                (built.lease.ends, built.history.ends),
                (at(now, 7_200), at(now, 7_200))
            );
        }
    }
}
