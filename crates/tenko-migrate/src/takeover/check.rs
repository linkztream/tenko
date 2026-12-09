//! Step 1 of the takeover job (`migrate.takeover.check`): what must hold for a scope before
//! anything is written. It reads and refuses; it writes nothing, so a restart runs it again.
//! The adoption step and the commit consume what it returns, [`Checked`], and expect its
//! revisions in every batch they write, so a change of the scope or of a zone the job writes
//! (a flip back to secondary, a signing change) fails them instead of being written over.

use std::collections::{BTreeMap, BTreeSet};

use tenko_core::{
    MirrorId, NodeId, PrefixId, Revision,
    dns::{DnsName, PrincipalName, ZoneId},
};

/// What step 1 found for one scope: the rows the job writes, at the revisions it read them,
/// and the inputs the adoption needs besides the push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// Tenko's scope (switched off, not authoritative).
    pub scope: PrefixId,
    /// The scope row's revision.
    pub scope_rev: Revision,
    /// The forward zone the adopted names live in: its id, apex and zone row revision. None:
    /// no records are adopted, only leases.
    pub forward: Option<(ZoneId, DnsName, Revision)>,
    /// Each zone that answers the PTR of an address of the scope (a reverse zone or an RFC 2317
    /// block zone), with its zone row revision.
    pub reverse: BTreeMap<ZoneId, Revision>,
    /// IPAM's frozen RFC 2317 zones (`tenko_ipam::dns::plan::frozen_zones`), which the PTR
    /// placement takes as an input.
    pub frozen: BTreeSet<ZoneId>,
    /// The principals whose updates count as the source DHCP servers' own: each plan server's
    /// computer account (`HOST$@REALM`) and each window push's DNS credential.
    pub writers: BTreeSet<PrincipalName>,
    /// The scope's window mirrors: its mirror and, for a pair, the partner.
    pub mirrors: Vec<MirrorId>,
    /// `[dhcp.decline] hold_secs`, the hold of a declined lease's row.
    pub decline_hold_secs: u32,
    /// The node that writes the rows.
    pub node: NodeId,
}
