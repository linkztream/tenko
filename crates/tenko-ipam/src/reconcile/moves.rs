//! The observation step of moves (IPAM-19, ARCHITECTURE "Device move job" step 5): a move
//! job waits at `ipam.move.observe` until the device is seen at its new address. The step
//! is a manual task, so a person can still confirm it; the reconciler confirms it as
//! `system:reconciler` as soon as a current observation shows the new address in the
//! target VRF, from the interface's MAC address when the interface has one, reported
//! after the job started. Without a MAC address on the interface, a sighting from a MAC
//! address that intent gives an interface of another host in use may be that host's and
//! does not count. The configured address of a stopped host is no sighting, and nothing is confirmed while
//! the clock is held (the callers check both). A DHCP lease (the source `dhcp:<node>`, WP8.1) of the
//! interface's MAC address confirms it where
//! [`MoveStepParams::confirming_network`] says: at the new address for a reserved host,
//! anywhere in the target network for a dynamic one, which gets an address of the pool.

use std::net::IpAddr;

use ipnet::IpNet;
use tenko_core::{
    HostId, InterfaceId, JobId, MacAddr, Timestamp, VrfId, codec::from_cbor, ipam::Interface,
    observe::ObservationSource,
};
use tenko_jobs::{
    Job, JobState, StepState,
    tables::{BY_STATE, JOBS},
};
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use super::snapshot::Intent;
use crate::{
    error::IpamResult,
    moves::{MOVE_JOB, MoveStepParams},
    tables::INTERFACES,
};

/// The step kind of the observation step.
const OBSERVE: &str = "ipam.move.observe";

/// A move job waiting at its observation step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WaitingMove {
    pub job: JobId,
    pub step: u16,
    pub vrf: VrfId,
    pub ip: IpAddr,
    /// Where a lease of the MAC address confirms the move
    /// ([`MoveStepParams::confirming_network`]).
    pub cidr: IpNet,
    /// The MAC address of the moved interface; the sighting must come from it.
    pub mac: Option<MacAddr>,
    /// The moved host.
    pub host: Option<HostId>,
    /// Sightings before this time do not count.
    pub since: Timestamp,
}

impl WaitingMove {
    /// Whether a sighting of `ip` in `vrf` from `mac` at `seen_at` confirms the move.
    /// Without a MAC address of the interface, a MAC address that `intent` gives an
    /// interface of another host that is not decommissioned may be that host's and does
    /// not count; one only of this host (an alias, another interface answering ARP) or of
    /// decommissioned hosts (a rebuilt machine), or one that intent does not know, may be
    /// this device's.
    pub(crate) fn confirmed_by(
        &self,
        intent: &Intent,
        vrf: Option<VrfId>,
        ip: IpAddr,
        mac: Option<MacAddr>,
        seen_at: Timestamp,
    ) -> bool {
        self.ip == ip
            && vrf == Some(self.vrf)
            && match self.mac {
                Some(needed) => mac == Some(needed),
                None => mac.is_none_or(|seen| !self.another_device(intent, seen)),
            }
            && seen_at >= self.since
    }

    /// Whether any interface that `intent` gives `mac` belongs to another host in use: the
    /// sighting may then be that host's, and is no evidence (IPAM allows duplicate MACs).
    fn another_device(&self, intent: &Intent, mac: MacAddr) -> bool {
        intent
            .interfaces_by_mac
            .get(&mac)
            .is_some_and(|interfaces| {
                interfaces.iter().any(|interface| {
                    intent
                        .host_of(*interface)
                        .is_some_and(|host| Some(host.id) != self.host && !host.is_decommissioned())
                })
            })
    }

    /// Whether a report of `source` confirms the move: a sighting as
    /// [`confirmed_by`](Self::confirmed_by) says, or a DHCP lease of the interface's MAC
    /// address in [`cidr`](Self::cidr).
    pub(crate) fn confirmed_by_source(
        &self,
        intent: &Intent,
        source: &ObservationSource,
        vrf: Option<VrfId>,
        ip: IpAddr,
        mac: Option<MacAddr>,
        seen_at: Timestamp,
    ) -> bool {
        if self.confirmed_by(intent, vrf, ip, mac, seen_at) {
            return true;
        }
        matches!(source, ObservationSource::DhcpLease { .. })
            && self.mac.is_some_and(|needed| mac == Some(needed))
            && vrf == Some(self.vrf)
            && self.cidr.contains(&ip)
            && seen_at >= self.since
    }
}

fn waiting_step(job: &Job) -> Option<(u16, MoveStepParams)> {
    if job.spec.kind.as_str() != MOVE_JOB || job.state != JobState::Waiting {
        return None;
    }
    job.steps.iter().find_map(|record| {
        if record.kind.as_str() != OBSERVE
            || !matches!(record.state, StepState::WaitingForManual { .. })
        {
            return None;
        }
        let spec = job.spec.steps.get(usize::from(record.index))?;
        let params: MoveStepParams = from_cbor(&spec.params.0).ok()?;
        Some((record.index, params))
    })
}

/// Every move job waiting at its observation step.
pub(crate) fn waiting_moves(view: &dyn ReadView) -> IpamResult<Vec<WaitingMove>> {
    let rows = view.scan_typed(
        &BY_STATE,
        KeyRange::prefix(tenko_core::codec::encode_key(&(JobState::Waiting,))),
        usize::MAX,
        false,
    )?;
    let mut out = Vec::new();
    for ((_, id), (), _) in rows {
        let Some((job, _)) = view.get_typed(&JOBS, &id)? else {
            continue;
        };
        let Some((step, params)) = waiting_step(&job) else {
            continue;
        };
        let mac = match params.interface {
            Some(interface) => interface_mac(view, interface)?,
            None => None,
        };
        out.push(WaitingMove {
            job: id,
            step,
            vrf: params.vrf,
            ip: params.new_ip,
            cidr: params.confirming_network(view)?,
            mac,
            host: params.host,
            since: job.started.unwrap_or(job.created.at),
        });
    }
    Ok(out)
}

/// Whether any job waits at all (cheap check before building address observations).
pub(crate) fn any_waiting(view: &dyn ReadView) -> IpamResult<bool> {
    Ok(!view
        .scan_typed(
            &BY_STATE,
            KeyRange::prefix(tenko_core::codec::encode_key(&(JobState::Waiting,))),
            1,
            false,
        )?
        .is_empty())
}

fn interface_mac(view: &dyn ReadView, interface: InterfaceId) -> IpamResult<Option<MacAddr>> {
    Ok(view
        .get_typed(&INTERFACES, &interface)?
        .and_then(|(interface, _): (Interface, _)| interface.mac))
}
