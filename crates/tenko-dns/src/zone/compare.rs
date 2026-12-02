//! `POST /dns/zones/{id}/compare`: a takeover zone against each domain controller of the run
//! that created it (MIG-04; `docs/dns.md` section 10.9).
//!
//! Tenko's copy is read at one revision; each controller's zone comes by AXFR from the
//! addresses of the run's stored plan, in order, each one through the egress policy. Both
//! sides pass the rules of a transfer's copy ([`target`]): class IN, names in the zone, one
//! TTL per RRset (the smallest), duplicates merged. So a TTL that differs inside one
//! controller RRset is no difference: the copy cannot hold it. Not compared: the order of
//! records, the case of names, the apex SOA (each controller names itself and has its own
//! serial; its timers are not compared either, and both serials are reported), and at the
//! apex the NS records that name a controller of the plan or the node, which each controller
//! adds for itself. Once Tenko holds the zone as primary, the whole apex NS RRset is left out
//! on both sides: the flip replaced it with the name servers its request names, and a
//! controller may still list others (a stale NS of a demoted controller). Every other record, an NS below the apex
//! and, while Tenko is a secondary, a foreign apex NS included, is compared octet for octet
//! with its TTL.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    time::Duration,
};

use tenko_core::{
    DelegationId, ObjectRef, Principal, RequestCtx, SystemComponent, Timestamp,
    audit::AuditDraft,
    dns::{
        CompareDifference, CompareSide, CompareState, ControllerCompare, DnsName, Rdata, RrSet,
        Rtype, ScopeName, Zone, ZoneCompareReport, ZoneId, ZoneKind, audit, codes,
    },
    egress::EgressPolicy,
    ipam::Stamp,
    migrate::plan::TakeoverPlan,
};
use tenko_store::WriteBatch;
use tokio::time::Instant;

use super::{ZoneError, ZoneResult, ZoneService, flip, secondary::target, zonefile};
use crate::xfr::{
    inbound::{FetchError, Fetched, Limits, Primary, exchange},
    message::TYPE_AXFR,
};

/// The longest a compare runs, every controller together.
pub const DEADLINE: Duration = Duration::from_secs(120);

/// The differences a controller's result lists; its counts hold every one.
pub const LISTED: usize = 50;

/// The characters of a difference's data.
const DATA_CHARS: usize = 255;

/// The code of a compare while another one runs on the node.
pub const COMPARE_BUSY: &str = "dns.zone.compare.busy";

/// A domain controller as the compare reaches it.
#[derive(Debug, Clone)]
pub(crate) struct Controller {
    pub(crate) name: String,
    pub(crate) addresses: Vec<SocketAddr>,
}

/// The RRsets a transfer of the whole zone `fetched` writes as `zone`'s copy.
///
/// # Errors
///
/// [`FetchError`] when the transfer is no zone a copy can hold.
pub fn copy_of(
    zone: &Zone,
    fetched: &Fetched,
) -> Result<BTreeMap<(DnsName, Rtype), RrSet>, FetchError> {
    let stamp = Stamp::new(Timestamp::now(), Principal::system(SystemComponent::Dns));
    target(zone, &BTreeMap::new(), fetched, &stamp)
}

/// Compares a controller's transfer with Tenko's copy `tenko` by the module's rules into
/// `out` (its serial, state, counts and first differences); `own` are the apex NS names left
/// out. The transfer's records are dropped once its copy is built.
///
/// # Errors
///
/// [`FetchError`] when the transfer is no zone a copy can hold.
pub fn compare_records(
    zone: &Zone,
    tenko: &BTreeMap<(DnsName, Rtype), RrSet>,
    fetched: Fetched,
    own: &[DnsName],
    out: &mut ControllerCompare,
) -> Result<(), FetchError> {
    let theirs = copy_of(zone, &fetched)?;
    out.serial = fetched.serial();
    drop(fetched);
    let own: Vec<Vec<u8>> = own.iter().map(DnsName::to_wire).collect();
    let kept = |set| kept(set, &zone.name, &own);
    let mut counts = [0u32; 2];
    let keys: BTreeSet<&(DnsName, Rtype)> = theirs.keys().chain(tenko.keys()).collect();
    // A primary's apex NS set is the flip request's; a controller may still list others.
    let primary = zone.kind == ZoneKind::Primary;
    for key @ (name, rtype) in keys {
        if *name == zone.name && (*rtype == Rtype::SOA || (*rtype == Rtype::NS && primary)) {
            continue;
        }
        let (controller, ours) = (kept(theirs.get(key)), kept(tenko.get(key)));
        // Another TTL makes the whole RRset differ, unless one side holds none of it.
        let same_ttl = controller.0 == ours.0 || controller.1.is_empty() || ours.1.is_empty();
        for (index, side, (ttl, mine), other) in [
            (0, CompareSide::Controller, &controller, &ours.1),
            (1, CompareSide::Tenko, &ours, &controller.1),
        ] {
            for rdata in mine.iter().filter(|r| !same_ttl || !other.contains(r)) {
                counts[index] += 1;
                if out.differences.len() < LISTED {
                    out.differences.push(CompareDifference {
                        name: name.clone(),
                        rtype: zonefile::type_name(*rtype),
                        side,
                        ttl: *ttl,
                        data: presentation(*rtype, rdata),
                    });
                }
            }
        }
    }
    [out.only_controller, out.only_tenko] = counts;
    out.state = if counts == [0, 0] {
        CompareState::Equal
    } else {
        CompareState::Differs
    };
    Ok(())
}

/// An RRset's TTL and its data, without the apex NS records that name `own`.
fn kept<'a>(set: Option<&'a RrSet>, apex: &DnsName, own: &[Vec<u8>]) -> (u32, Vec<&'a Rdata>) {
    set.map_or((0, Vec::new()), |set| {
        let apex_ns = set.rtype == Rtype::NS && set.name == *apex;
        let own_ns = |rdata: &Rdata| apex_ns && own.iter().any(|o| o == rdata.as_bytes());
        (
            set.ttl,
            set.rdata.iter().filter(|rdata| !own_ns(rdata)).collect(),
        )
    })
}

/// The data of a difference in presentation format, cut on a character boundary.
pub fn presentation(rtype: Rtype, rdata: &Rdata) -> String {
    zonefile::presentation(rtype, rdata).map_or_else(
        |_| "<unreadable>".to_owned(),
        |text| text.chars().take(DATA_CHARS).collect(),
    )
}

/// The plan's controllers on port 53, and the apex NS names left out: each controller's and
/// the node's.
fn masters(plan: &TakeoverPlan) -> (Vec<Controller>, Vec<DnsName>) {
    let controllers = (plan.controllers.iter())
        .map(|controller| Controller {
            name: controller.name.as_str().to_owned(),
            addresses: (controller.addresses.iter())
                .map(|address| SocketAddr::new(*address, 53))
                .collect(),
        })
        .collect();
    let node = format!("{}.{}", plan.node_name.as_str(), plan.domain.as_str());
    let own = (plan.controllers.iter())
        .map(|controller| controller.name.as_str().to_owned())
        .chain([node])
        .filter_map(|name| DnsName::new(&name).ok())
        .collect();
    (controllers, own)
}

/// One controller: its addresses in order until one answers with a zone or a refusal.
async fn compare_one(
    zone: &Zone,
    tenko: &BTreeMap<(DnsName, Rtype), RrSet>,
    controller: &Controller,
    (own, policy): (&[DnsName], &EgressPolicy),
    end: Instant,
) -> ControllerCompare {
    let mut out = ControllerCompare {
        name: controller.name.clone(),
        ..ControllerCompare::default()
    };
    // A zone a flip can take, and its two SOAs (flip.rs).
    let limits = Limits {
        max_records: flip::FLIP_MAX_RECORDS + 2,
        max_bytes: 16 << 20,
        ..Limits::default()
    };
    for address in &controller.addresses {
        if Instant::now() >= end {
            break;
        }
        // Each address starts afresh: nothing of an earlier one stays in the result.
        out = ControllerCompare {
            name: controller.name.clone(),
            address: Some(address.ip()),
            ..ControllerCompare::default()
        };
        let fetched = async {
            let refused = |refusal| FetchError::failed(format!("{address} is {refusal}"));
            policy.check(address.ip()).map_err(refused)?;
            let primary = Primary {
                address: *address,
                key: None,
                tls: None,
            };
            // `exchange`, not `fetch`: a compare counts in no transfer metric.
            let exchange = exchange(&primary, &zone.name, TYPE_AXFR, None, limits);
            (tokio::time::timeout_at(end, exchange).await).unwrap_or_else(|_| {
                Err(FetchError::failed(
                    "the compare's deadline ended this transfer",
                ))
            })
        }
        .await;
        // A refusal, and a zone the copy cannot hold, end the tries: another address of the
        // same controller must not stand in for its answer.
        let (error, last) = match fetched {
            Ok(fetched) => match compare_records(zone, tenko, fetched, own, &mut out) {
                Ok(()) => return out,
                Err(error) => (error, true),
            },
            Err(error) => {
                let refused = error.code == codes::TRANSFER_REFUSED;
                (error, refused)
            }
        };
        out.state = if error.code == codes::TRANSFER_REFUSED {
            CompareState::Refused
        } else {
            CompareState::Failed
        };
        out.detail = Some(error.detail);
        if last {
            return out;
        }
    }
    out
}

impl ZoneService {
    /// Compares the zone `id`, which the takeover run `run` created, with each domain
    /// controller of the run's `plan` (the module's rules), and audits it as
    /// `dns.zone.compare` with each controller's state. A controller that cannot be
    /// compared is a state of the report, never an error.
    ///
    /// # Errors
    ///
    /// `dns.zone.not_found`, `dns.zone.invalid` for a copy past one change set,
    /// [`COMPARE_BUSY`] while another compare runs on the node, or a store error.
    pub async fn compare(
        &self,
        cx: &RequestCtx,
        id: ZoneId,
        run: DelegationId,
        plan: &TakeoverPlan,
        policy: &EgressPolicy,
    ) -> ZoneResult<ZoneCompareReport> {
        let (controllers, own) = masters(plan);
        self.compare_with(cx, (id, run), &controllers, (&own, policy), DEADLINE)
            .await
    }

    /// [`Self::compare`] against `controllers` within `deadline`.
    pub(crate) async fn compare_with(
        &self,
        cx: &RequestCtx,
        (id, run): (ZoneId, DelegationId),
        controllers: &[Controller],
        rules: (&[DnsName], &EgressPolicy),
        deadline: Duration,
    ) -> ZoneResult<ZoneCompareReport> {
        let _permit = self.compares.try_acquire().map_err(|_| {
            ZoneError::new(
                COMPARE_BUSY,
                429,
                "a compare of a zone runs on this node; try again when it has ended",
            )
        })?;
        let end = Instant::now() + deadline;
        // One view: the copy at one revision, whatever a refresh writes meanwhile.
        let view = self.view(None).await?;
        let (zone, revision) = (Self::zone(view.as_ref(), id)?.zone, view.revision());
        let default = |set: &RrSet| set.scope == ScopeName::DEFAULT;
        let read = move || flip::scan(view.as_ref(), id, default, usize::MAX);
        let tenko: BTreeMap<_, _> = (tokio::task::spawn_blocking(read).await)
            .map_err(|error| {
                ZoneError::new(
                    tenko_core::error::codes::INTERNAL,
                    500,
                    format!("the read of the copy ended: {error}"),
                )
            })??
            .into_iter()
            .map(|(set, _)| ((set.name.clone(), set.rtype), set))
            .collect();
        let serial = (tenko.get(&(zone.name.clone(), Rtype::SOA))).and_then(super::soa_serial);
        let mut results = Vec::with_capacity(controllers.len());
        for controller in controllers {
            results.push(compare_one(&zone, &tenko, controller, rules, end).await);
        }
        let states: BTreeMap<_, _> = (results.iter()).map(|c| (&c.name, c.state)).collect();
        let mut batch = WriteBatch::for_request(cx);
        batch.audit(
            AuditDraft::success(audit::ZONE_COMPARE, vec![ObjectRef::from(id)])
                .with_source_ip(cx.source_ip)
                .with_context("zone", zone.name.as_str())
                .with_context("run", run.to_string())
                .with_context("serial", serial.map_or_else(String::new, |s| s.to_string()))
                .with_context("revision", revision.0.to_string())
                .with_context("controllers", serde_json::json!(states).to_string()),
        );
        self.store.propose(batch).await?;
        Ok(ZoneCompareReport {
            zone: id,
            serial,
            revision,
            equal: results.iter().all(|c| c.state == CompareState::Equal),
            controllers: results,
        })
    }
}

#[cfg(test)]
mod tests;
