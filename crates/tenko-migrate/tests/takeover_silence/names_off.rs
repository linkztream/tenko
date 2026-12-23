//! A network whose DNS updates are off in Windows and in Tenko: the takeover job leaves the
//! records of its clients as Windows wrote them, whatever the DDNS worker does. The job's own
//! steps run on the lab's store, and the real worker over the same zones.
//!
//! | Given | Action | Expected |
//! |---|---|---|
//! | updates off on both sides, one leased client with its A, DHCID and PTR | the job to its silence step, the worker | the lease adopted; the three records unchanged, `transfer` |
//! | the same | then a cancel, the worker | the records unchanged |
//! | step 1's output holds a forward zone while updates are off, or none while names are written | notice | 409 `migrate.takeover.state`, `changed`, the network; nothing written |
//! | a reverse zone of the plan deleted after step 1 | notice | 409 `migrate.takeover.zone`, that zone, `not_primary`; nothing written |

use tenko_core::{
    cluster::LeaderService as _,
    dhcp::{DdnsNames, tables::DDNS_NAMES},
};
use tenko_dhcp::ddns::{DdnsProfile, DdnsService, DdnsSettings};

use super::*;

impl Lab {
    /// The A, DHCID and PTR of `label` at `host` of scope 0, as stored.
    async fn records(&self, host: u8, label: &str) -> [Option<RrSet>; 3] {
        let view = self.view().await;
        let (owner, ptr) = (
            name(&format!("{label}.{DOMAIN}")),
            name(&format!("{host}.0.{REVERSE}")),
        );
        [
            key(self.forward, &owner, Rtype::A),
            key(self.forward, &owner, DHCID),
            key(self.reverse, &ptr, Rtype::PTR),
        ]
        .map(|key| {
            let set = view.get_typed(&RRSETS, &key).expect("read");
            set.map(|(set, _)| set)
        })
    }

    /// The DDNS worker runs until it has handled every lease row stored now: it reads the
    /// lease rows before its own records, so it is past them once it has taken away the empty
    /// record this puts at an address without a lease.
    async fn worker_past(&self) {
        let view = self.view().await;
        let prefix = view.get_typed(&PREFIXES, &self.prefixes[0]);
        let vrf = prefix.expect("read").expect("prefix").0.vrf;
        let last = (vrf, IpAddr::from(addr(0, 254)));
        self.write(|batch| {
            let empty = DdnsNames::default();
            batch.put_typed(&DDNS_NAMES, &last, &empty).expect("record");
        })
        .await;
        let worker = DdnsService::new(
            self.store.clone(),
            Arc::clone(&self.writer.zones),
            Arc::new(|_: &dyn ReadView| DdnsProfile::HOME),
            DdnsSettings::default(),
        );
        let stop = tokio_util::sync::CancellationToken::new();
        let run = tokio::spawn({
            let stop = stop.clone();
            async move { worker.run(0, stop).await }
        });
        tenko_core::testing::wait_until_async("the worker past every lease", async || {
            let view = self.view().await;
            view.get_typed(&DDNS_NAMES, &last).expect("read").is_none()
        })
        .await;
        stop.cancel();
        run.await.expect("joined").expect("stopped");
    }
}

/// The worker removes every name Tenko holds for a lease of a scope with updates off, so the
/// adoption must not make Windows' records Tenko's there: the client would lose its name while
/// Windows still answers, and a cancel would not bring it back.
#[tokio::test]
async fn a_network_with_dns_updates_off_keeps_its_clients_names() {
    let mut lab = Lab::prepare(Setup {
        config: updates_off,
        ..Setup::default()
    })
    .await;
    // The worker reads the system's clock: the lease runs on it too.
    lab.clock.set(Timestamp::now());
    lab.leases = named_lease(lab.clock.now());
    lab.windows(120, 1, "pc1").await;
    let windows = lab.records(120, "pc1").await;
    assert!(windows.iter().all(Option::is_some), "setup");

    lab.start(Odd::None).await;
    let adopted = adopted_of(&lab.job(lab.jobs[0]).await);
    assert_eq!(adopted.counts.leases_adopted, 1);
    lab.worker_past().await;
    assert_eq!(lab.records(120, "pc1").await, windows, "after the adoption");

    let job = lab.jobs[0];
    lab.engine.cancel(job, &lab.cx()).await.expect("cancel");
    lab.drive().await;
    lab.worker_past().await;
    assert_eq!(lab.records(120, "pc1").await, windows, "after the cancel");
}

/// The notice adopts nothing: what step 1 found of the names must still hold. Here the job
/// says otherwise than the store, both ways, and the notice writes nothing.
#[tokio::test]
async fn the_notice_refuses_when_the_names_are_not_as_step_1_found_them() {
    // Step 1 of an earlier build took names over for a scope Tenko writes none for.
    let lab = Lab::new(Setup {
        config: updates_off,
        ..Setup::default()
    })
    .await;
    let zone = (lab.forward, name(DOMAIN), Revision(1));
    lab.reshape(0, |_, found, _| {
        assert_eq!(found.forward, None);
        found.forward = Some(zone);
    })
    .await;
    let changed = |params: BTreeMap<String, String>| {
        assert_eq!(params["reason"], "changed");
        assert_eq!(params["scope"], net(0).to_string());
    };
    changed(lab.unnoticed(codes::TAKEOVER_STATE).await);

    // Step 1 took no name over, and Tenko writes them now into the run's zone.
    let lab = Lab::new(Setup::default()).await;
    lab.reshape(0, |_, found, _| found.forward = None).await;
    changed(lab.unnoticed(codes::TAKEOVER_STATE).await);
}

/// A reverse zone of the plan that is there at step 1 and gone at the notice.
#[tokio::test]
async fn the_notice_refuses_a_reverse_zone_of_the_plan_that_is_gone() {
    let mut lab = Lab::prepare(Setup::default()).await;
    let apex = format!("0.{REVERSE}");
    let zones = ZoneService::with_direct_jobs(lab.store.clone(), None, ZoneConfig::default());
    let id = zone(&zones, &lab.cx(), &apex).await;
    lab.start(Odd::None).await;
    let view = lab.view().await;
    let plan = view.get_typed(&RUN_PLANS, &lab.run).expect("read");
    let (mut plan, _) = plan.expect("plan");
    plan.zones.push(name(&apex));
    lab.write(|batch| {
        batch.put_typed(&RUN_PLANS, &lab.run, &plan).expect("plan");
    })
    .await;
    lab.write(|batch| {
        batch.delete_typed(&ZONES, &id);
    })
    .await;
    let params = lab.unnoticed(codes::TAKEOVER_ZONE).await;
    assert_eq!(
        (params["zone"].as_str(), params["reason"].as_str()),
        (apex.as_str(), "not_primary")
    );
}
