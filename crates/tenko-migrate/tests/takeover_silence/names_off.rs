//! A network whose DNS updates are off in Windows and in Tenko: the takeover job leaves the
//! records of its clients as Windows wrote them, whatever the DDNS worker does. The job's own
//! steps run on the lab's store, and the real worker over the same zones.
//!
//! | Given | Action | Expected |
//! |---|---|---|
//! | updates off on both sides, one leased client with its A, DHCID and PTR | the job to its silence step, the worker | the lease adopted; the three records unchanged, `transfer` |
//! | the same | then a cancel, the worker | the records unchanged |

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
        config: |dhcp| {
            let ddns = dhcp.scopes[0].ddns.as_mut();
            ddns.expect("the fixture's").enabled = false;
        },
        ..Setup::default()
    })
    .await;
    // The worker reads the system's clock: the lease runs on it too.
    lab.clock.set(Timestamp::now());
    lab.leases = named_lease(lab.clock.now());
    let view = lab.view().await;
    let scope = view.get_typed(&SCOPES, &lab.prefixes[0]);
    let (mut scope, _) = scope.expect("read").expect("scope");
    scope.ddns.enabled = false;
    lab.write(|batch| {
        batch
            .put_typed(&SCOPES, &scope.prefix, &scope)
            .expect("scope");
    })
    .await;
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
