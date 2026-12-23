//! The names of a scope through a window, above all those Tenko will not write (row 13), with
//! step 1's real check as the gate of step 3 and the DDNS worker running from before the jobs
//! start. The worker removes a name that is Tenko's and that the scope's settings no longer
//! want, on a switched-off scope too, so a name step 3 takes over against the settings is gone
//! within seconds, while Windows still answers, and a cancel does not bring it back.
//!
//! | Given, on both sides | After | Expected |
//! |---|---|---|
//! | DNS updates off | step 3; the commit; a cancel | the lease adopted, Windows' A, DHCID and PTR as they were, frozen; a dry run of the release lists them |
//! | updates and reverse names on | step 3; the commit; a cancel | all three taken over, given back by the cancel; the dry run lists none until then |
//! | updates on, reverse names off | step 3; the commit; a cancel | the A and the DHCID taken over, given back by the cancel; the PTR as it was, frozen; the dry run lists it |
//!
//! The worker is known to be past a change of the window when it has written the names of a
//! client that came later, in a served scope outside the window: it takes the leases in the
//! order they changed, one change set a zone, the reverse zone last.

use tenko_core::{
    cluster::LeaderService as _,
    dhcp::{BindingState, LeaseEventKind},
    dns::ZoneRelease,
};
use tenko_dhcp::{
    ddns::{DdnsProfile, DdnsService, DdnsSettings},
    lease::PendingChange,
};
use tokio_util::sync::CancellationToken;

use super::*;

/// The host of the window's one lease, named `pc1` by Windows.
const HOST: u8 = 120;

/// The served scope outside the window, after every address of the window.
const PROBES: u16 = 9;

/// Windows updates DNS for the window, but writes no reverse name.
fn reverse_off(dhcp: &mut DhcpIr) {
    for scope in &mut dhcp.scopes {
        let ddns = scope.ddns.as_mut();
        ddns.expect("the fixture's DNS settings").reverse = false;
    }
}

/// The DDNS worker, until it is stopped.
struct Running {
    stop: CancellationToken,
    run: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn stop(self) {
        self.stop.cancel();
        self.run.await.expect("the worker");
    }
}

/// The A, the DHCID and the PTR of `pc1`.
type Names = [Option<RrSet>; 3];

/// A window of one scope with `config`, one lease with Windows' names in it, its job past step
/// 3, the worker, which ran before the job started, and the names as they were before it.
async fn adopted_beside_the_worker(config: fn(&mut DhcpIr)) -> (Lab, Running, Names) {
    let mut lab = Lab::prepare(Setup {
        config,
        ..Setup::default()
    })
    .await;
    // The worker reads the wall clock, by which the lease must not have ended.
    lab.clock.set(Timestamp::now());
    lab.leases = named_lease(lab.clock.now());
    lab.serving().await;
    lab.windows(HOST, 1, "pc1").await;
    lab.serve_probes().await;
    let worker = lab.run_worker();
    lab.worker_done(1).await;
    let windows = lab.names_of_pc1().await;
    assert_eq!(origins(&windows), [Some(Origin::Transfer); 3], "the flip's");
    lab.start(Odd::None).await;
    lab.worker_done(2).await;
    (lab, worker, windows)
}

fn origins(names: &Names) -> [Option<Origin>; 3] {
    (names.each_ref()).map(|set| set.as_ref().map(|set| set.origin))
}

impl Lab {
    /// A served scope outside the window whose clients get names in the run's zones.
    async fn serve_probes(&self) {
        let view = self.view().await;
        let (window, _) = (view.get_typed(&PREFIXES, &self.prefixes[0]).expect("read"))
            .expect("the window's network");
        drop(view);
        let stamp = Stamp::new(self.clock.now(), self.admin.principal.clone());
        let mut source = self.source().dhcp.scopes.remove(0);
        source.cidr = net(PROBES).into();
        source.ranges = vec![IrRange {
            first: addr(PROBES, 1).into(),
            last: addr(PROBES, 99).into(),
        }];
        let prefix = Prefix {
            id: PrefixId::generate(),
            cidr: source.cidr,
            ..window
        };
        let mut scope = prepared::scope(prefix.id, &source, Some(self.forward), &stamp);
        scope.enabled = true;
        scope.ddns.enabled = true;
        scope.ddns.reverse = true;
        self.write(|batch| {
            batch
                .put_typed(&PREFIXES, &prefix.id, &prefix)
                .expect("prefix");
            batch
                .put_typed(&PREFIX_CIDRS, &(prefix.vrf, prefix.cidr), &prefix.id)
                .expect("index");
            batch.put_typed(&SCOPES, &prefix.id, &scope).expect("scope");
            prepared::stage_ranges(batch, prefix.id, &source, &stamp);
        })
        .await;
    }

    fn run_worker(&self) -> Running {
        let worker = DdnsService::new(
            self.store.clone(),
            Arc::clone(&self.writer.zones),
            Arc::new(|_: &dyn ReadView| DdnsProfile::HOME),
            DdnsSettings {
                spacing: Duration::from_millis(10),
                ..DdnsSettings::default()
            },
        );
        let stop = CancellationToken::new();
        let run = tokio::spawn({
            let stop = stop.clone();
            async move { worker.run(0, stop).await.expect("stopped") }
        });
        Running { stop, run }
    }

    /// Waits until the worker has handled every change before this call: probe `probe`, a new
    /// client, has its names, the PTR last.
    async fn worker_done(&self, probe: u8) {
        let view = self.view().await;
        let scopes = view.scan_typed(&PREFIXES, KeyRange::all(), usize::MAX, false);
        let (id, network, _) = (scopes.expect("read").into_iter())
            .find(|(_, prefix, _)| prefix.cidr == net(PROBES).into())
            .expect("the probes' network");
        drop(view);
        let now = self.clock.now();
        let mut row = PendingChange::new(
            LeaseEventKind::Granted,
            network.vrf,
            id,
            addr(PROBES, probe),
            1,
            &mac(100 + probe),
            None,
            BindingState::Active,
            now,
            secs(now, 3_600),
        )
        .to_lease(NodeId(1), None);
        row.hostname = Some(format!("probe{probe}"));
        self.write(|batch| {
            batch
                .put_typed(&LEASES, &(row.vrf, row.addr), &row)
                .expect("lease");
        })
        .await;
        let owner = name(&format!("{probe}.{PROBES}.{REVERSE}"));
        let ptr = key(self.reverse, &owner, Rtype::PTR);
        tenko_core::testing::wait_until_async("the later client's reverse name", async || {
            let view = self.view().await;
            view.get_typed(&RRSETS, &ptr).expect("read").is_some()
        })
        .await;
    }

    async fn names_of_pc1(&self) -> Names {
        let owner = name(&format!("pc1.{DOMAIN}"));
        let ptr = name(&format!("{HOST}.0.{REVERSE}"));
        let view = self.view().await;
        [
            key(self.forward, &owner, Rtype::A),
            key(self.forward, &owner, DHCID),
            key(self.reverse, &ptr, Rtype::PTR),
        ]
        .map(|at| (view.get_typed(&RRSETS, &at).expect("read")).map(|(set, _)| set))
    }

    /// The names and the number of RRsets of `zone` that a dry run of its release lists.
    async fn frozen_in(&self, zone: ZoneId) -> (Vec<String>, u32) {
        let release = ZoneRelease {
            delete: false,
            dry_run: true,
        };
        let listed = self.writer.zones.release(&self.cx(), zone, release).await;
        let listed = listed.expect("the dry run");
        assert_eq!((listed.dry_run, listed.revision), (true, None));
        let names = listed.names.iter().map(ToString::to_string).collect();
        (names, listed.rrsets)
    }

    /// Windows' three names of `pc1` stand frozen, and the dry runs of the release list them.
    async fn all_frozen(&self, windows: &Names, after: &str) {
        let stand = self.names_of_pc1().await;
        assert_eq!(&stand, windows, "after {after}");
        assert_eq!(
            self.frozen_in(self.forward).await,
            (vec![format!("pc1.{DOMAIN}")], 2),
            "after {after}"
        );
        assert_eq!(
            self.frozen_in(self.reverse).await,
            (vec![format!("{HOST}.0.{REVERSE}")], 1),
            "after {after}"
        );
    }

    /// The window committed, and the worker past it.
    async fn commit_beside_the_worker(&self) {
        self.notice().await.expect("noticed");
        self.quiet().await;
        self.quiet().await;
        self.silence().await.expect("committed");
        self.assert_committed().await;
        self.worker_done(3).await;
    }

    /// The window canceled after the notice, its job rolled back, and the worker past it.
    async fn cancel_beside_the_worker(&self) {
        self.notice().await.expect("noticed");
        for id in &self.jobs {
            self.engine.cancel(*id, &self.cx()).await.expect("cancel");
        }
        self.drive().await;
        self.assert_rolled_back(JobState::Canceled).await;
        self.worker_done(3).await;
    }

    /// The leases, names and reverse names step 3 took over.
    async fn taken_over(&self) -> (u32, u32, u32) {
        let counts = adopted_of(&self.job(self.jobs[0]).await).counts;
        (
            counts.leases_adopted,
            counts.names_adopted,
            counts.ptrs_adopted,
        )
    }
}

/// Updates and reverse names on, on both sides, as in an ordinary window: the A, the DHCID and
/// the PTR are taken over and stand beside the worker, after step 3 and after the commit.
#[tokio::test]
async fn names_of_both_directions_are_taken_over_through_the_commit() {
    let (lab, worker, windows) = adopted_beside_the_worker(|_| {}).await;
    assert_eq!(lab.taken_over().await, (1, 1, 1));
    let records = |names: &Names| {
        (names.each_ref()).map(|set| set.as_ref().map(|set| (set.origin, set.rdata.clone())))
    };
    let expected = records(&windows).map(|set| set.map(|(_, data)| (Origin::Dhcp, data)));
    assert_eq!(records(&lab.names_of_pc1().await), expected, "step 3");
    lab.commit_beside_the_worker().await;
    assert_eq!(records(&lab.names_of_pc1().await), expected, "the commit");
    for zone in [lab.forward, lab.reverse] {
        assert_eq!(lab.frozen_in(zone).await, (Vec::new(), 0));
    }
    worker.stop().await;
}

/// The same after a cancel: all three are Windows' again.
#[tokio::test]
async fn names_of_both_directions_are_given_back_by_a_cancel() {
    let (lab, worker, windows) = adopted_beside_the_worker(|_| {}).await;
    lab.cancel_beside_the_worker().await;
    lab.all_frozen(&windows, "the cancel").await;
    worker.stop().await;
}

/// Updates off on both sides: the lease is adopted and none of its names, so the worker, which
/// has them removed as soon as they are Tenko's, leaves Windows' names as they are, after step
/// 3 and after the commit.
#[tokio::test]
async fn updates_off_leaves_windows_names_through_the_commit() {
    let (lab, worker, windows) = adopted_beside_the_worker(updates_off).await;
    assert_eq!(lab.taken_over().await, (1, 0, 0));
    lab.all_frozen(&windows, "step 3").await;
    lab.commit_beside_the_worker().await;
    lab.all_frozen(&windows, "the commit").await;
    worker.stop().await;
}

/// The same after a cancel: Windows' names were never Tenko's, so none is missing.
#[tokio::test]
async fn updates_off_leaves_windows_names_through_a_cancel() {
    let (lab, worker, windows) = adopted_beside_the_worker(updates_off).await;
    lab.cancel_beside_the_worker().await;
    lab.all_frozen(&windows, "the cancel").await;
    worker.stop().await;
}

/// Updates on and `reverse` off on both sides: the name is taken over with its DHCID and
/// stands, the PTR is not taken over and stays Windows', after step 3 and after the commit.
#[tokio::test]
async fn reverse_off_leaves_windows_ptr_through_the_commit() {
    let (lab, worker, windows) = adopted_beside_the_worker(reverse_off).await;
    assert_eq!(lab.taken_over().await, (1, 1, 0));
    let expected = [Origin::Dhcp, Origin::Dhcp, Origin::Transfer].map(Some);
    let step_3 = lab.names_of_pc1().await;
    assert_eq!(origins(&step_3), expected);
    assert_eq!(step_3[2], windows[2], "Windows' PTR after step 3");
    lab.commit_beside_the_worker().await;
    let committed = lab.names_of_pc1().await;
    assert_eq!(origins(&committed), expected);
    assert_eq!(committed[2], windows[2], "Windows' PTR after the commit");
    assert_eq!(lab.frozen_in(lab.forward).await, (Vec::new(), 0));
    assert_eq!(
        lab.frozen_in(lab.reverse).await,
        (vec![format!("{HOST}.0.{REVERSE}")], 1)
    );
    worker.stop().await;
}

/// The same after a cancel: the name and its DHCID are Windows' again, and the PTR always was.
#[tokio::test]
async fn reverse_off_leaves_windows_ptr_through_a_cancel() {
    let (lab, worker, windows) = adopted_beside_the_worker(reverse_off).await;
    lab.cancel_beside_the_worker().await;
    lab.all_frozen(&windows, "the cancel").await;
    worker.stop().await;
}
