//! The prepare asks whether Tenko answers the network through any enabled scope, in any
//! VRF: another VRF's enabled scope around, equal to or inside the network refuses the
//! run's prepare (its first sitting's and a later rebuild) as the run's own enabled scope
//! does, before anything is written, and the delegated session learns the network only. A
//! scope that is off, a deleted network, a DHCPv6 network or a network beside it is prepared
//! as today.
//!
//! | Given (the network, another VRF) | Action | Expected |
//! |---|---|---|
//! | an enabled scope at the /23 around, the /24 equal, the /25 inside | the first sitting's prepare | 409 `migrate.takeover.scope_enabled`, `item` = the network; store revision unchanged; nothing of the other named |
//! | the same, the scope prepared before the other was switched on | a later sitting's rebuild | as above |
//! | the same networks with the scope off, or the network deleted; a DHCPv6 network on; a network beside it on; none | the first prepare, a rebuild | accepted |

#[path = "../other_vrf/mod.rs"]
mod other_vrf;

use ipnet::Ipv4Net;
use other_vrf::{Other, Seed, V6, assert_refusal, disjoint, overlapping, stage};
use tenko_core::{ipam::Stamp, migrate::codes};

use super::*;

fn own() -> Ipv4Net {
    CIDR.parse().expect("cidr")
}

impl Lab {
    async fn put_other(&self, cidr: IpNet, seed: Seed) -> Other {
        let stamp = Stamp::new(self.env.now(), self.admin.principal.clone());
        let mut batch = WriteBatch::for_request(&self.admin);
        let other = stage(&mut batch, cidr, seed, &stamp);
        self.store()
            .propose(batch)
            .await
            .expect("the other network");
        other
    }

    /// A later sitting's prepare from a newer snapshot; the push is written before it.
    async fn later_prepare(&self) -> Result<(), MirrorError> {
        self.push(2, 86_400).await;
        let (sitting, cx) = self.later_sitting().await;
        let before = self.revision();
        let prepared = self
            .service
            .prepare(
                &cx,
                (&*self.ipam, &*self.config),
                &sitting,
                self.mirror,
                cidr(),
            )
            .await
            .map(drop);
        if prepared.is_err() {
            assert_eq!(self.revision(), before, "a refused rebuild writes nothing");
        }
        prepared
    }
}

/// The cases that change nothing: off, deleted, DHCPv6, beside, none.
fn quiet_cases() -> Vec<Option<(IpNet, Seed)>> {
    let mut cases = vec![None, Some((disjoint(), Seed::On))];
    for cidr in overlapping(own()) {
        cases.push(Some((cidr, Seed::Off)));
        cases.push(Some((cidr, Seed::Deleted)));
    }
    cases.push(Some((V6.parse().expect("cidr"), Seed::On)));
    cases
}

#[tokio::test]
async fn a_first_prepare_is_refused_while_another_vrf_s_enabled_scope_overlaps_the_network() {
    for cidr in overlapping(own()) {
        let (lab, sitting, run_cx) = Lab::pushed().await;
        let other = lab.put_other(cidr, Seed::On).await;
        let (before, found) = (lab.revision(), anything_prepared(&lab).await);
        let result = lab.prepare_first(&sitting, &run_cx).await;
        let error = result.expect_err("refused").to_coded_error();
        assert_refusal(&error, codes::TAKEOVER_SCOPE_ENABLED, "item", CIDR, &other);
        assert_eq!(lab.revision(), before, "{cidr}: nothing written");
        assert_eq!(
            anything_prepared(&lab).await,
            found,
            "{cidr}: nothing prepared"
        );
    }
}

#[tokio::test]
async fn a_rebuild_is_refused_while_another_vrf_s_enabled_scope_overlaps_the_network() {
    for cidr in overlapping(own()) {
        let lab = Lab::new().await;
        let other = lab.put_other(cidr, Seed::On).await;
        let error = lab.later_prepare().await.expect_err("refused");
        let error = error.to_coded_error();
        assert_refusal(&error, codes::TAKEOVER_SCOPE_ENABLED, "item", CIDR, &other);
        assert!(lab.reservation().await, "{cidr}: the reservation stays");
    }
}

#[tokio::test]
async fn a_prepare_beside_no_enabled_overlapping_scope_goes_on_as_today() {
    for case in quiet_cases() {
        let (mut lab, sitting, run_cx) = Lab::pushed().await;
        if let Some((cidr, seed)) = case {
            lab.put_other(cidr, seed).await;
        }
        let prepared = lab.prepare_first(&sitting, &run_cx).await;
        lab.prefix = prepared.unwrap_or_else(|error| panic!("{case:?}: {error:?}"));
        let rebuilt = lab.later_prepare().await;
        rebuilt.unwrap_or_else(|error| panic!("{case:?}, rebuild: {error:?}"));
    }
}
