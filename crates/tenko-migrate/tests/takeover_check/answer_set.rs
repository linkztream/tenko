//! Step 1 of the takeover job asks whether Tenko answers the network through any enabled
//! scope, in any VRF: another VRF's enabled scope around, equal to or inside the network
//! fails the step as Tenko's own enabled scope does, naming the network only. A scope that
//! is off, a deleted network, a DHCPv6 network or a network beside it is ready as today.
//!
//! | Given (the scope, another VRF) | Action | Expected |
//! |---|---|---|
//! | an enabled scope at the /23 around, the /24 equal, the /25 inside | check | `migrate.takeover.scope_enabled`, `item` = the network; nothing of the other named |
//! | the same networks with the scope off, or the network deleted; a DHCPv6 network on | check | ready |
//! | no other scope; an enabled scope of a network beside it | check | ready |

#[path = "../other_vrf/mod.rs"]
mod other_vrf;

use ipnet::Ipv4Net;
use other_vrf::{Other, Seed, V6, assert_refusal, disjoint, overlapping, stage};

use super::*;

fn own() -> Ipv4Net {
    SCOPE.parse().expect("cidr")
}

impl Lab {
    async fn put_other(&self, cidr: IpNet, seed: Seed) -> Other {
        let stamp = Stamp::new(self.env.now(), self.admin.principal.clone());
        let mut batch = WriteBatch::for_request(&self.admin);
        let other = stage(&mut batch, cidr, seed, &stamp);
        self.env
            .store
            .propose(batch)
            .await
            .expect("the other network");
        other
    }
}

#[tokio::test]
async fn step_one_fails_while_another_vrf_s_enabled_scope_overlaps_the_network() {
    for cidr in overlapping(own()) {
        let lab = Lab::new().await;
        let other = lab.put_other(cidr, Seed::On).await;
        let error = lab.check().await.expect_err("refused");
        assert_refusal(&error, codes::TAKEOVER_SCOPE_ENABLED, "item", SCOPE, &other);
    }
}

#[tokio::test]
async fn step_one_is_ready_beside_another_vrf_s_scope_that_is_off_deleted_or_ipv6() {
    let mut cases: Vec<(IpNet, Seed)> = Vec::new();
    for cidr in overlapping(own()) {
        cases.push((cidr, Seed::Off));
        cases.push((cidr, Seed::Deleted));
    }
    cases.push((V6.parse().expect("cidr"), Seed::On));
    for (cidr, seed) in cases {
        let lab = Lab::new().await;
        lab.put_other(cidr, seed).await;
        let checked = lab.check().await;
        checked.unwrap_or_else(|error| panic!("{cidr} {seed:?}: {error:?}"));
    }
}

#[tokio::test]
async fn step_one_without_an_overlapping_scope_is_ready_as_today() {
    for beside in [false, true] {
        let lab = Lab::new().await;
        if beside {
            lab.put_other(disjoint(), Seed::On).await;
        }
        let checked = lab.check().await;
        checked.unwrap_or_else(|error| panic!("beside: {beside}: {error:?}"));
    }
}
