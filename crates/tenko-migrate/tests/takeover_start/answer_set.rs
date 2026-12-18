//! The window's start asks whether Tenko answers the network through any enabled scope, in
//! any VRF: another VRF's enabled scope around, equal to or inside the network refuses the
//! start as Tenko's own enabled scope does, naming the network only. A scope that is off, a
//! deleted network, a DHCPv6 network or a network beside it starts as today.
//!
//! | Given (scope 0, another VRF) | Action | Expected |
//! |---|---|---|
//! | an enabled scope at the /23 around, the /24 equal, the /25 inside | start | 409 `migrate.takeover.scope_enabled`, `scope` = the network; nothing submitted; nothing of the other named |
//! | the same networks with the scope off, or the network deleted; a DHCPv6 network on | start | accepted, one job |
//! | no other scope; an enabled scope of a network beside it | start | accepted, one job |

#[path = "../other_vrf/mod.rs"]
mod other_vrf;

use other_vrf::{Other, Seed, V6, assert_refusal, disjoint, overlapping, stage};
use tenko_core::migrate::codes;

use super::*;

async fn put_other(world: &World, cidr: IpNet, seed: Seed) -> Other {
    let stamp = Stamp::new(world.clock.now(), world.admin.principal.clone());
    let mut batch = WriteBatch::for_request(&world.admin);
    let other = stage(&mut batch, cidr, seed, &stamp);
    world.store.propose(batch).await.expect("the other network");
    other
}

#[tokio::test]
async fn a_start_is_refused_while_another_vrf_s_enabled_scope_overlaps_the_network() {
    for cidr in overlapping(net(0)) {
        let world = World::new(1, 1, all).await;
        let other = put_other(&world, cidr, Seed::On).await;
        let error = world.start().await.expect_err("refused");
        let own = net(0).to_string();
        assert_refusal(&error, codes::TAKEOVER_SCOPE_ENABLED, "scope", &own, &other);
        assert_eq!(
            world.probe.proposals.load(Ordering::SeqCst),
            0,
            "{cidr}: nothing submitted"
        );
        assert!(world.jobs_by_scope().await.is_empty(), "{cidr}: no job");
    }
}

#[tokio::test]
async fn a_start_goes_on_beside_another_vrf_s_scope_that_is_off_deleted_or_ipv6() {
    let mut cases: Vec<(IpNet, Seed)> = Vec::new();
    for cidr in overlapping(net(0)) {
        cases.push((cidr, Seed::Off));
        cases.push((cidr, Seed::Deleted));
    }
    cases.push((V6.parse().expect("cidr"), Seed::On));
    for (cidr, seed) in cases {
        let world = World::new(1, 1, all).await;
        put_other(&world, cidr, seed).await;
        let started = world.start().await;
        let started = started.unwrap_or_else(|error| panic!("{cidr} {seed:?}: {error:?}"));
        assert_eq!(started.submitted, 1, "{cidr} {seed:?}");
    }
}

#[tokio::test]
async fn a_start_without_an_overlapping_scope_submits_as_today() {
    for beside in [false, true] {
        let world = World::new(1, 1, all).await;
        if beside {
            put_other(&world, disjoint(), Seed::On).await;
        }
        let started = world.start().await.expect("started");
        assert_eq!(started.submitted, 1, "beside: {beside}");
        assert_eq!(world.window_jobs().await.len(), 1, "beside: {beside}");
    }
}
