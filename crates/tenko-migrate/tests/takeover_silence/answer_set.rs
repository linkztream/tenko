//! The commit asks, in its own view and before its batch, whether another enabled scope, in
//! any VRF, equals the network or lies inside it: such a scope would keep answering some
//! addresses of the network after the commit, so the commit is refused and writes nothing.
//! An enabled scope around the network does not stop it: after the commit the network's own
//! scope answers every address of it.
//!
//! | Given (scope 0 noticed with two quiet pushes, then another VRF) | Action | Expected |
//! |---|---|---|
//! | an enabled scope at the /24 equal, the /25 inside | silence | 409 `migrate.takeover.state`, `reason` `changed`, `scope` = the network; nothing written; every job waiting, every row `Silencing`, the scope off; nothing of the other named |
//! | an enabled scope at the /23 around | silence | committed |
//! | the /24 or /25 with the scope off, or the network deleted; a DHCPv6 network on; a network beside it on; none | silence | committed |

#[path = "../other_vrf/mod.rs"]
pub(super) mod other_vrf;

use other_vrf::{Other, Seed, V6, assert_refusal, disjoint, overlapping, stage};

use super::*;

/// The window of one scope, noticed, with two quiet pushes after the notice.
async fn noticed() -> Lab {
    let lab = Lab::new(Setup::default()).await;
    lab.notice().await.expect("noticed");
    lab.quiet().await;
    lab.quiet().await;
    lab
}

impl Lab {
    pub(super) async fn put_other(&self, cidr: IpNet, seed: Seed) -> Other {
        let stamp = Stamp::new(self.clock.now(), self.admin.principal.clone());
        let mut batch = WriteBatch::for_request(&self.admin);
        let other = stage(&mut batch, cidr, seed, &stamp);
        self.store.propose(batch).await.expect("the other network");
        other
    }
}

#[tokio::test]
async fn a_commit_is_refused_while_another_vrf_s_enabled_scope_equals_or_lies_inside_the_network() {
    let [_, equal, inside] = overlapping(net(0));
    for cidr in [equal, inside] {
        let lab = noticed().await;
        let other = lab.put_other(cidr, Seed::On).await;
        let before = lab.written().await;
        let error = lab.silence().await.expect_err("refused");
        let own = net(0).to_string();
        assert_refusal(&error, STATE, "scope", &own, &other);
        assert_eq!(
            error.params.get("reason").map(String::as_str),
            Some("changed"),
            "{cidr}"
        );
        assert_eq!(lab.written().await, before, "{cidr}: nothing written");
        lab.assert_pending().await;
    }
}

#[tokio::test]
async fn a_commit_goes_on_beside_another_vrf_s_enabled_scope_around_the_network() {
    let [around, ..] = overlapping(net(0));
    let lab = noticed().await;
    lab.put_other(around, Seed::On).await;
    lab.silence().await.expect("committed");
    lab.assert_committed().await;
}

#[tokio::test]
async fn a_commit_beside_no_enabled_scope_at_or_inside_the_network_goes_on_as_today() {
    let [_, equal, inside] = overlapping(net(0));
    let mut cases = vec![None, Some((disjoint(), Seed::On))];
    for cidr in [equal, inside] {
        cases.push(Some((cidr, Seed::Off)));
        cases.push(Some((cidr, Seed::Deleted)));
    }
    cases.push(Some((V6.parse().expect("cidr"), Seed::On)));
    for case in cases {
        let lab = noticed().await;
        if let Some((cidr, seed)) = case {
            lab.put_other(cidr, seed).await;
        }
        let committed = lab.silence().await;
        committed.unwrap_or_else(|error| panic!("{case:?}: {error:?}"));
        lab.assert_committed().await;
    }
}
