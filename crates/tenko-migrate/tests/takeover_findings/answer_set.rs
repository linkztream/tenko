//! After the commit, with Tenko's own scope of the network off, another enabled Tenko scope,
//! in any VRF, around, equal to or inside the network still answers addresses of it: the
//! finding `both_silent` stays raised with the case `overlap` in place of `scope_off`, and
//! with Windows' interface bound `scope_active` case `two_answer` is raised as well. What the
//! finding's gate reads does not change: the finding equals the `scope_off` one but for its
//! case. The finding names the takeover's own network only.
//!
//! | Given (committed, then Tenko's own scope off, the role serving) | Read | Expected |
//! |---|---|---|
//! | another VRF's enabled scope at the /23 around, the /24 equal, the /25 inside | findings | one `both_silent`, case `overlap`, equal to the `scope_off` finding but for its case; nothing of the other named |
//! | the same, a push with Windows' interface bound | findings | `scope_active` case `two_answer` |
//! | no other scope; one beside the network on; the overlapping ones off or deleted; a DHCPv6 network on | findings | `both_silent` case `scope_off` (today); with the interface bound no `two_answer` |

#[path = "../other_vrf/mod.rs"]
mod other_vrf;

use other_vrf::{Other, Seed, V6, disjoint, overlapping, stage};

use super::*;

/// The case of `both_silent` while another Tenko scope answers the network.
const OVERLAP: &str = "overlap";

impl Lab {
    async fn put_other(&self, cidr: IpNet, seed: Seed) -> Other {
        let stamp = Stamp::new(self.clock.now(), self.admin.principal.clone());
        let mut batch = WriteBatch::for_request(&self.admin);
        let other = stage(&mut batch, cidr, seed, &stamp);
        self.store.propose(batch).await.expect("the other network");
        other
    }

    /// The window committed, then another VRF's network as `other` leaves it, then Tenko's
    /// own scope switched off five minutes after the commit; the commit's time.
    async fn off_beside(&self, other: Option<(IpNet, Seed)>) -> (Timestamp, Option<Other>) {
        let committed = self.committed().await;
        let seeded = match other {
            Some((cidr, seed)) => Some(self.put_other(cidr, seed).await),
            None => None,
        };
        self.at(secs(committed, 300));
        self.disable_scope(0).await;
        (committed, seeded)
    }

    /// The `both_silent` finding of the committed window with its scope off, in `case`.
    fn off_finding(&self, committed: Timestamp, case: &'static str) -> Finding {
        Finding {
            severity: Some("error"),
            silent_since: Some(committed),
            ..self.expected(BS, Some(case))
        }
    }
}

/// Neither the finding's fields nor its debug form name the other network, its VRF or its
/// prefix.
#[track_caller]
fn assert_names_own_only(found: &[Finding], other: &Other) {
    let told = format!("{found:?}");
    for secret in [
        other.cidr.to_string(),
        other.prefix.to_string(),
        other.vrf.to_string(),
    ] {
        if secret != scope(0).to_string() {
            assert!(!told.contains(&secret), "{secret} told: {told}");
        }
    }
    for finding in found {
        assert_eq!(finding.scopes, [scope(0)], "{finding:?}");
    }
}

/// The cases where no other enabled scope answers the network.
fn quiet_cases() -> Vec<Option<(IpNet, Seed)>> {
    let mut cases = vec![None, Some((disjoint(), Seed::On))];
    for cidr in overlapping(net(0)) {
        cases.push(Some((cidr, Seed::Off)));
        cases.push(Some((cidr, Seed::Deleted)));
    }
    cases.push(Some((V6.parse().expect("cidr"), Seed::On)));
    cases
}

#[tokio::test]
async fn both_silent_is_case_overlap_while_another_vrf_s_enabled_scope_answers_the_network() {
    for cidr in overlapping(net(0)) {
        let lab = Lab::new(Setup::default()).await;
        let (committed, other) = lab.off_beside(Some((cidr, Seed::On))).await;
        let found: Vec<Finding> = (lab.code(BS).await.into_iter()).map(sorted).collect();
        assert_eq!(found, [lab.off_finding(committed, OVERLAP)], "{cidr}");
        assert_names_own_only(&found, &other.expect("seeded"));
    }
}

#[tokio::test]
async fn a_bound_windows_interface_is_two_answer_while_another_vrf_s_scope_answers() {
    for cidr in overlapping(net(0)) {
        let lab = Lab::new(Setup::default()).await;
        let (committed, other) = lab.off_beside(Some((cidr, Seed::On))).await;
        lab.at(secs(committed, 310));
        lab.push(0, Some(vec![binding(0, true)])).await;
        let found = lab.case(SA, Some(cases::TWO_ANSWER)).await;
        assert_eq!(found, [lab.expected(SA, Some(cases::TWO_ANSWER))], "{cidr}");
        assert_names_own_only(&found, &other.expect("seeded"));
    }
}

#[tokio::test]
async fn without_another_enabled_scope_both_silent_keeps_case_scope_off_and_no_two_answer() {
    for case in quiet_cases() {
        let lab = Lab::new(Setup::default()).await;
        let (committed, _) = lab.off_beside(case).await;
        let found: Vec<Finding> = (lab.code(BS).await.into_iter()).map(sorted).collect();
        assert_eq!(
            found,
            [lab.off_finding(committed, cases::SCOPE_OFF)],
            "{case:?}"
        );
        lab.at(secs(committed, 310));
        lab.push(0, Some(vec![binding(0, true)])).await;
        let two = lab.case(SA, Some(cases::TWO_ANSWER)).await;
        assert_eq!(two, [], "{case:?}");
    }
}
