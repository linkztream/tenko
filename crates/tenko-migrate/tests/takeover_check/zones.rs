//! Step 1 refuses a scope whose names would go to a zone Tenko lacks, and takes over no name
//! of a scope Tenko writes no name for.
//!
//! A refusal is 409 `migrate.takeover.zone` with the `zone` and the `reason`; it comes after
//! every difference of the scope, for the forward zone first and then the reverse ones by
//! name.
//!
//! | Row | Given | `zone`, `reason` | Act, or what passes |
//! |---|---|---|---|
//! | 11 | the scope's `forward_zone` is gone | option 15's domain, else the run's; `not_primary`, the text with the identifier | a forward zone that stands, of option 15 while Windows updates DNS (row 8) |
//! | 11 | no `forward_zone`, option 15 names a zone Tenko lacks | that domain, `not_primary` | that zone, or no updates on either side |
//! | 11 | no `forward_zone`, option 15 is no domain name | the run's domain, `not_primary`, the text with the value | a domain name on both sides; a forward zone that stands |
//! | 14 | a reverse zone of the plan around or inside the network is missing or no primary zone | that zone, `not_primary` | the zone; `reverse` or the updates off on both sides; a network for which the plan has none |
//! | — | a zone the plan does not name answers the reverse names of the network and is no primary zone | that zone, `not_primary` | `reverse` off on both sides; a primary reverse zone of the network's own |
//! | 13 | no updates on either side, or none in Windows and neither option 15 nor `forward_zone` | — | ready without a forward zone; the refusals of the run's own zone and of a signed zone stay |

use std::net::Ipv4Addr;

use tenko_core::ir::dhcp::{IrRange, IrScope};

use super::{
    rows::{BY_HAND, NEW_RUN, OTHER, STAYS},
    *,
};

/// Refused for `zone` with `reason`; the text.
fn zone_refused(result: Result<Checked, CodedError>, zone: &str, reason: &str) -> String {
    let error = result.expect_err("refused");
    assert_eq!(
        (error.code.as_ref(), error.status),
        (codes::TAKEOVER_ZONE, 409),
        "{}",
        error.detail
    );
    assert_eq!(
        (
            error.params["zone"].as_str(),
            error.params["reason"].as_str()
        ),
        (zone, reason),
        "{}",
        error.detail
    );
    let again = error.detail.contains("prepare the scope again");
    assert!(!again, "{}", error.detail);
    error.detail
}

/// The zone Tenko lacks, or does not hold as a primary zone.
fn not_primary(result: Result<Checked, CodedError>, zone: &str) -> String {
    zone_refused(result, zone, "not_primary")
}

/// The source's scope with option 15 `domain`, when there is one, updating DNS or not.
fn naming(domain: Option<&str>, updates: bool) -> impl FnOnce(&mut MirrorSnapshot) {
    let options: Vec<IrOption> = domain
        .map(|domain| option(15, &[domain]))
        .into_iter()
        .collect();
    move |snapshot| {
        let scope = &mut snapshot.dhcp.scopes[0];
        scope.options = options;
        scope.ddns.as_mut().expect("the fixture's").enabled = updates;
    }
}

/// Updates off in Tenko's scope, which keeps its forward zone.
fn off(scope: &mut Scope) {
    scope.ddns.enabled = false;
}

/// Tenko's scope names no zone.
fn unnamed(scope: &mut Scope) {
    scope.ddns.forward_zone = None;
}

impl Lab {
    /// Option 15 `domain` of Tenko's scope, or none.
    async fn domain(&self, domain: Option<&str>) {
        let values = domain.map(|domain| OptionValue::v4(15, domain.as_bytes().to_vec()));
        self.set(OptionOwner::Scope(self.scope), values.into_iter().collect())
            .await;
    }

    async fn delete_zone(&self, apex: &str) {
        let (id, ..) = self.zone_named(apex).await;
        self.write(|batch| {
            batch.delete_typed(&ZONES, &id);
        })
        .await;
    }
}

// ---------------------------------------------------------------------------------------
// Row 11: the forward zone.

/// Row 11: a scope whose forward zone is gone is refused for the zone its names belong in, and
/// the text names the identifier the scope still holds. Windows' own updates do not matter:
/// Tenko would write names.
#[tokio::test]
async fn a_forward_zone_that_is_gone_is_refused() {
    let lab = Lab::new().await;
    let mut sequence = 2;
    for updates in [true, false] {
        for (domain, zone) in [
            (None, FORWARD),
            (Some(FORWARD), FORWARD),
            (Some(OTHER), OTHER),
        ] {
            lab.push(sequence, naming(domain, updates)).await;
            sequence += 1;
            lab.domain(domain).await;
            let gone = ZoneId::generate();
            lab.put_scope(|scope| scope.ddns.forward_zone = Some(gone))
                .await;
            let detail = not_primary(lab.check().await, zone);
            assert!(detail.contains("missing"), "{detail}");
            assert!(detail.contains(&gone.to_string()), "{gone}: {detail}");
            assert!(detail.ends_with(BY_HAND), "{detail}");
            // The run's zone stands, and is another than Windows writes the names of `OTHER` in.
            lab.put_scope(|_| {}).await;
            let elsewhere = updates && domain == Some(OTHER);
            assert_eq!(
                verdict(lab.check().await),
                elsewhere.then(|| differs("ddns")),
                "{domain:?}, {updates}"
            );
        }
    }
}

/// Row 11: option 15 names a zone Tenko lacks. A person copies the zone and names it, or turns
/// the updates off on both sides. A forward zone of another name is an answer only while
/// Windows writes no names (row 8).
#[tokio::test]
async fn a_domain_tenko_has_no_zone_of_is_refused() {
    let lab = Lab::new().await;
    lab.domain(Some(OTHER)).await;
    for (sequence, updates) in [(2, true), (3, false)] {
        lab.push(sequence, naming(Some(OTHER), updates)).await;
        lab.put_scope(unnamed).await;
        let detail = not_primary(lab.check().await, OTHER);
        assert!(detail.contains("missing"), "{detail}");
        assert!(detail.ends_with(BY_HAND), "{detail}");
        lab.put_scope(|_| {}).await;
        assert_eq!(
            verdict(lab.check().await),
            updates.then(|| differs("ddns")),
            "a zone Tenko holds, updates {updates}"
        );
    }
    // Windows' updates are off now.
    lab.put_scope(|scope| {
        unnamed(scope);
        off(scope);
    })
    .await;
    lab.check().await.expect("no names on either side");
    let copied = lab.put_zone(lab.zone(OTHER, false)).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = Some(copied))
        .await;
    lab.check().await.expect("the zone copied and named");
    lab.push(4, naming(Some(OTHER), true)).await;
    lab.check().await.expect("Windows writes its names there");
}

/// Row 11: the run's own domain is a zone of the plan, so when it is gone only a new run takes
/// it, whether the scope still names it or option 15 does.
#[tokio::test]
async fn the_runs_domain_gone_needs_a_new_run() {
    let lab = Lab::new().await;
    lab.domain(Some(FORWARD)).await;
    let (id, zone, _) = lab.zone_named(FORWARD).await;
    lab.delete_zone(FORWARD).await;
    for (sequence, updates) in [(2, true), (3, false)] {
        lab.push(sequence, naming(Some(FORWARD), updates)).await;
        for named in [Some(id), None] {
            lab.put_scope(|scope| scope.ddns.forward_zone = named).await;
            let detail = not_primary(lab.check().await, FORWARD);
            assert!(detail.contains("missing"), "{detail}");
            assert!(detail.ends_with(NEW_RUN), "{named:?}: {detail}");
        }
    }
    lab.put_zone(zone).await;
    lab.check().await.expect("the run's zone");
}

/// Row 11: no controller held the run's domain when the run began, so its plan leaves the
/// zone out and no new run would take it either: never a new run, but by hand no names on
/// either side. A zone Tenko holds under that name, whatever its kind, refuses the scope with
/// the updates off too, and the network stays in Windows: Tenko cannot see who else uses the
/// zone, so no text tells a person to delete it. Without the zone the scope passes.
#[tokio::test]
async fn no_run_takes_the_runs_domain_outside_the_plan() {
    for held in [
        None,
        Some(ZoneKind::Secondary),
        Some(ZoneKind::Forward),
        Some(ZoneKind::Stub),
        Some(ZoneKind::Primary),
    ] {
        let lab = Lab::new().await;
        let mut plan = plan();
        plan.zones.retain(|zone| *zone != name(FORWARD));
        lab.delete_zone(FORWARD).await;
        if let Some(kind) = held {
            let mut zone = lab.zone(FORWARD, false);
            zone.kind = kind;
            lab.put_zone(zone).await;
        }
        let reason = if held == Some(ZoneKind::Primary) {
            "not_flipped"
        } else {
            "not_primary"
        };
        lab.domain(Some(FORWARD)).await;
        let refused = async |updates: bool| {
            let run = lab.run().await;
            let result = lab.check_with(&run, &plan, None).await;
            let detail = zone_refused(result, FORWARD, reason);
            assert!(detail.contains("no run takes it"), "{held:?}: {detail}");
            let ending = if held.is_some() { STAYS } else { BY_HAND };
            assert!(detail.ends_with(ending), "{held:?} {updates}: {detail}");
            assert!(!detail.contains("DELETE /dns/"), "{held:?}: {detail}");
        };
        lab.push(2, naming(Some(FORWARD), true)).await;
        lab.put_scope(unnamed).await;
        refused(true).await;

        lab.push(3, naming(Some(FORWARD), false)).await;
        lab.put_scope(|scope| {
            unnamed(scope);
            off(scope);
        })
        .await;
        if held.is_some() {
            refused(false).await;
            lab.delete_zone(FORWARD).await;
        }
        let run = lab.run().await;
        let checked = lab.check_with(&run, &plan, None).await;
        let checked = checked.unwrap_or_else(|error| panic!("{held:?}: {error:?}"));
        assert_eq!(checked.forward, None);
    }
}

/// Row 11: an option 15 that is no domain name counts as set, though no zone can have its
/// name: refused for the run's domain with the value in the text, until both sides have a
/// domain name. A forward zone that stands makes it no matter.
#[tokio::test]
async fn an_option_15_that_is_no_domain_name_is_refused() {
    const WORDS: &str = "two names";
    let lab = Lab::new().await;
    let mut sequence = 2;
    for updates in [true, false] {
        lab.push(sequence, naming(Some(WORDS), updates)).await;
        lab.domain(Some(WORDS)).await;
        lab.put_scope(unnamed).await;
        let detail = not_primary(lab.check().await, FORWARD);
        assert!(detail.contains("missing"), "{detail}");
        assert!(detail.contains(WORDS), "{detail}");
        let act = "correct it in Windows, on both partners, and in Tenko";
        assert!(detail.contains(act), "{detail}");
        assert!(detail.contains("wait for the push, then in"), "{detail}");
        assert!(detail.ends_with(BY_HAND), "{detail}");
        lab.put_scope(|_| {}).await;
        lab.check().await.expect("a forward zone that stands");

        lab.push(sequence + 1, naming(Some(FORWARD), updates)).await;
        lab.domain(Some(FORWARD)).await;
        lab.put_scope(unnamed).await;
        lab.check().await.expect("a domain name on both sides");
        sequence += 2;
    }
}

/// A difference of the scope is refused before any zone, and the forward zone before the
/// reverse one.
#[tokio::test]
async fn the_differences_come_before_the_zones_and_the_forward_zone_first() {
    let lab = Lab::new().await;
    lab.delete_zone(REVERSE).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = Some(ZoneId::generate()))
        .await;
    lab.set(OptionOwner::Scope(lab.scope), tenko(&[(42, 9)]))
        .await;
    assert_eq!(verdict(lab.check().await), Some(differs("scope:42")));
    lab.domain(None).await;
    not_primary(lab.check().await, FORWARD);
    // Both zones in one text, the forward one first: of an act by hand and a new run, the
    // later one ends it.
    lab.push(2, naming(Some(OTHER), true)).await;
    lab.domain(Some(OTHER)).await;
    lab.put_scope(unnamed).await;
    let detail = not_primary(lab.check().await, OTHER);
    assert!(detail.contains("let it take DHCP updates"), "{detail}");
    assert!(detail.contains(REVERSE), "{detail}");
    assert!(detail.ends_with(NEW_RUN), "{detail}");
    lab.push(3, |_| {}).await;
    lab.domain(None).await;
    lab.put_scope(|_| {}).await;
    not_primary(lab.check().await, REVERSE);
}

/// A zone the names go to that is closed to DHCP updates is a person's to open.
#[tokio::test]
async fn a_zone_closed_to_dhcp_is_opened_by_hand() {
    let lab = Lab::new().await;
    for zone in [FORWARD, REVERSE] {
        lab.change_zone(zone, |zone| zone.update.dhcp = Some(false))
            .await;
        let detail = zone_refused(lab.check().await, zone, "no_dhcp_updates");
        assert!(detail.ends_with(BY_HAND), "{detail}");
        // The PATCH replaces the policy whole: with `dhcp` alone the zone's other updates end.
        assert!(detail.contains("send its whole `update` back"), "{detail}");
        lab.change_zone(zone, |zone| zone.update.dhcp = Some(true))
            .await;
        lab.check().await.expect("open");
    }
}

/// A forward zone that is gone while the zone of the names stands: the scope names that zone,
/// or none, which is the same zone by option 15.
#[tokio::test]
async fn a_forward_zone_that_is_gone_is_set_to_the_zone_of_the_domain() {
    let lab = Lab::new().await;
    lab.push(2, naming(Some(FORWARD), true)).await;
    lab.domain(Some(FORWARD)).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = Some(ZoneId::generate()))
        .await;
    let detail = not_primary(lab.check().await, FORWARD);
    assert!(detail.contains("set it to this zone"), "{detail}");
    let (forward, ..) = lab.zone_named(FORWARD).await;
    for named in [Some(forward), None] {
        lab.put_scope(|scope| scope.ddns.forward_zone = named).await;
        lab.check().await.expect("the zone of the domain");
    }
}

// ---------------------------------------------------------------------------------------
// The reverse zones.

/// A zone of Tenko's that forwards the reverse names of the network elsewhere, or holds a copy
/// of them, takes no PTR, and the plan does not name it. The text never offers it as the
/// scope's forward zone, under which every client would lose its name. The acts are the
/// network's own reverse zone, or no reverse names on either side.
#[tokio::test]
async fn a_reverse_zone_outside_the_plan_has_acts_of_its_own() {
    const WIDER: &str = "0.192.in-addr.arpa";
    for kind in [ZoneKind::Forward, ZoneKind::Stub, ZoneKind::Secondary] {
        let lab = Lab::new().await;
        lab.delete_zone(REVERSE).await;
        let mut wider = lab.zone(WIDER, false);
        wider.kind = kind;
        lab.put_zone(wider).await;
        let mut plan = plan();
        plan.zones = vec![name(FORWARD)];
        let run = lab.run().await;
        let detail = not_primary(lab.check_with(&run, &plan, None).await, WIDER);
        assert!(!detail.contains("`forward_zone`"), "{kind:?}: {detail}");
        assert!(detail.ends_with(BY_HAND), "{kind:?}: {detail}");

        let own = lab.put_zone(lab.zone(REVERSE, false)).await;
        let checked = lab.check_with(&run, &plan, None).await;
        let checked = checked.expect("the network's own reverse zone");
        assert_eq!(checked.reverse.into_keys().collect::<Vec<_>>(), [own]);
        lab.delete_zone(REVERSE).await;

        lab.push(2, |snapshot| {
            let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
            ddns.expect("the fixture's").reverse = false;
        })
        .await;
        lab.put_scope(|scope| scope.ddns.reverse = false).await;
        let run = lab.run().await;
        let checked = lab.check_with(&run, &plan, None).await;
        checked.expect("no reverse names on either side");
    }
}

// ---------------------------------------------------------------------------------------
// Row 14: the reverse zones of the plan.

/// Row 14: the plan takes the network's reverse zone over, and Tenko has none, or a secondary
/// one: refused, since Tenko would write no reverse name there. A plan zone that is gone needs
/// a new run.
#[tokio::test]
async fn a_reverse_zone_of_the_plan_that_tenko_lacks_is_refused() {
    let lab = Lab::new().await;
    let (_, zone, _) = lab.zone_named(REVERSE).await;
    lab.delete_zone(REVERSE).await;
    let detail = not_primary(lab.check().await, REVERSE);
    assert!(detail.ends_with(NEW_RUN), "{detail}");
    lab.put_zone(zone).await;
    lab.check().await.expect("the run's zone");

    lab.change_zone(REVERSE, |zone| zone.kind = ZoneKind::Secondary)
        .await;
    let detail = not_primary(lab.check().await, REVERSE);
    assert!(detail.ends_with(BY_HAND), "the DNS window's flip: {detail}");
    lab.change_zone(REVERSE, |zone| zone.kind = ZoneKind::Primary)
        .await;
    lab.check().await.expect("flipped");
}

/// Row 14: a network for which the plan has no reverse zone passes with its reverse names on:
/// Windows' DNS servers held none, so there is none to take over, and its forward names go on.
#[tokio::test]
async fn a_network_without_a_reverse_zone_in_the_plan_passes() {
    let lab = Lab::new().await;
    lab.delete_zone(REVERSE).await;
    let mut plan = plan();
    plan.zones.retain(|zone| *zone != name(REVERSE));
    let run = lab.run().await;
    let checked = lab.check_with(&run, &plan, None).await.expect("ready");
    assert!(checked.reverse.is_empty());
    let (forward, _, revision) = lab.zone_named(FORWARD).await;
    assert_eq!(checked.forward, Some((forward, name(FORWARD), revision)));
}

/// Row 14: a scope Tenko writes no reverse name for needs no reverse zone: `reverse` off, or
/// the updates off, on both sides.
#[tokio::test]
async fn a_scope_without_reverse_names_needs_no_reverse_zone() {
    let lab = Lab::new().await;
    lab.delete_zone(REVERSE).await;
    let without: [fn(&mut DdnsPolicy); 2] =
        [|ddns| ddns.reverse = false, |ddns| ddns.enabled = false];
    for (change, sequence) in without.into_iter().zip(2..) {
        lab.push(sequence, |snapshot| {
            let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
            change(ddns.expect("the fixture's"));
        })
        .await;
        lab.put_scope(|scope| change(&mut scope.ddns)).await;
        lab.check().await.expect("no reverse names");
    }
}

/// Row 14: a zone of the plan around the network, here of its /16, is the network's reverse
/// zone; one of another network is not.
#[tokio::test]
async fn a_wider_reverse_zone_of_the_plan_is_judged() {
    const WIDER: &str = "0.192.in-addr.arpa";
    let lab = Lab::new().await;
    lab.delete_zone(REVERSE).await;
    let mut plan = plan();
    plan.zones = vec![name(FORWARD), name(WIDER)];
    let run = lab.run().await;
    not_primary(lab.check_with(&run, &plan, None).await, WIDER);
    lab.put_zone(lab.zone(WIDER, true)).await;
    lab.check_with(&run, &plan, None).await.expect("ready");
    plan.zones[1] = name("3.0.192.in-addr.arpa");
    let other = lab.check_with(&run, &plan, None).await;
    other.expect("the reverse zone of another network");
}

const WIDE: &str = "198.18.0.0/16";

/// The fixture's scope as the network `198.18.0.0/16`.
fn wide(scope: &mut IrScope) {
    of_network(scope, WIDE);
}

/// The fixture's scope as the network `cidr`, which holds `198.18.5.0/24`.
fn of_network(scope: &mut IrScope, cidr: &str) {
    scope.cidr = cidr.parse().expect("net");
    scope.ranges = vec![IrRange {
        first: [198, 18, 5, 10].into(),
        last: [198, 18, 6, 200].into(),
    }];
    scope.exclusions.clear();
}

impl Lab {
    /// Tenko's network and its range are those of [`wide`].
    async fn widen(&self) {
        self.widen_to(WIDE).await;
    }

    /// Tenko's network and its range are those of [`of_network`].
    async fn widen_to(&self, cidr: &str) {
        for range in self.ranges().await {
            self.delete_range(range.id).await;
        }
        for exclusion in self.exclusions().await {
            self.include(exclusion).await;
        }
        let view = self.view().await;
        let row = view.get_typed(&PREFIXES, &self.scope).expect("read");
        let (mut prefix, _) = row.expect("prefix");
        let stamp = Stamp::new(self.env.now(), self.principal());
        let mut source = bare().dhcp.scopes.remove(0);
        of_network(&mut source, cidr);
        self.write(|batch| {
            batch.delete_typed(&PREFIX_CIDRS, &(prefix.vrf, prefix.cidr));
            prefix.cidr = source.cidr;
            batch
                .put_typed(&PREFIXES, &prefix.id, &prefix)
                .expect("prefix");
            batch
                .put_typed(&PREFIX_CIDRS, &(prefix.vrf, prefix.cidr), &prefix.id)
                .expect("index");
            prepared::stage_ranges(batch, prefix.id, &source, &stamp);
        })
        .await;
    }
}

/// Row 14: each zone of the plan inside the network is judged, by name: two zones of a /24 in
/// a /16.
#[tokio::test]
async fn the_reverse_zones_of_the_plan_inside_the_network_are_judged_by_name() {
    const INSIDE: [&str; 2] = ["5.18.198.in-addr.arpa", "6.18.198.in-addr.arpa"];
    let lab = Lab::new().await;
    lab.widen().await;
    lab.push(2, |snapshot| wide(&mut snapshot.dhcp.scopes[0]))
        .await;
    let mut plan = plan();
    plan.scopes = vec![WIDE.parse().expect("net")];
    plan.zones = vec![name(INSIDE[1]), name(INSIDE[0]), name(FORWARD)];
    let run = lab.run().await;
    for zone in INSIDE {
        let result = lab.check_on(&lab.service, &run, &plan, WIDE, None).await;
        not_primary(result, zone);
        lab.put_zone(lab.zone(zone, true)).await;
    }
    let result = lab.check_on(&lab.service, &run, &plan, WIDE, None).await;
    assert_eq!(result.expect("ready").scope, lab.scope);
}

/// A network wider than a /16 is refused, and only a new run without it goes on: no act by
/// hand narrows it, and a run takes every server of the domain.
#[tokio::test]
async fn a_network_wider_than_a_16_needs_a_new_run() {
    const WIDER: &str = "198.18.0.0/15";
    let lab = Lab::new().await;
    lab.widen_to(WIDER).await;
    lab.push(2, |snapshot| {
        of_network(&mut snapshot.dhcp.scopes[0], WIDER);
    })
    .await;
    let mut plan = plan();
    plan.scopes = vec![WIDER.parse().expect("net")];
    let run = lab.run().await;
    let result = lab.check_on(&lab.service, &run, &plan, WIDER, None).await;
    let error = result.expect_err("refused");
    assert!(error.detail.ends_with(NEW_RUN), "{}", error.detail);
    assert_eq!(verdict(Err(error)), Some(differs("prefix")));
}

// ---------------------------------------------------------------------------------------
// Row 13: no name is taken over when Tenko writes none.

/// Row 13: with the updates off on both sides Tenko writes no name, so step 1 gives the
/// adoption no forward zone; the leases are taken over and the reverse zones are as before.
/// No reverse zone is judged then: one closed to DHCP, and one that is gone, pass.
#[tokio::test]
async fn a_scope_without_updates_takes_no_name_over() {
    let lab = Lab::new().await;
    let named = lab.check().await.expect("ready");
    let (forward, _, revision) = lab.zone_named(FORWARD).await;
    assert_eq!(named.forward, Some((forward, name(FORWARD), revision)));
    lab.push(2, naming(None, false)).await;
    lab.put_scope(off).await;
    let checked = lab.check().await.expect("ready");
    assert_eq!(checked.forward, None);
    assert_eq!(checked.reverse, named.reverse, "as before");

    lab.change_zone(REVERSE, |zone| zone.update.dhcp = Some(false))
        .await;
    assert_eq!(lab.check().await.expect("ready").forward, None);
    lab.delete_zone(REVERSE).await;
    assert_eq!(lab.check().await.expect("ready").forward, None);
}

/// Row 13: with neither option 15 nor a forward zone Tenko has no zone to write a name in, and
/// takes none over, also with the reverse zone closed to DHCP. It passes only while Windows
/// updates nothing (row 8).
#[tokio::test]
async fn a_scope_without_a_domain_takes_no_name_over() {
    let lab = Lab::new().await;
    lab.push(2, naming(None, false)).await;
    lab.put_scope(unnamed).await;
    let checked = lab.check().await.expect("ready");
    assert_eq!(checked.forward, None);
    lab.change_zone(REVERSE, |zone| zone.update.dhcp = Some(false))
        .await;
    assert_eq!(lab.check().await.expect("ready").forward, None);
}

/// Row 13: with `reverse` off on both sides Tenko writes the forward names, which are taken
/// over.
#[tokio::test]
async fn a_scope_without_reverse_names_takes_its_forward_names_over() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").reverse = false;
    })
    .await;
    lab.put_scope(|scope| scope.ddns.reverse = false).await;
    let (forward, _, revision) = lab.zone_named(FORWARD).await;
    assert_eq!(
        lab.check().await.expect("ready").forward,
        Some((forward, name(FORWARD), revision))
    );
}

/// Row 13: a scope without names keeps the refusals of the run's own zone, which the whole
/// run rests on, and of a signed reverse zone.
#[tokio::test]
async fn a_scope_without_updates_keeps_the_refusals_of_the_runs_zone() {
    let lab = Lab::new().await;
    lab.push(2, naming(None, false)).await;
    lab.put_scope(off).await;
    let (_, forward, _) = lab.zone_named(FORWARD).await;
    let (_, reverse, _) = lab.zone_named(REVERSE).await;

    lab.change_zone(FORWARD, |zone| zone.kind = ZoneKind::Secondary)
        .await;
    not_primary(lab.check().await, FORWARD);
    lab.put_zone(forward.clone()).await;

    let person = lab.admin.principal.clone();
    lab.change_zone(FORWARD, |zone| zone.created.by = person)
        .await;
    let detail = zone_refused(lab.check().await, FORWARD, "not_flipped");
    assert!(detail.ends_with(STAYS), "{detail}");
    lab.put_zone(forward.clone()).await;

    for (apex, zone) in [(FORWARD, forward), (REVERSE, reverse)] {
        lab.change_zone(apex, |zone| zone.dnssec.mode = DnssecMode::Online)
            .await;
        let (code, params) = refused(lab.check().await);
        assert_eq!(
            (code.as_str(), params["zone"].as_str()),
            (codes::TAKEOVER_SIGNED_ZONE, apex)
        );
        lab.put_zone(zone).await;
    }
    assert_eq!(lab.check().await.expect("ready").forward, None);
}

/// Step 1 of a /16 with 10,000 reservations, as a run prepared them, answers within 10 s. A
/// measurement: not in the normal suite; whoever changes the check runs it by name in a release
/// build (`cargo test --release -p tenko-migrate --test takeover_check
/// step_1_judges_the_widest_scope -- --ignored --nocapture`).
#[tokio::test]
#[ignore = "a measurement of the widest scope; runner: crates/tenko-migrate/tests/takeover_check/zones.rs"]
async fn step_1_judges_the_widest_scope_within_its_bound() {
    let hosts =
        || (10_u8..50).flat_map(|c| (1_u8..=250).map(move |d| Ipv4Addr::new(198, 18, c, d)));
    let lab = Lab::new().await;
    lab.widen().await;
    let view = lab.view().await;
    let row = view.get_typed(&MIRRORS, &lab.mirror).expect("read");
    let (mut mirror, _) = row.expect("mirror");
    mirror.created = Stamp::new(lab.env.now(), lab.principal());
    let row = view.get_typed(&PREFIXES, &lab.scope).expect("read");
    let (prefix, _) = row.expect("prefix");
    lab.write(|batch| {
        batch
            .put_typed(&MIRRORS, &mirror.id, &mirror)
            .expect("mirror");
    })
    .await;
    let hosts: Vec<Ipv4Addr> = hosts().collect();
    assert_eq!(hosts.len(), 10_000);
    for chunk in hosts.chunks(100) {
        lab.write(|batch| {
            for ip in chunk {
                let stamp = &mirror.created;
                prepared::stage_reservation(view.as_ref(), batch, &prefix, *ip, stamp);
            }
        })
        .await;
    }
    lab.push(2, |snapshot| {
        let scope = &mut snapshot.dhcp.scopes[0];
        wide(scope);
        scope.reservations = hosts.iter().copied().map(prepared::reservation).collect();
    })
    .await;
    lab.put_zone(lab.zone("18.198.in-addr.arpa", true)).await;
    let mut plan = plan();
    plan.scopes = vec![WIDE.parse().expect("net")];
    plan.zones = vec![name("18.198.in-addr.arpa"), name(FORWARD)];
    let run = lab.run().await;
    let began = std::time::Instant::now();
    let result = lab.check_on(&lab.service, &run, &plan, WIDE, None).await;
    let took = began.elapsed();
    println!("a /16 with 10,000 reservations: step 1 {took:?}");
    result.expect("ready");
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
}
