//! Step 1 compares Tenko's scope with Windows' as the engine would serve it: one difference
//! at a time on a scope as prepared, by the `item` its refusal names; then the zones the
//! names go to, and how a refusal ends.

use tenko_core::{
    RangeId,
    dhcp::{
        AddressRange, ClassId, Condition, Match, Policy, PolicyAction, PolicyId, PoolSettings,
        Term,
        tables::{POLICIES, POOLS},
    },
};
use tenko_ipam::tables::PREFIX_RANGES;

use super::*;

const FORWARD: &str = "corp.example.test";
const REVERSE: &str = "2.0.192.in-addr.arpa";

fn loss(code: &'static str) -> LossEntry {
    LossEntry {
        location: SourceLocation::default(),
        code: code.into(),
        detail: "for no scope".to_owned(),
    }
}

/// An enabled policy named `lab` that does `action`.
fn policy(lab: &Lab, scope: Option<PrefixId>, action: PolicyAction) -> Policy {
    let stamp = Stamp::new(lab.env.now(), lab.admin.principal.clone());
    let host = Match::HostName {
        value: "lab".to_owned(),
        prefix: true,
    };
    Policy {
        id: PolicyId::generate(),
        name: "lab".to_owned(),
        scope,
        order: 1,
        enabled: true,
        condition: Condition {
            join: tenko_core::dhcp::Join::And,
            terms: vec![Term::Match(host)],
        },
        action,
        description: None,
        created: stamp.clone(),
        updated: stamp,
    }
}

fn range() -> PolicyAction {
    PolicyAction {
        range: Some(AddressRange {
            first: [192, 0, 2, 150].into(),
            last: [192, 0, 2, 160].into(),
        }),
        ..PolicyAction::default()
    }
}

/// The scope's lease time with `change`.
fn lease(change: fn(&mut LeaseTimes)) -> LeaseTimes {
    let mut lease = LeaseTimes::fixed(691_200);
    change(&mut lease);
    lease
}

impl Lab {
    /// Acknowledges every loss of the newest push, the `sequence`th.
    pub(super) async fn acknowledge(&self, sequence: u64) {
        let losses = self.service.losses(self.mirror).await.expect("losses");
        let keys: Vec<String> = losses.entries.iter().map(|item| item.key.clone()).collect();
        let acked = self
            .service
            .ack(&self.admin, self.mirror, sequence, &keys)
            .await;
        acked.expect("acknowledged");
    }

    /// The one range of the scope.
    async fn pool(&self) -> RangeId {
        let view = self.view().await;
        let ranges = view.scan_typed(&PREFIX_RANGES, KeyRange::all(), 2, false);
        ranges.expect("ranges")[0].0.1
    }

    async fn put_policy(&self, policy: Policy) {
        self.write(|batch| {
            batch
                .put_typed(&POLICIES, &policy.id, &policy)
                .expect("policy");
        })
        .await;
    }

    async fn put_pool(&self, change: impl FnOnce(&mut PoolSettings)) {
        let mut pool = PoolSettings {
            range: self.pool().await,
            classes: Vec::new(),
            lease: None,
            updated: Stamp::new(self.env.now(), self.admin.principal.clone()),
        };
        change(&mut pool);
        self.write(|batch| {
            batch.put_typed(&POOLS, &pool.range, &pool).expect("pool");
        })
        .await;
    }

    /// The items step 1 refuses the scope by.
    async fn refused_by(&self) -> Option<String> {
        let (code, item) = verdict(self.check().await)?;
        assert_eq!(code, codes::TAKEOVER_DIFF);
        Some(item)
    }
}

/// One setting of Tenko's scope row other than what the prepare wrote.
#[tokio::test]
async fn a_setting_of_the_scope_windows_does_not_have_is_refused() {
    type Case = (fn(&mut Scope), Option<&'static str>);
    let cases: [Case; 10] = [
        (|_| {}, None),
        (
            |s| s.lease = Some(lease(|l| l.default_secs = 600)),
            Some("lease_secs"),
        ),
        (
            |s| s.lease = Some(lease(|l| l.min_secs = 600)),
            Some("lease_secs"),
        ),
        (
            |s| s.lease = Some(lease(|l| l.max_secs += 1)),
            Some("lease_secs"),
        ),
        // T1 and T2 are Tenko's own.
        (|s| s.lease = Some(lease(|l| l.t1_secs = Some(600))), None),
        (|s| s.classes = vec![ClassId::generate()], Some("classes")),
        (
            |s| s.server_id = Some([192, 0, 2, 2].into()),
            Some("server_id"),
        ),
        (
            |s| s.shared_network = Some(SharedNetworkId::generate()),
            Some("shared_network"),
        ),
        // Without a zone of its own the names go by option 15, which neither side sets.
        (|s| s.ddns.forward_zone = None, None),
        (|s| s.ddns.ttl = Some(60), None),
    ];
    let lab = Lab::new().await;
    for (k, (change, item)) in cases.into_iter().enumerate() {
        lab.put_scope(change).await;
        assert_eq!(lab.refused_by().await.as_deref(), item, "case {k}");
    }
}

/// Windows' range and exclusions, and a scope no partner has active.
#[tokio::test]
async fn a_range_or_a_state_of_windows_that_tenko_lacks_is_refused() {
    type Case = (fn(&mut MirrorSnapshot), &'static [&'static str]);
    let cases: [Case; 3] = [
        (
            |s| s.dhcp.scopes[0].ranges[0].last = [192, 0, 2, 198].into(),
            &[
                "pool 192.0.2.100-192.0.2.198",
                "pool 192.0.2.100-192.0.2.199",
            ],
        ),
        (
            |s| s.dhcp.scopes[0].exclusions.clear(),
            &["exclusion 192.0.2.100-192.0.2.109"],
        ),
        (|s| s.dhcp.scopes[0].active = false, &["active"]),
    ];
    let lab = Lab::new().await;
    for (sequence, (change, items)) in (2..).zip(cases) {
        lab.push(sequence, change).await;
        let refused = lab.refused_by().await.expect("refused");
        let mut found: Vec<&str> = refused.split(',').collect();
        found.sort_unstable();
        assert_eq!(found, items);
    }
}

/// Windows has no pool level: a pool with settings of its own serves its clients otherwise.
#[tokio::test]
async fn a_pool_with_settings_of_its_own_is_refused() {
    let lab = Lab::new().await;
    lab.put_pool(|pool| pool.lease = Some(lease(|lease| lease.max_secs += 1)))
        .await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("pool:lease_secs"));
    lab.put_pool(|pool| pool.classes = vec![ClassId::generate()])
        .await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("pool:classes"));
    lab.put_pool(|_| {}).await;
    let owner = OptionOwner::Pool(lab.pool().await);
    lab.set(owner, tenko(&[(6, 5)])).await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("pool:6"));
    // A pool that follows the scope's own wrong time is not named beside it.
    lab.set(owner, Vec::new()).await;
    lab.put_scope(|scope| scope.lease = Some(lease(|lease| lease.min_secs = 600)))
        .await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("lease_secs"));
}

/// A route, or the domain that chooses the zone of the names, that only Tenko's server
/// options give: the item names the level. Another code of that level passes.
#[tokio::test]
async fn a_route_or_a_domain_only_tenkos_server_gives_is_refused() {
    let lab = Lab::new().await;
    for (code, item) in [
        (3, Some("server:3")),
        (108, Some("server:108")),
        (121, Some("server:121")),
        (249, Some("server:249")),
        (42, None),
        // The scope names its own zone.
        (15, None),
    ] {
        lab.set(
            OptionOwner::Server,
            vec![OptionValue::v4(code, vec![0, 0, 0, 0])],
        )
        .await;
        assert_eq!(lab.refused_by().await.as_deref(), item, "{code}");
    }
    let domain = OptionValue::v4(15, FORWARD.as_bytes().to_vec());
    lab.set(OptionOwner::Server, vec![domain]).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = None).await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("server:15"));
}

/// A policy that serves some clients otherwise is refused, the scope's own not once Windows
/// had policies there (its loss entry says so), a server's one always.
#[tokio::test]
async fn a_policy_that_serves_otherwise_is_refused() {
    let lab = Lab::new().await;
    let mut own = policy(&lab, Some(lab.scope), range());
    lab.put_policy(own.clone()).await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("policy:lab"));
    own.enabled = false;
    lab.put_policy(own.clone()).await;
    assert_eq!(lab.refused_by().await, None);
    // What it gives beside is no loss; a route is.
    own.enabled = true;
    own.action = PolicyAction::default();
    lab.put_policy(own.clone()).await;
    let owner = OptionOwner::Policy(own.id);
    lab.set(owner, tenko(&[(42, 9)])).await;
    assert_eq!(lab.refused_by().await, None);
    lab.set(owner, tenko(&[(3, 9)])).await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("policy:lab"));

    lab.push(2, |snapshot| {
        snapshot.losses.entries.push(loss(losses::POLICY));
    })
    .await;
    lab.acknowledge(2).await;
    assert_eq!(lab.refused_by().await, None);
    lab.put_policy(policy(&lab, None, range())).await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("server:policy:lab"));
}

/// Windows writes under a DNS suffix of its own, which no option tells: Tenko's scope must
/// name the zone. Hardened protects names whatever the scope says.
#[tokio::test]
async fn a_suffix_of_windows_needs_a_zone_and_hardened_protects() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.losses.entries.push(loss(losses::DDNS_SUFFIX));
    })
    .await;
    lab.acknowledge(2).await;
    assert_eq!(lab.refused_by().await, None);
    lab.put_scope(|scope| scope.ddns.forward_zone = None).await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("ddns"));

    let lab = Lab::new().await;
    let overwrite: fn(&mut MirrorSnapshot) = |snapshot| {
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").conflict = tenko_core::dhcp::DdnsConflict::Replace;
    };
    lab.push(2, overwrite).await;
    assert_eq!(lab.refused_by().await.as_deref(), Some("ddns"));
    for zone in [FORWARD, REVERSE] {
        lab.change_zone(zone, |zone| zone.update.dhcp = Some(true))
            .await;
    }
    lab.profile(Profile::Hardened).await;
    assert_eq!(lab.refused_by().await, None);
}

/// A reservation Tenko holds and does not serve: its address is not active (the diff asks a
/// decision), or lies in a smaller network inside the scope's, which has no scope of its own
/// (the diff has no row).
#[tokio::test]
async fn a_reservation_tenko_does_not_serve_is_refused() {
    type Case = (fn(&mut Address), &'static [DiffAction]);
    let lab = Lab::new().await;
    let person = lab.admin.principal.clone();
    let eth0 = lab
        .host_at(person, AssignmentMode::Reserved, (1, None), 10)
        .await;
    lab.push(2, reserving(&[(10, 1)])).await;
    assert_eq!(lab.refused_by().await, None);
    let view = lab.view().await;
    let addresses = view.scan_typed(&ADDRESSES, KeyRange::all(), 9, false);
    let (id, address, _) = (addresses.expect("read").into_iter())
        .find(|(_, address, _)| address.interface == Some(eth0))
        .expect("address");
    let changes: [Case; 2] = [
        (
            |address| address.status = Status::Deprecated,
            &[DiffAction::Decide],
        ),
        (|address| address.prefix = PrefixId::generate(), &[]),
    ];
    for (change, actions) in changes {
        let mut address = address.clone();
        change(&mut address);
        lab.write(|batch| {
            batch.put_typed(&ADDRESSES, &id, &address).expect("address");
        })
        .await;
        let rows = lab.rows().await;
        let found: Vec<DiffAction> = rows.iter().map(|(_, action)| *action).collect();
        assert_eq!(found, actions);
        assert_eq!(lab.refused_by().await.as_deref(), Some("192.0.2.10"));
    }
}

impl Lab {
    /// The zone step 1 refuses the scope by, its reason and the text.
    async fn zone_refused(&self) -> Option<(String, String, String)> {
        let error = self.check().await.err()?;
        assert_eq!(error.code, codes::TAKEOVER_ZONE, "{}", error.detail);
        let param = |key: &str| error.params[key].clone();
        Some((param("zone"), param("reason"), error.detail.clone()))
    }

    async fn delete_zone(&self, apex: &str) {
        let (id, ..) = self.zone_named(apex).await;
        self.write(|batch| {
            batch.delete_typed(&ZONES, &id);
        })
        .await;
    }
}

const BY_HAND: &str = "The script cancels this window's jobs (by hand: cancel them). Do this, start the window again on the run's page, then run the script again.";
const NEW_RUN: &str = "Run the script with -Reverse to the run's start, have a person close the run, then start a new one.";

/// Tenko writes reverse names, and the plan names a reverse zone of the network that Tenko
/// lacks or does not hold as primary: they would go nowhere. The DNS window flips a zone it
/// holds; one that is gone needs a new run.
#[tokio::test]
async fn a_reverse_zone_of_the_plan_that_tenko_does_not_write_is_refused() {
    let lab = Lab::new().await;
    lab.change_zone(REVERSE, |zone| zone.kind = ZoneKind::Secondary)
        .await;
    let (zone, reason, text) = lab.zone_refused().await.expect("refused");
    assert_eq!((zone.as_str(), reason.as_str()), (REVERSE, "not_primary"));
    assert!(text.ends_with(BY_HAND), "{text}");
    lab.delete_zone(REVERSE).await;
    let (zone, reason, text) = lab.zone_refused().await.expect("refused");
    assert_eq!((zone.as_str(), reason.as_str()), (REVERSE, "not_primary"));
    assert!(text.ends_with(NEW_RUN), "{text}");

    // A zone around the network, and one of another network.
    let run = lab.run().await;
    let mut wide = plan();
    let named = |zone: &str| [name(FORWARD), name(zone)].to_vec();
    wide.zones = named("0.192.in-addr.arpa");
    let (code, params) = refused(lab.check_with(&run, &wide, None).await);
    assert_eq!(code, codes::TAKEOVER_ZONE);
    assert_eq!(params["zone"], "0.192.in-addr.arpa");
    wide.zones = named("3.0.192.in-addr.arpa");
    lab.check_with(&run, &wide, None).await.expect("ready");

    lab.push(2, |snapshot| {
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").reverse = false;
    })
    .await;
    lab.put_scope(|scope| scope.ddns.reverse = false).await;
    assert_eq!(lab.zone_refused().await, None);
}

/// The zone of the names is missing: the `forward_zone` is gone, or option 15 names none.
#[tokio::test]
async fn a_missing_zone_of_the_names_is_refused() {
    let lab = Lab::new().await;
    let gone = ZoneId::generate();
    lab.put_scope(|scope| scope.ddns.forward_zone = Some(gone))
        .await;
    let (zone, reason, text) = lab.zone_refused().await.expect("refused");
    assert_eq!((zone.as_str(), reason.as_str()), (FORWARD, "not_primary"));
    assert!(text.contains(&gone.to_string()), "{text}");
    assert!(
        text.contains("missing") && text.ends_with(BY_HAND),
        "{text}"
    );

    lab.put_scope(|scope| scope.ddns.forward_zone = None).await;
    let own = OptionOwner::Scope(lab.scope);
    for (sequence, domain, zone) in [
        (2, "other.example.test", "other.example.test"),
        (3, "two names", FORWARD),
    ] {
        lab.push(sequence, |snapshot| {
            snapshot.dhcp.scopes[0].options = vec![option(15, &[domain])];
        })
        .await;
        lab.set(own, vec![OptionValue::v4(15, domain.as_bytes().to_vec())])
            .await;
        let (found, reason, text) = lab.zone_refused().await.expect("refused");
        assert_eq!((found.as_str(), reason.as_str()), (zone, "not_primary"));
        assert!(text.contains("missing") && text.contains(domain), "{text}");
        assert!(text.ends_with(BY_HAND), "{text}");
    }
    // A zone of its own that stands goes before the option.
    lab.put_scope(|_| {}).await;
    assert_eq!(lab.zone_refused().await, None);
    // The run's domain is no zone a person makes.
    lab.push(4, |snapshot| {
        snapshot.dhcp.scopes[0].options = vec![option(15, &[FORWARD])];
    })
    .await;
    lab.set(own, vec![OptionValue::v4(15, FORWARD.as_bytes().to_vec())])
        .await;
    lab.delete_zone(FORWARD).await;
    lab.put_scope(|_| {}).await;
    let (_, _, text) = lab.zone_refused().await.expect("refused");
    assert!(text.ends_with(NEW_RUN), "{text}");
}

/// Tenko writes no name for the scope: none is taken over, and no zone is judged.
#[tokio::test]
async fn a_scope_tenko_writes_no_name_for_gives_none_to_take_over() {
    let lab = Lab::new().await;
    lab.change_zone(REVERSE, |zone| zone.update.dhcp = Some(false))
        .await;
    lab.put_scope(|scope| scope.ddns.forward_zone = None).await;
    let checked = lab.check().await.expect("ready");
    assert_eq!(checked.forward, None);
    assert_eq!(checked.reverse.len(), 1);
}

/// One item that only a new run gets past ends the whole refusal so.
#[tokio::test]
async fn a_refusal_ends_as_the_item_that_needs_a_new_run() {
    let lab = Lab::new().await;
    lab.put_scope(|scope| scope.classes = vec![ClassId::generate()])
        .await;
    let error = lab.check().await.expect_err("refused");
    assert!(error.detail.ends_with(BY_HAND), "{}", error.detail);
    lab.put_scope(|scope| {
        scope.classes = vec![ClassId::generate()];
        scope.server_id = Some([192, 0, 2, 2].into());
    })
    .await;
    let error = lab.check().await.expect_err("refused");
    assert_eq!(error.params["item"], "classes,server_id");
    assert!(error.detail.ends_with(NEW_RUN), "{}", error.detail);

    // Windows keys the client by something else than a MAC address.
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        reserving(&[(10, 1)])(snapshot);
        let client = &mut snapshot.dhcp.scopes[0].reservations[0].client;
        (client.mac, client.client_id) = (None, Some(HexBytes(vec![1, 2, 3, 4, 5, 6, 7])));
    })
    .await;
    let error = lab.check().await.expect_err("refused");
    assert_eq!(error.params["item"], "192.0.2.10");
    assert!(error.detail.ends_with(NEW_RUN), "{}", error.detail);
}
