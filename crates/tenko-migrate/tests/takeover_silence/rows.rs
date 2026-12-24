//! The notice judges the scopes by step 1's rules again: what a person changes in Tenko after
//! step 1, so that the scope would be served or named otherwise than by Windows, refuses the
//! notice before Windows is told to be silent. Nothing is written and every job still waits.
//!
//! The second scope of the window is the one that differs. A refusal ends by what the person
//! does next: the window again, or a new run where only that helps. A row that step 1 read,
//! the scope's or a zone's, put back as it was is still a row changed since step 1; any other
//! row put back lets the notice through.
//!
//! | Row | Changed after step 1 | Expected |
//! |---|---|---|
//! | — | nothing; the scopes as prepared, their options set | noticed |
//! | 1 | a pool range or an exclusion only Tenko has | `diff`, `pool …`, `exclusion …`; gone: noticed |
//! | 2 | the pool's lease time, the scope's | `diff`, `pool:lease_secs`, `lease_secs` |
//! | 4 | the scope's classes, server identifier, shared network | `diff`, `classes`, `server_id` (a new run), `shared_network` |
//! | 6 | option 15 of Tenko's server, the scope without a forward zone | `diff`, `server:15` |
//! | 7 | a policy of the scope, of the server | `diff`, `policy:<name>`, `server:policy:<name>`; off: noticed |
//! | 8 | a DNS setting, the forward zone of another name than option 15, or none without option 15, among them | `diff`, `ddns` |
//! | 11 | the scope's forward zone names no zone; the run's zone is gone | `zone`, the run's domain, `not_primary` |
//! | 14 | the plan's reverse zone is gone, or secondary | `zone`, that zone, `not_primary` |
//! | 13 | step 1 stored a forward zone and Tenko writes no name, or none and Tenko writes names | `state`, `changed`, the network |

use tenko_core::{
    RangeId,
    dhcp::{
        Class, ClassId, Condition, ExclusionId, ExclusionRange, LeaseTimes, MacPattern, Match,
        Policy, PolicyAction, PolicyId, PoolSettings, SharedNetwork, SharedNetworkId, Term,
        tables::{CLASSES, EXCLUSIONS, POLICIES, POOLS, SHARED_NETWORKS},
    },
    ipam::{Range, RangeRole},
};
use tenko_dhcp::config::{
    ConfigService,
    classes::PolicyChange,
    effective::{ClientFacts, ImageMatcher},
};
use tenko_ipam::tables::{PREFIX_RANGES, RANGES};

use super::*;

const BY_HAND: &str = "The script cancels this window's jobs (by hand: cancel them). Do this, start the window again on the run's page (by hand: POST /migrate/runs/{id}/window), then run the script again.";
const NEW_RUN: &str = "Run the script with -Reverse to the run's start and remove each scope that the script says Tenko keeps. When a removal answers that the network is still in use, delete the addresses and ranges made by hand there and remove the scope again. Have a person close the run, then start a new one.";

/// The scope of the window that differs.
const K: usize = 1;

/// `198.18.1.<host>`.
fn at(host: u8) -> IpAddr {
    addr(1, host).into()
}

/// A window of two scopes, every job past step 1.
async fn window() -> Lab {
    Lab::new(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await
}

impl Lab {
    fn by_person(&self) -> Stamp {
        Stamp::new(self.clock.now(), self.admin.principal.clone())
    }

    /// The notice refused with `code`, after a look that nothing was written and every job
    /// still waits.
    async fn stopped(&self, code: &str) -> CodedError {
        let before = self.revision().await;
        let error = self.notice().await.expect_err(code);
        assert_eq!(
            (error.code.as_ref(), error.status),
            (code, 409),
            "{}",
            error.detail
        );
        assert_eq!(self.revision().await, before, "nothing written");
        assert!(self.row_states().await.iter().all(Option::is_none));
        let jobs = self.job_states().await;
        assert!(jobs.iter().all(|state| *state == JobState::Waiting));
        error
    }

    /// The notice refused for the one difference `item`, its text ending with `ending`.
    async fn differs(&self, item: &str, ending: &str) {
        let error = self.stopped(codes::TAKEOVER_DIFF).await;
        assert_eq!(
            (
                error.params["item"].as_str(),
                error.params["count"].as_str()
            ),
            (item, "1")
        );
        assert!(error.detail.ends_with(ending), "{item}: {}", error.detail);
    }

    /// The notice refused for the zone `apex`, not a primary zone in Tenko; the text.
    async fn lacks(&self, apex: &str) -> String {
        let error = self.stopped(codes::TAKEOVER_ZONE).await;
        assert_eq!(
            (
                error.params["zone"].as_str(),
                error.params["reason"].as_str()
            ),
            (apex, "not_primary")
        );
        error.detail
    }

    /// The notice refused because the row `key` names is another than step 1 read.
    async fn changed(&self, key: &str, value: &str) {
        let error = self.stopped(STATE).await;
        assert_eq!(
            (
                error.params["reason"].as_str(),
                error.params.get(key).map(String::as_str)
            ),
            ("changed", Some(value)),
            "{}",
            error.detail
        );
    }

    /// The differing scope's row changed by `change` is refused as `item`, and put back it is
    /// still not the row step 1 read.
    async fn scope_differs(&self, item: &str, ending: &str, change: impl FnOnce(&mut Scope)) {
        let prefix = self.prefixes[K];
        let view = self.view().await;
        let row = view.get_typed(&SCOPES, &prefix).expect("read");
        let (prepared, _) = row.expect("scope");
        drop(view);
        self.change_scope(K, change).await;
        self.differs(item, ending).await;
        self.change_scope(K, |scope| *scope = prepared).await;
        self.changed("scope", &net(1).to_string()).await;
    }

    /// The pool range of the differing scope.
    async fn pool_range(&self) -> RangeId {
        let view = self.view().await;
        let rows = view.scan_typed(&RANGES, KeyRange::all(), 10, false);
        let prefix = self.prefixes[K];
        let mut own =
            (rows.expect("ranges").into_iter()).filter(|(_, row, _)| row.prefix == prefix);
        own.next().expect("the prepared range").0
    }

    async fn policy(&self, id: PolicyId, scope: Option<PrefixId>, enabled: bool) {
        let policy = Policy {
            id,
            name: "printers".to_owned(),
            scope,
            order: 1,
            enabled,
            condition: Condition {
                join: Join::And,
                terms: vec![Term::Match(Match::Mac {
                    pattern: MacPattern::exact([0, 0, 0x5e, 0, 0x53, 0x31]),
                })],
            },
            action: PolicyAction::default(),
            description: None,
            created: self.by_person(),
            updated: self.by_person(),
        };
        self.write(|batch| {
            batch.put_typed(&POLICIES, &id, &policy).expect("policy");
        })
        .await;
    }
}

/// A window of two scopes as the prepare writes them, with Windows' options, option 15 of each
/// among them, set in Tenko; every job past step 1.
async fn named_by_option_15() -> Lab {
    let mut lab = Lab::prepare(Setup {
        scopes: 2,
        config: |dhcp| {
            dhcp.server_options = vec![server_option(6, "192.0.2.53")];
            for scope in &mut dhcp.scopes {
                scope.options = vec![server_option(15, DOMAIN)];
            }
        },
        ..Setup::default()
    })
    .await;
    lab.server_options(vec![OptionValue::v4(6, vec![192, 0, 2, 53])])
        .await;
    for prefix in lab.prefixes.clone() {
        let owner = OptionOwner::Scope(prefix);
        let set = OptionSet {
            owner,
            values: vec![OptionValue::v4(15, DOMAIN.as_bytes().to_vec())],
            updated: lab.by_person(),
        };
        lab.write(|batch| {
            batch.put_typed(&OPTION_SETS, &owner, &set).expect("set");
        })
        .await;
    }
    lab.start(Odd::None).await;
    lab
}

/// Scopes as the prepare writes them, with Windows' options set in Tenko, pass step 1 and the
/// notice.
#[tokio::test]
async fn prepared_scopes_with_their_options_set_are_noticed() {
    let lab = named_by_option_15().await;
    lab.notice().await.expect("noticed");
}

/// Row 1: a pool range, then an exclusion, that a person adds in Tenko after step 1.
#[tokio::test]
async fn a_range_only_tenko_has_refuses_the_notice() {
    let lab = window().await;
    let prefix = lab.prefixes[K];
    let range = Range {
        id: RangeId::generate(),
        prefix,
        first: at(10),
        last: at(20),
        role: RangeRole::DhcpPool,
        lease_secs: None,
        delegated_len: None,
        status: Status::Active,
        meta: Meta::new(lab.by_person()),
    };
    lab.write(|batch| {
        batch.put_typed(&RANGES, &range.id, &range).expect("range");
        batch
            .put_typed(&PREFIX_RANGES, &(prefix, range.id), &())
            .expect("index");
    })
    .await;
    lab.differs("pool 198.18.1.10-198.18.1.20", BY_HAND).await;
    lab.write(|batch| {
        batch.delete_typed(&RANGES, &range.id);
        batch.delete_typed(&PREFIX_RANGES, &(prefix, range.id));
    })
    .await;

    let exclusion = ExclusionRange {
        id: ExclusionId::generate(),
        scope: prefix,
        first: at(120),
        last: at(121),
        description: None,
        created: lab.by_person(),
    };
    lab.write(|batch| {
        batch
            .put_typed(&EXCLUSIONS, &(prefix, exclusion.id), &exclusion)
            .expect("exclusion");
    })
    .await;
    lab.differs("exclusion 198.18.1.120-198.18.1.121", BY_HAND)
        .await;
    lab.write(|batch| {
        batch.delete_typed(&EXCLUSIONS, &(prefix, exclusion.id));
    })
    .await;
    lab.notice().await.expect("noticed");
}

/// Row 2: another lease time of the pool, then of the scope.
#[tokio::test]
async fn another_lease_time_refuses_the_notice() {
    let lab = window().await;
    let range = lab.pool_range().await;
    let settings = PoolSettings {
        range,
        classes: Vec::new(),
        lease: Some(LeaseTimes::fixed(3_600)),
        updated: lab.by_person(),
    };
    lab.write(|batch| {
        batch.put_typed(&POOLS, &range, &settings).expect("pool");
    })
    .await;
    lab.differs("pool:lease_secs", BY_HAND).await;
    lab.write(|batch| {
        batch.delete_typed(&POOLS, &range);
    })
    .await;
    lab.notice().await.expect("noticed");

    let lab = window().await;
    lab.scope_differs("lease_secs", BY_HAND, |scope| {
        scope.lease = Some(LeaseTimes::fixed(3_600));
    })
    .await;
}

/// Row 4: classes, a server identifier and a shared network that a person gives the scope.
#[tokio::test]
async fn classes_an_identifier_or_a_shared_network_refuse_the_notice() {
    let lab = window().await;
    let class = Class {
        id: ClassId::generate(),
        name: "phones".to_owned(),
        matches: vec![Match::Mac {
            pattern: MacPattern::exact([0, 0, 0x5e, 0, 0x53, 0x30]),
        }],
        description: None,
        created: lab.by_person(),
        updated: lab.by_person(),
    };
    lab.write(|batch| {
        batch.put_typed(&CLASSES, &class.id, &class).expect("class");
    })
    .await;
    lab.scope_differs("classes", BY_HAND, |scope| scope.classes = vec![class.id])
        .await;

    let lab = window().await;
    lab.scope_differs("server_id", NEW_RUN, |scope| {
        scope.server_id = Some(at(2));
    })
    .await;

    let lab = window().await;
    let network = SharedNetwork {
        id: SharedNetworkId::generate(),
        name: "campus".to_owned(),
        interface: None,
        description: None,
        created: lab.by_person(),
        updated: lab.by_person(),
    };
    lab.write(|batch| {
        batch
            .put_typed(&SHARED_NETWORKS, &network.id, &network)
            .expect("shared network");
    })
    .await;
    lab.scope_differs("shared_network", BY_HAND, |scope| {
        scope.shared_network = Some(network.id);
    })
    .await;
}

/// Row 6: a domain of Tenko's server that Windows does not give chooses the zone of a scope
/// that writes names and names no zone. The other scope writes none, so the domain is nothing
/// to it; Windows writes none either, so that no other difference is there.
#[tokio::test]
async fn a_domain_only_tenkos_server_gives_refuses_the_notice() {
    let lab = Lab::new(Setup {
        scopes: 2,
        config: updates_off,
        ..Setup::default()
    })
    .await;
    let domain = OptionValue::v4(15, DOMAIN.as_bytes().to_vec());
    lab.server_options(vec![domain]).await;
    lab.scope_differs("server:15", BY_HAND, |scope| {
        (scope.ddns.enabled, scope.ddns.forward_zone) = (true, None);
    })
    .await;
}

/// Row 7: a policy that is switched on after step 1, of the scope and of the whole server, until
/// it is off again; it changes nothing that a client gets.
#[tokio::test]
async fn a_policy_switched_on_refuses_the_notice() {
    let lab = window().await;
    for (owner, item) in [
        (Some(lab.prefixes[K]), "policy:printers"),
        (None, "server:policy:printers"),
    ] {
        let id = PolicyId::generate();
        lab.policy(id, owner, true).await;
        lab.differs(item, BY_HAND).await;
        lab.policy(id, owner, false).await;
    }
    lab.notice().await.expect("noticed");
}

/// Row 7: a policy that waits, switched off, for the end of the takeover cannot be switched on
/// while the job is open, before the notice or after it. After the commit it can, and its
/// clients get its options.
#[tokio::test]
async fn a_policy_that_waits_is_switched_on_after_the_commit() {
    let lab = window().await;
    let prefix = lab.prefixes[K];
    let id = PolicyId::generate();
    lab.policy(id, Some(prefix), false).await;
    let owner = OptionOwner::Policy(id);
    let set = OptionSet {
        owner,
        values: vec![OptionValue::v4(42, vec![192, 0, 2, 9])],
        updated: lab.by_person(),
    };
    lab.write(|batch| {
        batch.put_typed(&OPTION_SETS, &owner, &set).expect("set");
    })
    .await;
    let config = ConfigService::with_direct_jobs(lab.store.clone());
    let switch_on = async || {
        let change = PolicyChange {
            enabled: Some(true),
            ..PolicyChange::default()
        };
        config.update_policy(&lab.admin, id, change, None).await
    };
    let held = async || {
        let error = switch_on().await.expect_err("held");
        assert!(error.is(codes::TAKEOVER_RUNNING), "{error:?}");
    };
    let given = async || {
        let view = lab.view().await;
        let client = ClientFacts {
            mac: Some([0, 0, 0x5e, 0, 0x53, 0x31]),
            ..ClientFacts::default()
        };
        let given = ConfigService::effective_options(view.as_ref(), prefix, &client, &ImageMatcher);
        let mut options = given.expect("the options").options.into_iter();
        options.any(|option| option.value.code == 42)
    };
    held().await;
    lab.notice().await.expect("noticed");
    held().await;
    lab.quiet().await;
    lab.quiet().await;
    lab.silence().await.expect("committed");
    lab.assert_committed().await;
    assert!(!given().await, "the scope's own until it is switched on");
    switch_on().await.expect("switched on");
    assert!(given().await, "the policy's option");
}

/// Row 8: a DNS setting that is not Windows' any more.
#[tokio::test]
async fn another_dns_setting_refuses_the_notice() {
    let lab = window().await;
    lab.scope_differs("ddns", BY_HAND, |scope| scope.ddns.reverse = false)
        .await;
}

/// Row 8 (d): Windows gives the scopes no option 15 and updates DNS, and after step 1 a person
/// takes the forward zone away from one of them.
#[tokio::test]
async fn no_forward_zone_without_a_domain_refuses_the_notice() {
    let lab = window().await;
    lab.scope_differs("ddns", BY_HAND, |scope| scope.ddns.forward_zone = None)
        .await;
}

/// Row 8 (c): Windows writes the names of the scopes under their option 15, and after step 1 a
/// person gives one of them a forward zone of another name.
#[tokio::test]
async fn a_forward_zone_other_than_windows_domain_refuses_the_notice() {
    let lab = named_by_option_15().await;
    let other = zone(&lab.writer.zones, &lab.admin, "other.example.test").await;
    lab.scope_differs("ddns", BY_HAND, |scope| {
        scope.ddns.forward_zone = Some(other);
    })
    .await;
}

/// Row 11: the scope names a forward zone that does not exist, then the run's zone itself is
/// gone, which only a new run takes again.
#[tokio::test]
async fn a_forward_zone_that_is_gone_refuses_the_notice() {
    let lab = window().await;
    let gone = ZoneId::generate();
    lab.change_scope(K, |scope| scope.ddns.forward_zone = Some(gone))
        .await;
    let detail = lab.lacks(DOMAIN).await;
    assert!(detail.contains("missing"), "{detail}");
    assert!(detail.contains(&gone.to_string()), "{gone}: {detail}");
    let forward = lab.forward;
    lab.change_scope(K, |scope| scope.ddns.forward_zone = Some(forward))
        .await;
    lab.changed("scope", &net(1).to_string()).await;

    let lab = window().await;
    let forward = lab.forward;
    lab.write(|batch| {
        batch.delete_typed(&ZONES, &forward);
    })
    .await;
    let detail = lab.lacks(DOMAIN).await;
    assert!(detail.contains("missing"), "{detail}");
    assert!(detail.ends_with(NEW_RUN), "{detail}");
}

/// Row 14: the plan's reverse zone around the networks is gone from the store since step 1, or
/// secondary again.
#[tokio::test]
async fn a_reverse_zone_of_the_plan_that_is_gone_refuses_the_notice() {
    let lab = window().await;
    let reverse = lab.reverse;
    let view = lab.view().await;
    let (zone, _) = (view.get_typed(&ZONES, &reverse).expect("read")).expect("zone");
    drop(view);
    lab.write(|batch| {
        batch.delete_typed(&ZONES, &reverse);
    })
    .await;
    let detail = lab.lacks(REVERSE).await;
    assert!(detail.ends_with(NEW_RUN), "{detail}");
    lab.write(|batch| {
        batch.put_typed(&ZONES, &reverse, &zone).expect("zone");
    })
    .await;
    lab.changed("zone", REVERSE).await;

    lab.change_zone(reverse, |zone| zone.kind = ZoneKind::Secondary)
        .await;
    lab.lacks(REVERSE).await;
}

// ---------------------------------------------------------------------------------------
// Row 13: whether names are taken over is step 1's answer.

/// Row 13: step 1 stored a forward zone, and Tenko writes no name for the scope: the job took
/// names over that Tenko would remove. The notice names the network and writes nothing.
#[tokio::test]
async fn a_stored_forward_zone_of_a_scope_without_names_refuses_the_notice() {
    let lab = Lab::new(Setup {
        scopes: 2,
        config: updates_off,
        ..Setup::default()
    })
    .await;
    let view = lab.view().await;
    let zone = view.get_typed(&ZONES, &lab.forward).expect("read");
    let (_, revision) = zone.expect("the run's zone");
    drop(view);
    let forward = Some((lab.forward, name(DOMAIN), revision));
    lab.reshape(K, |_, found, _| {
        assert_eq!(found.forward, None, "step 1 takes no name over");
        found.forward = forward;
    })
    .await;
    lab.changed("scope", &net(1).to_string()).await;
    lab.reshape(K, |_, found, _| found.forward = None).await;
    lab.notice().await.expect("as step 1 found it");
}

/// Row 13: step 1 stored no forward zone, and Tenko writes names for the scope in the run's
/// zone: names Windows wrote were left behind.
#[tokio::test]
async fn no_stored_forward_zone_of_a_scope_with_names_refuses_the_notice() {
    let lab = window().await;
    let mut stored = None;
    lab.reshape(K, |_, found, _| stored = found.forward.take())
        .await;
    assert!(stored.is_some(), "step 1 takes names over");
    lab.changed("scope", &net(1).to_string()).await;
    lab.reshape(K, |_, found, _| found.forward = stored).await;
    lab.notice().await.expect("as step 1 found it");
}

/// Row 13: without the run's own zone in Tenko step 1 takes no name over though the scopes
/// have names in another zone, and the notice agrees.
#[tokio::test]
async fn names_in_another_zone_without_the_runs_zone_are_noticed() {
    let mut lab = Lab::prepare(Setup {
        scopes: 2,
        ..Setup::default()
    })
    .await;
    let other = zone(&lab.writer.zones, &lab.admin, "other.example.test").await;
    let forward = lab.forward;
    lab.write(|batch| {
        batch.delete_typed(&ZONES, &forward);
    })
    .await;
    for k in 0..2 {
        lab.change_scope(k, |scope| scope.ddns.forward_zone = Some(other))
            .await;
    }
    lab.start(Odd::None).await;
    lab.notice().await.expect("noticed");
}

// ---------------------------------------------------------------------------------------
// The time of the notice's rules.

/// The reserved hosts of a scope of [`largest`]: 10,000 in 256 scopes, 40 in the first 16 and
/// 39 in each other one.
fn reserved(k: u16) -> impl Iterator<Item = Ipv4Addr> {
    (10..if k < 16 { 50 } else { 49 }).map(move |host| addr(k, host))
}

/// Windows' reservations of the largest window.
fn largest(dhcp: &mut DhcpIr) {
    for (k, scope) in (0..).zip(&mut dhcp.scopes) {
        scope.reservations = reserved(k).map(prepared::reservation).collect();
    }
}

/// The window of `scopes` scopes with [`reserved`]'s hosts, their mirrors and rows made by the
/// run as its prepare makes them; no job yet.
async fn prepared_window(scopes: u16, paired: bool) -> Lab {
    let lab = Lab::prepare(Setup {
        scopes,
        paired,
        config: largest,
        ..Setup::default()
    })
    .await;
    let run = Principal::User {
        id: UserId::generate(),
        session: SessionId::generate(),
        strength: AuthStrength::Password,
        delegation: Some(lab.run),
    };
    let stamp = Stamp::new(lab.clock.now(), run);
    for (id, _) in &lab.mirrors {
        let view = lab.view().await;
        let (mut mirror, _) = (view.get_typed(&MIRRORS, id).expect("read")).expect("mirror");
        mirror.created = stamp.clone();
        lab.write(|batch| {
            batch.put_typed(&MIRRORS, id, &mirror).expect("mirror");
        })
        .await;
    }
    for (k, prefix) in (0..).zip(&lab.prefixes) {
        let view = lab.view().await;
        let (prefix, _) = (view.get_typed(&PREFIXES, prefix).expect("read")).expect("prefix");
        lab.write(|batch| {
            for ip in reserved(k) {
                prepared::stage_reservation(view.as_ref(), batch, &prefix, ip, &stamp);
            }
        })
        .await;
    }
    lab
}

/// The scopes of a window share the stored snapshots and IPAM's interfaces, which the notice
/// reads once for all of them: each mirror's snapshot three times, once for the scopes, for
/// the window's own rules and for the budget, and the one page of interfaces once.
#[tokio::test]
async fn the_notice_reads_what_its_scopes_share_once() {
    for (paired, mirrors) in [(false, 1), (true, 2)] {
        for scopes in [2, 4] {
            let mut lab = prepared_window(scopes, paired).await;
            lab.start(Odd::None).await;
            let probe = Probe::over(&lab.store);
            let notice = lab.metered(&probe).notice(&lab.cx(), lab.run).await;
            notice.expect("noticed");
            let [snapshots, _] = probe.reads_of(SNAPSHOTS.name());
            let [_, interfaces] = probe.reads_of(INTERFACES.name());
            let read = (snapshots, interfaces);
            assert_eq!(read, (3 * mirrors, 1), "paired {paired}, {scopes} scopes");
        }
    }
}

/// Two scopes that differ, the first of them judged last, since its mirror comes last: the
/// answer is still the first one's.
#[tokio::test]
async fn the_first_refusal_in_the_windows_order_is_the_answer() {
    let lab = Lab::new(Setup {
        scopes: 2,
        paired: true,
        ..Setup::default()
    })
    .await;
    let mut mirrors: Vec<MirrorId> = lab.mirrors.iter().map(|(id, _)| *id).collect();
    mirrors.sort();
    for (k, mirror, partner) in [(0, mirrors[1], mirrors[0]), (1, mirrors[0], mirrors[1])] {
        lab.reshape(k, |job, found, _| {
            let step = &mut job.spec.steps[0];
            let mut params: Params = from_cbor(&step.params.0).expect("params");
            params.mirror = mirror;
            step.params = HexBytes(to_cbor(&params).expect("params").to_vec());
            found.mirrors = vec![mirror, partner];
        })
        .await;
    }
    lab.change_scope(0, |scope| scope.lease = Some(LeaseTimes::fixed(3_600)))
        .await;
    lab.change_scope(1, |scope| scope.server_id = Some(at(2)))
        .await;
    lab.differs("lease_secs", BY_HAND).await;
}

/// The last scope is judged by all that IPAM holds of its clients, though the interfaces were
/// read with the first one: a second interface with the key of one of its reservations is a
/// person's to settle.
#[tokio::test]
async fn a_second_holder_of_a_key_of_the_last_scope_refuses_the_notice() {
    let mut lab = prepared_window(2, false).await;
    lab.start(Odd::None).await;
    let key = prepared::reservation(addr(1, 48))
        .client
        .mac
        .expect("a MAC address");
    let view = lab.view().await;
    let rows = view.scan_typed(&INTERFACES, KeyRange::all(), usize::MAX, false);
    let (_, held, _) = (rows.expect("read").into_iter())
        .find(|(_, row, _)| {
            (row.windows_key.as_ref()).is_some_and(|held| held.0 == key.octets().to_vec())
        })
        .expect("the run's interface");
    let second = Interface {
        id: InterfaceId::generate(),
        name: "eth1".to_owned(),
        ..held
    };
    lab.write(|batch| {
        batch
            .put_typed(&INTERFACES, &second.id, &second)
            .expect("eth1");
        batch
            .put_typed(&HOST_INTERFACES, &(second.host, second.id), &())
            .expect("index");
    })
    .await;
    let error = lab.stopped(codes::TAKEOVER_DIFF).await;
    assert_eq!(error.params["item"], "198.18.1.48", "{}", error.detail);
}

/// The notice of a window of 256 scopes with 10,000 reservations in all, as a run prepared
/// them, answers within 10 s: it judges each scope again while Windows still serves. A
/// measurement: not in the normal suite; whoever changes the check runs it by name in a
/// release build (`cargo test --release -p tenko-migrate --test takeover_silence
/// the_notice_judges_the_largest_window -- --ignored --nocapture`).
#[tokio::test]
#[ignore = "a measurement of the largest window; runner: crates/tenko-migrate/tests/takeover_silence/rows.rs"]
async fn the_notice_judges_the_largest_window_within_its_bound() {
    let mut slowest = Duration::ZERO;
    for paired in [false, true] {
        let mut lab = prepared_window(256, paired).await;
        let began = std::time::Instant::now();
        lab.start(Odd::None).await;
        let step_1 = began.elapsed();
        let began = std::time::Instant::now();
        lab.notice().await.expect("noticed");
        let took = began.elapsed();
        println!(
            "256 scopes, 10,000 reservations, paired {paired}: notice {took:?}; the 256 jobs to the silence step {step_1:?}"
        );
        slowest = slowest.max(took);
    }
    assert!(slowest < Duration::from_secs(10), "{slowest:?}");
}
