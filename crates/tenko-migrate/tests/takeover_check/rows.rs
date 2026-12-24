//! Step 1 refuses a scope that Tenko would serve otherwise than Windows does: the pool, the
//! exclusions, the lease times, the classes, the options, the policies, the DNS settings, the
//! scope's own state and its reservations. One difference at a time, each with the act that
//! ends it and the case beside it that passes.
//!
//! Every refusal is 409 `migrate.takeover.diff` with each `item` once and their `count`, and
//! ends by what the person does next: the window again, or a new run where only that helps.
//!
//! | Row | Given | `item` | Act, or what passes |
//! |---|---|---|---|
//! | 1 | a pool range or an exclusion on one side alone | `pool <first>-<last>`, `exclusion <first>-<last>` | the ranges as in Windows; a host of IPAM in the pool passes |
//! | 2 | the default or longest lease of the scope, the pool or the range is not Windows', or the shortest is above it | `lease_secs`, `pool:lease_secs` | Windows' time; a lower shortest one, T1 and T2, and a source without a time, pass |
//! | 3 | the pool names classes or holds an option value | `pool:classes`, `pool:<code>` | none on the pool |
//! | 4 | the scope names classes, a server identifier or a shared network | `classes`, `server_id`, `shared_network` | none; a shared network passes with a superscope loss |
//! | 5 | a code Windows gives reaches the client otherwise | `scope:1`, `192.0.2.10:6` | the same value; a managed code passes |
//! | 6 | a code only Tenko gives, in the scope's or the reservation's own set, or 3, 108, 121, 249, 15 from above | `scope:42`, `server:121`, `shared_network:15` | taken away; other codes from above pass |
//! | 7 | a policy that serves its clients otherwise | `policy:<name>`, `server:policy:<name>` | switched off; the scope's own passes with a policy loss, with a range only with one of this scope |
//! | 8 | Windows updates DNS with another setting, under a suffix Tenko does not know, under another domain than the scope's forward zone, or without a domain for a scope that names no zone | `ddns` | the same settings; the forward zone of that suffix; none, or option 15's zone; the zone of its clients |
//! | 9 | the scope is active on neither server | `active` | activated; active on the partner alone passes |
//! | 10 | Windows' reservation is not served at its address | `192.0.2.10` | the address active, and the interface with that one address; renamed in Windows passes |
//! | E | the endings of the texts, one item that needs a new run among others | — | — |
//! | O | an option of a type of its own on each side | `scope:<code>` | the same octets |

use tenko_core::{
    RangeId,
    dhcp::{
        AddressRange, Class, ClassId, Condition, DdnsConflict, ExclusionId, ExclusionRange, Join,
        LeaseTimes, Match, OptionDef, OptionDefId, OptionSpace, Policy, PolicyAction, PolicyId,
        PoolSettings, SharedNetwork, Term,
        tables::{CLASSES, EXCLUSIONS, OPTION_DEFS, POLICIES, POOLS, SHARED_NETWORKS},
    },
    ipam::{Range, RangeRole},
    ir::{LossEntry, dhcp::IrRange},
};
use tenko_dhcp::{
    class::Facts,
    config::{
        ConfigService,
        classes::{NewPolicy, PolicyChange},
        effective::{ClientFacts, ImageMatcher},
        image, load,
        options::OptionInput,
    },
};
use tenko_ipam::tables::{PREFIX_RANGES, RANGES};

use super::*;

/// How a refusal ends that a person can clear while the run's window stays.
pub(super) const BY_HAND: &str = "The script cancels this window's jobs (by hand: cancel them). Do this, start the window again on the run's page (by hand: POST /migrate/runs/{id}/window), then run the script again.";

/// How a refusal ends that only a new run clears.
pub(super) const NEW_RUN: &str = "Run the script with -Reverse to the run's start and remove each scope that the script says Tenko keeps. When a removal answers that the network is still in use, delete the addresses and ranges made by hand there and remove the scope again. Have a person close the run, then start a new one.";

/// How a refusal ends that nothing clears: the network stays in Windows.
pub(super) const STAYS: &str = "Run the script with -Reverse to the run's start and remove each scope that the script says Tenko keeps. When a removal answers that the network is still in use, delete the addresses and ranges made by hand there and remove the scope again. Have a person close the run.";

/// The fixture's lease time.
const LONG: u32 = 691_200;

/// A domain that is not the run's.
pub(super) const OTHER: &str = "other.example.test";

/// The server's Tenko level, and the shared network's.
const SERVER: &str = "server";
const NETWORK: &str = "shared_network";

/// Refused with `migrate.takeover.diff` for exactly `items`, each once in any order, and their
/// count; the text.
fn differing(result: Result<Checked, CodedError>, items: &[&str]) -> String {
    let error = result.expect_err("refused");
    assert_eq!(
        (error.code.as_ref(), error.status),
        (codes::TAKEOVER_DIFF, 409),
        "{}",
        error.detail
    );
    let mut found: Vec<&str> = error.params["item"].split(',').collect();
    found.sort_unstable();
    let mut expected = items.to_vec();
    expected.sort_unstable();
    assert_eq!(found, expected, "{}", error.detail);
    assert_eq!(error.params["count"], items.len().to_string());
    assert!(
        !error.detail.contains("prepare the scope again"),
        "{}",
        error.detail
    );
    error.detail
}

/// [`differing`], and the text ends as one a person clears by hand.
fn by_hand(result: Result<Checked, CodedError>, items: &[&str]) -> String {
    let detail = differing(result, items);
    assert!(detail.ends_with(BY_HAND), "{items:?}: {detail}");
    detail
}

/// A loss of the exporter at `column`: an address of a scope places it there, anything else in
/// every scope.
pub(super) fn loss(code: &'static str, column: &str) -> LossEntry {
    LossEntry {
        location: SourceLocation {
            column: Some(column.to_owned()),
            ..SourceLocation::default()
        },
        code: code.into(),
        detail: "not carried".to_owned(),
    }
}

/// Another scope of the source, `198.51.100.0/24`, that serves nobody: a loss at one of its
/// addresses is its own.
fn other_scope(snapshot: &mut MirrorSnapshot) {
    let mut other = snapshot.dhcp.scopes[0].clone();
    other.cidr = "198.51.100.0/24".parse().expect("net");
    (other.active, other.name) = (false, Some("other".to_owned()));
    other.ranges = vec![IrRange {
        first: [198, 51, 100, 100].into(),
        last: [198, 51, 100, 199].into(),
    }];
    other.exclusions.clear();
    other.options.clear();
    snapshot.dhcp.scopes.push(other);
}

/// `192.0.2.<last>`.
fn at(last: u8) -> std::net::IpAddr {
    [192, 0, 2, last].into()
}

/// `192.0.2.<first>` to `192.0.2.<last>`.
fn between(first: u8, last: u8) -> AddressRange {
    AddressRange {
        first: at(first),
        last: at(last),
    }
}

impl Lab {
    fn stamp(&self) -> Stamp {
        Stamp::new(self.env.now(), self.admin.principal.clone())
    }

    /// Tenko's ranges in the scope.
    pub(super) async fn ranges(&self) -> Vec<Range> {
        let view = self.view().await;
        let rows = view.scan_typed(&RANGES, KeyRange::all(), 10, false);
        (rows.expect("ranges").into_iter())
            .map(|(_, range, _)| range)
            .collect()
    }

    /// The scope's one range.
    async fn range(&self) -> Range {
        let mut ranges = self.ranges().await;
        assert_eq!(ranges.len(), 1, "one range");
        ranges.remove(0)
    }

    async fn put_range(&self, range: &Range) {
        self.write(|batch| {
            batch.put_typed(&RANGES, &range.id, range).expect("range");
            batch
                .put_typed(&PREFIX_RANGES, &(range.prefix, range.id), &())
                .expect("index");
        })
        .await;
    }

    pub(super) async fn delete_range(&self, id: RangeId) {
        self.write(|batch| {
            batch.delete_typed(&RANGES, &id);
            batch.delete_typed(&PREFIX_RANGES, &(self.scope, id));
        })
        .await;
    }

    /// A pool range of a person's own at `192.0.2.<first>` to `192.0.2.<last>`.
    fn another_range(&self, first: u8, last: u8) -> Range {
        Range {
            id: RangeId::generate(),
            prefix: self.scope,
            first: at(first),
            last: at(last),
            role: RangeRole::DhcpPool,
            lease_secs: None,
            delegated_len: None,
            status: Status::Active,
            meta: Meta::new(self.stamp()),
        }
    }

    /// Tenko's exclusion of `192.0.2.<first>` to `192.0.2.<last>`.
    async fn exclude(&self, first: u8, last: u8) -> ExclusionId {
        let exclusion = ExclusionRange {
            id: ExclusionId::generate(),
            scope: self.scope,
            first: at(first),
            last: at(last),
            description: None,
            created: self.stamp(),
        };
        self.write(|batch| {
            batch
                .put_typed(&EXCLUSIONS, &(self.scope, exclusion.id), &exclusion)
                .expect("exclusion");
        })
        .await;
        exclusion.id
    }

    pub(super) async fn include(&self, id: ExclusionId) {
        self.write(|batch| {
            batch.delete_typed(&EXCLUSIONS, &(self.scope, id));
        })
        .await;
    }

    pub(super) async fn exclusions(&self) -> Vec<ExclusionId> {
        let view = self.view().await;
        let rows = view.scan_typed(&EXCLUSIONS, KeyRange::all(), 10, false);
        (rows.expect("exclusions").into_iter())
            .map(|((_, id), ..)| id)
            .collect()
    }

    /// The settings of the scope's one pool.
    async fn pool(&self, classes: Vec<ClassId>, lease: Option<LeaseTimes>) {
        let settings = PoolSettings {
            range: self.range().await.id,
            classes,
            lease,
            updated: self.stamp(),
        };
        self.write(|batch| {
            batch
                .put_typed(&POOLS, &settings.range, &settings)
                .expect("pool");
        })
        .await;
    }

    /// A class of one MAC address.
    async fn class(&self) -> ClassId {
        let class = Class {
            id: ClassId::generate(),
            name: "phones".to_owned(),
            matches: vec![Match::Mac {
                pattern: mac_pattern(0x30),
            }],
            description: None,
            created: self.stamp(),
            updated: self.stamp(),
        };
        self.write(|batch| {
            batch.put_typed(&CLASSES, &class.id, &class).expect("class");
        })
        .await;
        class.id
    }

    async fn shared_network(&self) -> SharedNetworkId {
        let network = SharedNetwork {
            id: SharedNetworkId::generate(),
            name: "campus".to_owned(),
            interface: None,
            description: None,
            created: self.stamp(),
            updated: self.stamp(),
        };
        self.write(|batch| {
            batch
                .put_typed(&SHARED_NETWORKS, &network.id, &network)
                .expect("shared network");
        })
        .await;
        network.id
    }

    /// The policy `id` of `scope`, of the whole server when there is none, for the clients of
    /// one MAC address, switched on or off.
    async fn policy(
        &self,
        id: PolicyId,
        scope: Option<PrefixId>,
        enabled: bool,
        action: &PolicyAction,
    ) {
        let policy = Policy {
            id,
            name: "Printers".to_owned(),
            scope,
            order: 1,
            enabled,
            condition: Condition {
                join: Join::And,
                terms: vec![Term::Match(Match::Mac {
                    pattern: mac_pattern(0x31),
                })],
            },
            action: action.clone(),
            description: None,
            created: self.stamp(),
            updated: self.stamp(),
        };
        self.write(|batch| {
            batch.put_typed(&POLICIES, &id, &policy).expect("policy");
        })
        .await;
    }

    /// The data of the option `code` that the client with the MAC address `k` gets in the scope.
    async fn option_of(&self, k: u8, code: u16) -> Option<Vec<u8>> {
        let view = self.view().await;
        let client = ClientFacts {
            mac: Some([0, 0, 0x5e, 0, 0x53, k]),
            ..ClientFacts::default()
        };
        let given =
            ConfigService::effective_options(view.as_ref(), self.scope, &client, &ImageMatcher);
        let options = given.expect("the options").options;
        let found = options.into_iter().find(|option| option.value.code == code);
        found.map(|option| option.value.data.0)
    }

    /// The policy `printers` of [`PRINTER`], made with the calls' own code: POST /dhcp/policies,
    /// then PUT /dhcp/option-sets/policy:{id}.
    async fn printers(
        &self,
        scope: Option<PrefixId>,
        range: Option<AddressRange>,
        options: &[(u16, [u8; 4])],
    ) -> PolicyId {
        let config = ConfigService::with_direct_jobs(self.env.store.clone());
        let new = NewPolicy {
            name: "printers".to_owned(),
            scope,
            order: None,
            enabled: None,
            condition: Condition {
                join: Join::And,
                terms: vec![Term::Match(Match::Mac {
                    pattern: mac_pattern(PRINTER),
                })],
            },
            action: PolicyAction {
                range,
                ..PolicyAction::default()
            },
            description: None,
        };
        let (policy, _) = config.create_policy(&self.admin, new).await.expect("made");
        let options = options.iter().map(|(code, data)| OptionInput {
            space: OptionSpace::dhcp4(),
            code: *code,
            data: Some(data.to_vec()),
            typed: None,
        });
        let owner = OptionOwner::Policy(policy.id);
        let set = config.set_option_set(&self.admin, owner, options.collect(), None, false);
        set.await.expect("its options");
        policy.id
    }

    /// PATCH /dhcp/policies/{id}.
    async fn change_policy(&self, id: PolicyId, change: PolicyChange) {
        let config = ConfigService::with_direct_jobs(self.env.store.clone());
        let changed = config.update_policy(&self.admin, id, change, None).await;
        changed.expect("changed");
    }

    /// Each `last` of `asked` whose address `192.0.2.<last>` the scope, switched on, does not
    /// lease to the client with the MAC address `k`.
    async fn withheld_from(&self, k: u8, asked: impl Iterator<Item = u8>) -> Vec<u8> {
        let view = self.view().await;
        let data = load::switched_on(view.as_ref(), self.scope).expect("the scope");
        let image = image::build(&data).image;
        let scope = image.scope(self.scope).expect("switched on");
        let client = Facts {
            mac: Some([0, 0, 0x5e, 0, 0x53, k]),
            ..Facts::default()
        };
        let decision = image.matcher().decide(self.scope, client);
        let leased = |last: &u8| {
            let address = [192, 0, 2, *last].into();
            scope.is_dynamic(address) && decision.admits(scope, address)
        };
        asked.filter(|last| !leased(last)).collect()
    }

    /// Tenko's own definition of the option `code`.
    async fn define(&self, id: OptionDefId, code: u16, kind: OptionKind) {
        let def = OptionDef {
            id,
            space: OptionSpace::dhcp4(),
            code,
            name: "own".to_owned(),
            kind,
            array: false,
            vendor_class: None,
            description: None,
            created: self.stamp(),
            updated: self.stamp(),
        };
        self.write(|batch| {
            batch
                .put_typed(&OPTION_DEFS, &id, &def)
                .expect("definition");
        })
        .await;
    }

    /// A person acknowledges every loss of the newest push of `id`, as the window's start
    /// needs it.
    pub(super) async fn acknowledge(&self, id: MirrorId) {
        let losses = self.service.losses(id).await.expect("the losses");
        let keys: Vec<String> = (losses.entries.into_iter()).map(|item| item.key).collect();
        let acks = self
            .service
            .ack(&self.admin, id, losses.sequence, &keys)
            .await;
        acks.expect("acknowledged");
    }

    /// The mirror's push at `sequence` with the loss `code` at `column`, acknowledged.
    async fn push_loss(&self, sequence: u64, code: &'static str, column: &str) {
        self.push(sequence, |snapshot| {
            snapshot.losses.entries.push(loss(code, column));
        })
        .await;
        self.acknowledge(self.mirror).await;
    }

    /// The mirror's new partner, its push the bare fixture changed by `change`.
    async fn partner(&self, change: impl FnOnce(&mut MirrorSnapshot)) -> (MirrorId, RequestCtx) {
        let (partner, pusher) = self.create("dhcp2").await;
        self.push_as(partner, &pusher, 1, change).await;
        let pair = MirrorPatch {
            partner: Some(Some(partner)),
            ..MirrorPatch::default()
        };
        let paired = self.service.update(&self.admin, self.mirror, pair).await;
        paired.expect("paired");
        (partner, pusher)
    }

    /// Step 1 of the pair with `partner`, both bound in the window.
    async fn check_pair(&self, partner: MirrorId) -> Result<Checked, CodedError> {
        let mut run = self.run().await;
        self.bind(&mut run, partner, "dhcp2.corp.example.test")
            .await;
        self.check_with(&run, &plan(), None).await
    }

    /// Tenko's option set of the scope.
    async fn scope_set(&self, values: Vec<OptionValue>) {
        self.set(OptionOwner::Scope(self.scope), values).await;
    }
}

/// A scope as the prepare writes it, its options set by a person, passes; a push that says the
/// same again changes nothing.
#[tokio::test]
async fn a_prepared_scope_with_its_options_set_is_ready() {
    let lab = Lab::new().await;
    lab.check().await.expect("ready");
    let given = |snapshot: &mut MirrorSnapshot| {
        snapshot.dhcp.server_options = windows(&[(6, 5)]);
        snapshot.dhcp.scopes[0].options = windows(&[(3, 1)]);
        snapshot.dhcp.scopes[0].options.push(option(15, &[FORWARD]));
    };
    lab.push(2, given).await;
    by_hand(lab.check().await, &["server:6", "scope:3", "scope:15"]);
    lab.set(OptionOwner::Server, tenko(&[(6, 5)])).await;
    let mut values = tenko(&[(3, 1)]);
    values.push(OptionValue::v4(15, FORWARD.as_bytes().to_vec()));
    lab.scope_set(values).await;
    lab.check().await.expect("ready");
    lab.push(3, given).await;
    lab.check().await.expect("ready");
}

// ---------------------------------------------------------------------------------------
// Row 1: the pool and the exclusions.

/// Row 1: a pool range one side alone has is refused by its addresses, Windows' and Tenko's
/// alike, until Tenko's range is Windows'.
#[tokio::test]
async fn a_pool_range_of_one_side_alone_is_refused() {
    let lab = Lab::new().await;
    // Tenko has none: Windows' range.
    let prepared = lab.range().await;
    lab.delete_range(prepared.id).await;
    by_hand(lab.check().await, &["pool 192.0.2.100-192.0.2.199"]);
    lab.put_range(&prepared).await;
    lab.check().await.expect("ready");

    // Tenko has one more.
    let more = lab.another_range(20, 29);
    lab.put_range(&more).await;
    by_hand(lab.check().await, &["pool 192.0.2.20-192.0.2.29"]);
    lab.delete_range(more.id).await;
    lab.check().await.expect("ready");

    // Windows' range moves: the one Tenko lacks and the one it has.
    lab.push(2, |snapshot| {
        let range = &mut snapshot.dhcp.scopes[0].ranges[0];
        (range.first, range.last) = (at(50), at(60));
    })
    .await;
    by_hand(
        lab.check().await,
        &["pool 192.0.2.50-192.0.2.60", "pool 192.0.2.100-192.0.2.199"],
    );
    let mut moved = prepared;
    (moved.first, moved.last) = (at(50), at(60));
    lab.put_range(&moved).await;
    lab.check().await.expect("ready");
}

/// Row 1: an exclusion one side alone has is refused by its addresses until both have it.
#[tokio::test]
async fn an_exclusion_of_one_side_alone_is_refused() {
    let lab = Lab::new().await;
    let more = lab.exclude(160, 161).await;
    by_hand(lab.check().await, &["exclusion 192.0.2.160-192.0.2.161"]);
    lab.include(more).await;
    lab.check().await.expect("ready");

    lab.push(2, |snapshot| {
        let scope = &mut snapshot.dhcp.scopes[0];
        let mut one = scope.exclusions[0];
        (one.first, one.last) = (at(155), at(156));
        scope.exclusions.push(one);
    })
    .await;
    by_hand(lab.check().await, &["exclusion 192.0.2.155-192.0.2.156"]);
    lab.exclude(155, 156).await;
    lab.check().await.expect("ready");
}

/// Row 1 judges the exclusions a person writes, not the addresses IPAM holds: a reserved host
/// and a static one in the pool, which the engine never leases to others, pass.
#[tokio::test]
async fn a_host_of_ipam_in_the_pool_is_no_exclusion() {
    let lab = Lab::new().await;
    let person = || lab.admin.principal.clone();
    lab.host_at(person(), AssignmentMode::Reserved, (0x40, None), 150)
        .await;
    lab.host_at(person(), AssignmentMode::Static, (0x41, None), 151)
        .await;
    lab.check().await.expect("ready");
}

// ---------------------------------------------------------------------------------------
// Row 2: the lease times.

/// The lease times of a scope whose clients get another time than Windows' one, one for each
/// of the default, the shortest and the longest. No route writes a shortest time above the
/// default.
fn other_times() -> [LeaseTimes; 3] {
    let windows = LeaseTimes::fixed(LONG);
    [
        LeaseTimes {
            default_secs: 86_400,
            min_secs: 3_600,
            ..windows
        },
        LeaseTimes {
            min_secs: 2 * LONG,
            ..windows
        },
        LeaseTimes {
            max_secs: 2 * LONG,
            ..windows
        },
    ]
}

/// Windows' time, and the shorter one that a client asks for, as Windows gives it.
fn shorter_on_request() -> LeaseTimes {
    LeaseTimes {
        min_secs: 3_600,
        ..LeaseTimes::fixed(LONG)
    }
}

/// Row 2: the scope's default and longest lease are Windows' one time and its shortest is not
/// above it, whether the scope or Tenko's server says them. Windows gives a client the shorter
/// time that it asks for, so a shorter one passes. T1 and T2 are the person's list's, not
/// refused.
#[tokio::test]
async fn a_lease_time_of_the_scope_that_is_not_windows_is_refused() {
    let lab = Lab::new().await;
    for times in other_times() {
        lab.put_scope(|scope| scope.lease = Some(times)).await;
        // The pool has the scope's own three times: it is not named beside it.
        by_hand(lab.check().await, &["lease_secs"]);
    }
    lab.put_scope(|scope| {
        scope.lease = Some(LeaseTimes {
            t1_secs: Some(LONG / 4),
            t2_secs: Some(LONG / 2),
            ..LeaseTimes::fixed(LONG)
        });
    })
    .await;
    lab.check().await.expect("T1 and T2 are not compared");
    lab.put_scope(|scope| scope.lease = Some(shorter_on_request()))
        .await;
    lab.check().await.expect("a shorter time on request");

    // The scope says none: Tenko's server decides.
    lab.put_scope(|scope| scope.lease = None).await;
    by_hand(lab.check().await, &["lease_secs"]);
    let settings = DhcpSettings {
        lease: LeaseTimes::fixed(LONG),
        ..DhcpSettings::default()
    };
    lab.write(|batch| {
        batch
            .put_typed(&SETTINGS, &(), &settings)
            .expect("settings");
    })
    .await;
    lab.check().await.expect("the server's time is Windows'");
}

/// Row 2: a source that gives no lease time is not compared.
#[tokio::test]
async fn a_lease_time_windows_does_not_give_is_not_compared() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| snapshot.dhcp.scopes[0].lease_secs = None)
        .await;
    lab.put_scope(|scope| scope.lease = Some(LeaseTimes::fixed(3_600)))
        .await;
    lab.check().await.expect("ready");
}

/// Row 2: a pool's own times are judged as the scope's, by an item of their own, and the time
/// of the range in IPAM is the pool's when it sets none.
#[tokio::test]
async fn a_lease_time_of_the_pool_that_is_not_windows_is_refused() {
    let lab = Lab::new().await;
    for times in other_times() {
        lab.pool(Vec::new(), Some(times)).await;
        by_hand(lab.check().await, &["pool:lease_secs"]);
    }
    lab.pool(Vec::new(), Some(LeaseTimes::fixed(LONG))).await;
    lab.check().await.expect("Windows' time on the pool too");
    lab.pool(Vec::new(), Some(shorter_on_request())).await;
    lab.check().await.expect("a shorter time on request");
    lab.pool(Vec::new(), None).await;
    lab.check().await.expect("ready");

    let mut range = lab.range().await;
    for (secs, passes) in [(Some(3_600), false), (Some(LONG), true), (None, true)] {
        range.lease_secs = secs;
        lab.put_range(&range).await;
        let result = lab.check().await;
        if passes {
            result.unwrap_or_else(|error| panic!("{secs:?}: {error:?}"));
        } else {
            by_hand(result, &["pool:lease_secs"]);
        }
    }

    // Both wrong: the pool is named beside the scope only for times of its own.
    let hour = LeaseTimes::fixed(3_600);
    lab.put_scope(|scope| scope.lease = Some(hour)).await;
    lab.pool(Vec::new(), Some(hour)).await;
    by_hand(lab.check().await, &["lease_secs"]);
    lab.pool(Vec::new(), Some(LeaseTimes::fixed(7_200))).await;
    by_hand(lab.check().await, &["lease_secs", "pool:lease_secs"]);
    lab.pool(Vec::new(), Some(LeaseTimes::fixed(LONG))).await;
    by_hand(lab.check().await, &["lease_secs"]);
}

// ---------------------------------------------------------------------------------------
// Row 3: what only a pool of Tenko's has.

/// Row 3: Windows has no pool level, so a pool that names classes or gives any option, also
/// one the scope gives with the same value, is refused.
#[tokio::test]
async fn a_pool_with_classes_or_options_is_refused() {
    let lab = Lab::new().await;
    let class = lab.class().await;
    lab.pool(vec![class], None).await;
    by_hand(lab.check().await, &["pool:classes"]);
    lab.pool(Vec::new(), None).await;
    lab.check().await.expect("ready");

    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = windows(&[(6, 5)]);
    })
    .await;
    lab.scope_set(tenko(&[(6, 5)])).await;
    let pool = OptionOwner::Pool(lab.range().await.id);
    lab.set(pool, tenko(&[(6, 5)])).await;
    by_hand(lab.check().await, &["pool:6"]);
    lab.set(pool, tenko(&[(42, 9)])).await;
    by_hand(lab.check().await, &["pool:42"]);
    lab.set(pool, Vec::new()).await;
    lab.check().await.expect("ready");
}

// ---------------------------------------------------------------------------------------
// Row 4: the scope's classes, server identifier and shared network.

/// Row 4: a scope that names classes serves fewer clients than Windows does.
#[tokio::test]
async fn a_scope_with_classes_is_refused() {
    let lab = Lab::new().await;
    let class = lab.class().await;
    lab.put_scope(|scope| scope.classes = vec![class]).await;
    by_hand(lab.check().await, &["classes"]);
    lab.put_scope(|_| {}).await;
    lab.check().await.expect("ready");
}

/// Row 4: a scope with a server identifier of its own is refused, and since nothing clears one
/// the text asks for a new run. So does a refusal of more items when one of them needs it.
#[tokio::test]
async fn a_server_identifier_of_the_scope_needs_a_new_run() {
    let lab = Lab::new().await;
    lab.put_scope(|scope| scope.server_id = Some([192, 0, 2, 2].into()))
        .await;
    let detail = differing(lab.check().await, &["server_id"]);
    assert!(detail.ends_with(NEW_RUN), "{detail}");

    lab.scope_set(tenko(&[(42, 9)])).await;
    let detail = differing(lab.check().await, &["server_id", "scope:42"]);
    assert!(detail.ends_with(NEW_RUN), "{detail}");
    assert!(!detail.contains(BY_HAND), "{detail}");

    lab.put_scope(|_| {}).await;
    by_hand(lab.check().await, &["scope:42"]);
}

/// Row 4: a scope in a shared network is refused unless the push says the source has a
/// superscope, by a loss of any name.
#[tokio::test]
async fn a_shared_network_needs_a_superscope_loss() {
    let lab = Lab::new().await;
    let network = lab.shared_network().await;
    lab.put_scope(|scope| scope.shared_network = Some(network))
        .await;
    by_hand(lab.check().await, &["shared_network"]);
    lab.push_loss(2, losses::SUPERSCOPE, "superscope:Campus")
        .await;
    lab.check().await.expect("Windows has a superscope");
    lab.push(3, |_| {}).await;
    by_hand(lab.check().await, &["shared_network"]);
    lab.put_scope(|_| {}).await;
    lab.check().await.expect("ready");
}

// ---------------------------------------------------------------------------------------
// Rows 5 and 6: the options.

/// Row 5: option 1 that Windows gives is the mask Tenko gives without a value; another one is
/// refused until Tenko gives it too. A code Tenko's server writes itself is not compared.
#[tokio::test]
async fn the_mask_and_the_managed_codes_need_no_value_of_tenkos() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = vec![option(1, &["255.255.255.0"])];
    })
    .await;
    lab.check().await.expect("the network's mask");
    lab.push(3, |snapshot| {
        snapshot.dhcp.scopes[0].options = vec![option(1, &["255.255.0.0"])];
    })
    .await;
    by_hand(lab.check().await, &["scope:1"]);
    lab.scope_set(vec![OptionValue::v4(1, vec![255, 255, 0, 0])])
        .await;
    lab.check().await.expect("ready");
    lab.scope_set(Vec::new()).await;

    // Windows gives none: the network's own mask set in Tenko changes nothing, on the scope or
    // in a policy; another one does, also from Tenko's server.
    lab.push(4, |_| {}).await;
    let mask = |third| vec![OptionValue::v4(1, vec![255, 255, third, 0])];
    let policy = PolicyId::generate();
    lab.policy(policy, Some(lab.scope), true, &PolicyAction::default())
        .await;
    for (owner, item) in [
        (OptionOwner::Scope(lab.scope), "scope:1"),
        (OptionOwner::Policy(policy), "policy:Printers"),
        (OptionOwner::Server, "server:1"),
    ] {
        lab.set(owner, mask(255)).await;
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("{item}: {error:?}"));
        lab.set(owner, mask(0)).await;
        by_hand(lab.check().await, &[item]);
        lab.set(owner, Vec::new()).await;
    }

    lab.push(5, |snapshot| {
        snapshot.dhcp.scopes[0].options = vec![option(97, &["1"])];
    })
    .await;
    lab.check().await.expect("a managed code");
}

/// Row 5: the DNS servers are compared like any other option: a scope that names Tenko before
/// Windows' own server is refused until the takeover is done.
#[tokio::test]
async fn a_dns_server_of_tenkos_own_waits_for_the_end_of_the_takeover() {
    let lab = with_dns_server().await;
    let first = vec![192, 0, 2, 2, 192, 0, 2, 5];
    lab.scope_set(vec![OptionValue::v4(6, first)]).await;
    by_hand(lab.check().await, &["scope:6"]);
    lab.scope_set(tenko(&[(6, 5)])).await;
    lab.check().await.expect("as Windows gives them");
}

/// Rows 5 and 6: a reservation with an option of its own on either side is compared for its
/// client: another value than the scope's, and a code only Tenko gives it.
#[tokio::test]
async fn an_option_of_a_reservation_on_either_side_is_compared() {
    let lab = Lab::new().await;
    let person = lab.admin.principal.clone();
    let eth0 = lab
        .host_at(person, AssignmentMode::Reserved, (1, None), 10)
        .await;
    lab.push(2, |snapshot| {
        reserving(&[(10, 1)])(snapshot);
        snapshot.dhcp.scopes[0].options = windows(&[(6, 5)]);
    })
    .await;
    lab.scope_set(tenko(&[(6, 5)])).await;
    lab.check().await.expect("ready");
    let host = OptionOwner::Host(eth0);
    for (own, item) in [(6, "192.0.2.10:6"), (42, "192.0.2.10:42")] {
        lab.set(host, vec![OptionValue::v4(own, vec![192, 0, 2, 7])])
            .await;
        by_hand(lab.check().await, &[item]);
        lab.set(host, Vec::new()).await;
        lab.check().await.expect("ready");
    }
}

/// The codes that choose a client's routes, its use of IPv6 and the zone of its names, with a
/// value of each.
fn steering() -> [(u8, Vec<u8>); 5] {
    [
        (3, vec![192, 0, 2, 1]),
        (108, vec![0, 0, 0, 60]),
        (121, vec![0, 192, 0, 2, 1]),
        (249, vec![0, 192, 0, 2, 1]),
        (15, FORWARD.as_bytes().to_vec()),
    ]
}

/// Row 6: a code only Tenko gives is refused in the scope's own set. From the server or a
/// shared network it is refused only when it steers the client: 3, 108, 121, 249, and 15 while
/// the scope's names have no zone of their own. The item names the most specific level.
#[tokio::test]
async fn a_code_only_tenko_gives_is_refused_where_it_steers_the_client() {
    let lab = Lab::new().await;
    lab.scope_set(tenko(&[(42, 9)])).await;
    by_hand(lab.check().await, &["scope:42"]);
    lab.scope_set(Vec::new()).await;
    lab.check().await.expect("ready");

    let network = lab.shared_network().await;
    // Windows writes no names here, so that none is lost while the scope names no zone.
    lab.push(2, |snapshot| {
        let superscope = loss(losses::SUPERSCOPE, "superscope:Campus");
        snapshot.losses.entries.push(superscope);
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").enabled = false;
    })
    .await;
    lab.acknowledge(lab.mirror).await;
    let member = |scope: &mut Scope| {
        scope.shared_network = Some(network);
        scope.ddns.forward_zone = None;
    };
    lab.put_scope(member).await;
    let levels = [
        (SERVER, OptionOwner::Server),
        (NETWORK, OptionOwner::SharedNetwork(network)),
    ];
    for (code, data) in steering() {
        let value = || vec![OptionValue::v4(code, data.clone())];
        for (level, owner) in levels {
            lab.set(owner, value()).await;
            by_hand(lab.check().await, &[&format!("{level}:{code}")]);
            lab.set(owner, Vec::new()).await;
        }
        // On both levels, the client gets the shared network's.
        for (_, owner) in levels {
            lab.set(owner, value()).await;
        }
        by_hand(lab.check().await, &[&format!("{NETWORK}:{code}")]);
        for (_, owner) in levels {
            lab.set(owner, Vec::new()).await;
        }
    }
    // Any other code from there is Tenko's own business.
    lab.put_scope(|scope| scope.shared_network = Some(network))
        .await;
    for (level, owner) in levels {
        lab.set(owner, tenko(&[(42, 9)])).await;
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("{level}: {error:?}"));
        lab.set(owner, Vec::new()).await;
    }
}

/// Row 6: option 15 of Tenko's server chooses no zone when the scope names its forward zone,
/// and none when Tenko writes no name, as Windows writes none.
#[tokio::test]
async fn a_domain_only_tenkos_server_gives_passes_when_it_chooses_no_zone() {
    let lab = Lab::new().await;
    let domain = OptionValue::v4(15, FORWARD.as_bytes().to_vec());
    lab.set(OptionOwner::Server, vec![domain]).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = None).await;
    // Windows gives the scope no domain either (row 8).
    by_hand(lab.check().await, &["server:15", "ddns"]);
    lab.put_scope(|_| {}).await;
    lab.check().await.expect("the scope names its zone");

    lab.push(2, |snapshot| {
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").enabled = false;
    })
    .await;
    lab.put_scope(|scope| {
        (scope.ddns.enabled, scope.ddns.forward_zone) = (false, None);
    })
    .await;
    lab.check().await.expect("no names on either side");
}

/// Row 5: another value of Windows' server option on Tenko's server is a decision row, also for
/// a scope that gives Windows' value itself. The wrong value is Tenko's, so the act is too:
/// Windows' value on the server, or none there and Windows' on the scope. For a value Tenko
/// cannot read only the second settles it
/// ([`an_unreadable_value_from_above_the_scope_is_refused_as_the_scopes`]).
#[tokio::test]
async fn another_value_on_tenkos_server_is_settled_in_tenko() {
    let lab = Lab::new().await;
    let refused = async |item: &str| {
        let error = lab.check().await.expect_err(item);
        assert!(error.detail.ends_with(BY_HAND), "{}", error.detail);
        assert!(
            error
                .detail
                .contains("each other scope that needs Tenko's value"),
            "{}",
            error.detail
        );
        assert_eq!(verdict(Err(error)), Some(differs(item)));
    };
    lab.push(2, |snapshot| {
        snapshot.dhcp.server_options = windows(&[(6, 5)]);
    })
    .await;
    lab.set(OptionOwner::Server, tenko(&[(6, 7)])).await;
    refused("server:6").await;
    lab.scope_set(tenko(&[(6, 5)])).await;
    refused("server:6").await;
    lab.set(OptionOwner::Server, Vec::new()).await;
    lab.check().await.expect("Windows' value on the scope");
    lab.set(OptionOwner::Server, tenko(&[(6, 5)])).await;
    lab.scope_set(Vec::new()).await;
    lab.check().await.expect("Windows' value on the server");

    lab.set(OptionOwner::Server, Vec::new()).await;
    lab.push(3, |snapshot| {
        snapshot.dhcp.server_options = vec![option(43, &["0x01", "0x01", "0x02"])];
    })
    .await;
    let value = |last| vec![OptionValue::v4(43, vec![1, 1, last])];
    lab.set(OptionOwner::Server, value(3)).await;
    refused("server:43").await;
    lab.set(OptionOwner::Server, value(2)).await;
    lab.check().await.expect("Windows' octets on the server");
    lab.set(OptionOwner::Server, Vec::new()).await;
    lab.scope_set(value(2)).await;
    lab.check().await.expect("Windows' octets on the scope");
}

/// The routes the lab set, `198.51.100.1` for the default and for `192.0.2.0/24`, and the first
/// of them alone.
const ROUTES: [u8; 13] = [0, 198, 51, 100, 1, 24, 192, 0, 2, 198, 51, 100, 1];
const ONE_ROUTE: &[u8] = ROUTES.first_chunk::<5>().expect("5 octets");

/// Windows' option `code` of `routes`.
fn routed(code: u16, routes: &[u8]) -> IrOption {
    IrOption {
        values: bytes(routes),
        ..option(code, &[])
    }
}

/// Row 5: Windows answers 249 with the routes of 121 where it has no 249 of its own at any
/// level. So the client of Tenko's gets both: a scope without 249 is refused, and one with
/// other routes; the same routes are no code that only Tenko gives, from the server either.
#[tokio::test]
async fn option_249_is_windows_own_or_the_routes_of_121() {
    let lab = Lab::new().await;
    let v4 = |code, routes: &[u8]| OptionValue::v4(code, routes.to_vec());
    let set = async |server: Vec<OptionValue>, scope: Vec<OptionValue>| {
        lab.set(OptionOwner::Server, server).await;
        lab.scope_set(scope).await;
        lab.check().await
    };
    // Windows' 121 on its server, then on the scope.
    for sequence in [2, 3] {
        lab.push(sequence, |snapshot| {
            let dhcp = &mut snapshot.dhcp;
            let options = if sequence == 2 {
                &mut dhcp.server_options
            } else {
                &mut dhcp.scopes[0].options
            };
            options.push(routed(121, &ROUTES));
        })
        .await;
        let detail = by_hand(set(vec![], vec![v4(121, &ROUTES)]).await, &["scope:249"]);
        assert!(detail.contains("the same octets as 121"), "{detail}");
        let other = vec![v4(121, &ROUTES), v4(249, ONE_ROUTE)];
        by_hand(set(vec![], other).await, &["scope:249"]);
        let both = || vec![v4(121, &ROUTES), v4(249, &ROUTES)];
        set(vec![], both()).await.expect("both on the scope");
        if sequence == 3 {
            assert_eq!(lab.rows().await, [], "no row asks to take 249 away");
        }
        set(both(), vec![]).await.expect("both on the server");
    }
    // Its own 249 on the server, and another 121 on the scope.
    lab.push(4, |snapshot| {
        snapshot.dhcp.server_options = vec![routed(249, ONE_ROUTE)];
        snapshot.dhcp.scopes[0].options = vec![routed(121, &ROUTES)];
    })
    .await;
    let alike = vec![v4(121, &ROUTES), v4(249, &ROUTES)];
    by_hand(set(vec![], alike).await, &["server:249"]);
    let own = vec![v4(121, &ROUTES), v4(249, ONE_ROUTE)];
    set(vec![], own).await.expect("Windows' own 249");
}

/// Row 5: a reservation with routes of its own gets them in 249 too, and not the scope's.
#[tokio::test]
async fn option_249_of_a_reservation_is_judged_where_its_121_is() {
    let lab = Lab::new().await;
    let person = lab.admin.principal.clone();
    let eth0 = lab
        .host_at(person, AssignmentMode::Reserved, (1, None), 10)
        .await;
    lab.push(2, |snapshot| {
        reserving(&[(10, 1)])(snapshot);
        let scope = &mut snapshot.dhcp.scopes[0];
        scope.options = vec![routed(121, &ROUTES)];
        scope.reservations[0].options = vec![routed(121, ONE_ROUTE)];
    })
    .await;
    let v4 = |code, routes: &[u8]| OptionValue::v4(code, routes.to_vec());
    lab.scope_set(vec![v4(121, &ROUTES), v4(249, &ROUTES)])
        .await;
    let host = OptionOwner::Host(eth0);
    lab.set(host, vec![v4(121, ONE_ROUTE)]).await;
    by_hand(lab.check().await, &["192.0.2.10:249"]);
    lab.set(host, vec![v4(121, ONE_ROUTE), v4(249, ONE_ROUTE)])
        .await;
    lab.check().await.expect("its own routes in both");
}

/// Row 5a: a value Tenko cannot read, given by Tenko's server or a shared network, is nobody's
/// answer for this scope: refused as the scope's item, or the reservation's, whichever level
/// Windows gives it on, until the scope or the reservation holds it. Windows writes a number
/// of eight octets as one decimal, whose definition travels as bytes.
#[tokio::test]
async fn an_unreadable_value_from_above_the_scope_is_refused_as_the_scopes() {
    let lab = Lab::new().await;
    let person = lab.admin.principal.clone();
    let eth0 = lab
        .host_at(person, AssignmentMode::Reserved, (1, None), 10)
        .await;
    lab.define(OptionDefId::generate(), 229, OptionKind::Binary)
        .await;
    let network = lab.shared_network().await;
    lab.put_scope(|scope| scope.shared_network = Some(network))
        .await;
    let value = || vec![OptionValue::v4(229, vec![0, 0, 0, 1, 0, 0, 0, 2])];
    let (server, shared) = (OptionOwner::Server, OptionOwner::SharedNetwork(network));
    let given = |on: &str| {
        let on = on.to_owned();
        move |snapshot: &mut MirrorSnapshot| {
            reserving(&[(10, 1)])(snapshot);
            let superscope = loss(losses::SUPERSCOPE, "superscope:Campus");
            snapshot.losses.entries.push(superscope);
            let dhcp = &mut snapshot.dhcp;
            dhcp.option_defs.push(windows_def(229, OptionKind::Binary));
            let options = match on.as_str() {
                SERVER => &mut dhcp.server_options,
                "scope" => &mut dhcp.scopes[0].options,
                _ => &mut dhcp.scopes[0].reservations[0].options,
            };
            options.push(option(229, &["4294967298"]));
        }
    };
    let (scope, host) = (OptionOwner::Scope(lab.scope), OptionOwner::Host(eth0));
    let cases = [
        ("scope", server, scope, "scope:229"),
        ("scope", shared, scope, "scope:229"),
        // On both servers it is a row a person decides, as another value there is.
        (SERVER, server, scope, "server:229"),
        (SERVER, shared, scope, "scope:229"),
        ("reservation", server, host, "192.0.2.10:229"),
        ("reservation", shared, host, "192.0.2.10:229"),
    ];
    for ((on, from, right, item), sequence) in cases.into_iter().zip(2..) {
        lab.push(sequence, given(on)).await;
        lab.acknowledge(lab.mirror).await;
        lab.set(from, value()).await;
        let error = lab.check().await.expect_err(item);
        assert_eq!(verdict(Err(error)), Some(differs(item)), "{on}, {from:?}");
        lab.set(right, value()).await;
        if item == "server:229" {
            lab.set(from, Vec::new()).await;
        }
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("{on}, {from:?}: {error:?}"));
        for owner in [from, right] {
            lab.set(owner, Vec::new()).await;
        }
    }
}

/// Row 5a: Tenko's scope is above a reservation that Windows gives a value of its own: one that
/// cannot be read is refused by the reservation's item until the reservation holds a value. The
/// value of Windows' scope, unread as well, is the scope's to hold, for the reservation too.
#[tokio::test]
async fn an_unreadable_value_of_a_reservation_is_not_settled_by_the_scope() {
    let lab = Lab::new().await;
    let person = lab.admin.principal.clone();
    let eth0 = lab
        .host_at(person, AssignmentMode::Reserved, (1, None), 10)
        .await;
    let host = OptionOwner::Host(eth0);
    let boot = || OptionValue::v4(66, b"boot".to_vec());
    lab.push(2, |snapshot| {
        reserving(&[(10, 1)])(snapshot);
        let scope = &mut snapshot.dhcp.scopes[0];
        scope.options = vec![option(66, &["boot"])];
        scope.reservations[0].options = vec![option(66, &["b\u{f6}\u{f6}t"])];
    })
    .await;
    lab.scope_set(vec![boot()]).await;
    by_hand(lab.check().await, &["192.0.2.10:66"]);
    lab.set(host, vec![boot()]).await;
    lab.check().await.expect("a value of its own, by eye");

    let routes = |code| OptionValue::v4(code, ROUTES.to_vec());
    lab.push(3, |snapshot| {
        reserving(&[(10, 1)])(snapshot);
        let scope = &mut snapshot.dhcp.scopes[0];
        scope.options = vec![routed(121, &ROUTES), option(249, &["0.0.0.0/0"])];
    })
    .await;
    lab.scope_set(vec![routes(121), routes(249)]).await;
    lab.set(host, vec![routes(121)]).await;
    lab.check().await.expect("the scope holds the scope's 249");
}

// ---------------------------------------------------------------------------------------
// Row 7: the policies.

/// What a policy of Tenko's does, and its own options.
struct Does {
    what: &'static str,
    action: PolicyAction,
    options: Vec<OptionValue>,
}

impl Does {
    fn act(what: &'static str, action: PolicyAction) -> Self {
        Self {
            what,
            action,
            options: Vec::new(),
        }
    }

    fn give(what: &'static str, options: Vec<OptionValue>) -> Self {
        Self {
            what,
            action: PolicyAction::default(),
            options,
        }
    }
}

/// The option of Windows' scope whose policies are judged.
fn windows_dns() -> Vec<IrOption> {
    windows(&[(6, 5)])
}

/// The scope whose policies are judged: Windows and Tenko give option 6 of `192.0.2.5`.
async fn with_dns_server() -> Lab {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = windows_dns();
    })
    .await;
    lab.scope_set(tenko(&[(6, 5)])).await;
    lab
}

/// The DDNS settings of Tenko's scope.
async fn scope_ddns(lab: &Lab) -> DdnsPolicy {
    let view = lab.view().await;
    let row = view.get_typed(&SCOPES, &lab.scope).expect("read");
    row.expect("scope").0.ddns
}

/// Row 7: an enabled policy that gives its clients a range, a lease, DNS settings or an option
/// otherwise than Windows does is refused, the scope's own and the server's by an item of its
/// level, until it is switched off.
#[tokio::test]
async fn a_policy_that_serves_its_clients_otherwise_is_refused() {
    let lab = with_dns_server().await;
    let mut refused = vec![
        Does::act(
            "a range",
            PolicyAction {
                range: Some(between(150, 160)),
                ..PolicyAction::default()
            },
        ),
        Does::act(
            "another lease",
            PolicyAction {
                lease: Some(LeaseTimes::fixed(3_600)),
                ..PolicyAction::default()
            },
        ),
        Does::act(
            "other DNS settings",
            PolicyAction {
                ddns: Some(DdnsPolicy {
                    enabled: false,
                    ..scope_ddns(&lab).await
                }),
                ..PolicyAction::default()
            },
        ),
        Does::give("another DNS server", tenko(&[(6, 7)])),
    ];
    let routes = steering().into_iter().filter(|(code, _)| *code != 15);
    refused.extend(routes.map(|(code, data)| {
        Does::give(
            "a code that steers the client",
            vec![OptionValue::v4(code, data)],
        )
    }));
    for (owner, item) in [
        (Some(lab.scope), "policy:Printers"),
        (None, "server:policy:Printers"),
    ] {
        for does in &refused {
            let id = PolicyId::generate();
            lab.set(OptionOwner::Policy(id), does.options.clone()).await;
            lab.policy(id, owner, true, &does.action).await;
            let detail = by_hand(lab.check().await, &[item]);
            lab.policy(id, owner, false, &does.action).await;
            let result = lab.check().await;
            result.unwrap_or_else(|error| panic!("{} off: {error:?}\n{detail}", does.what));
        }
    }
}

/// Row 7: a policy that gives what Windows gives, or one more option that steers nothing,
/// passes: the clients it matches lose nothing.
#[tokio::test]
async fn a_policy_that_changes_nothing_windows_does_passes() {
    let lab = with_dns_server().await;
    let passing = [
        Does::act(
            "Windows' lease time",
            PolicyAction {
                lease: Some(LeaseTimes::fixed(LONG)),
                ..PolicyAction::default()
            },
        ),
        Does::act(
            "a shorter time on request",
            PolicyAction {
                lease: Some(shorter_on_request()),
                ..PolicyAction::default()
            },
        ),
        Does::act(
            "the scope's DNS settings",
            PolicyAction {
                ddns: Some(scope_ddns(&lab).await),
                ..PolicyAction::default()
            },
        ),
        Does::give("Windows' DNS server", tenko(&[(6, 5)])),
        Does::give("a time server of its own", tenko(&[(42, 9)])),
        Does::give(
            "a domain of its own, which chooses no zone",
            vec![OptionValue::v4(15, b"other.example.test".to_vec())],
        ),
    ];
    for owner in [Some(lab.scope), None] {
        for does in &passing {
            let id = PolicyId::generate();
            lab.set(OptionOwner::Policy(id), does.options.clone()).await;
            lab.policy(id, owner, true, &does.action).await;
            let result = lab.check().await;
            result.unwrap_or_else(|error| panic!("{} ({owner:?}): {error:?}", does.what));
            lab.policy(id, owner, false, &does.action).await;
        }
    }
}

/// Row 7: a policy over an option whose value cannot be read passes, as the scope's own value
/// does: Windows gives 150 as a text, which Tenko's catalog fixes as an address. The diff shows
/// the same text on both sides.
#[tokio::test]
async fn a_policy_over_a_value_that_cannot_be_read_passes() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        let text = windows_def(150, OptionKind::String);
        snapshot.dhcp.option_defs.push(text);
        snapshot.dhcp.scopes[0].options = vec![option(150, &["192.0.2.7"])];
    })
    .await;
    by_hand(lab.check().await, &["scope:150"]);
    lab.scope_set(tenko(&[(150, 7)])).await;
    let update = ("scope:150".to_owned(), DiffAction::Update);
    assert_eq!(lab.rows().await, [update]);
    lab.check().await.expect("a person's to check");
    let id = PolicyId::generate();
    lab.policy(id, Some(lab.scope), true, &PolicyAction::default())
        .await;
    lab.set(OptionOwner::Policy(id), tenko(&[(150, 8)])).await;
    lab.check().await.expect("a policy's too");
}

/// Row 7: a policy's 249 is compared with the routes of Windows' 121 when Windows has no 249.
#[tokio::test]
async fn a_policys_249_is_compared_with_windows_121() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = vec![routed(121, &ROUTES)];
    })
    .await;
    let v4 = |code, routes: &[u8]| OptionValue::v4(code, routes.to_vec());
    lab.scope_set(vec![v4(121, &ROUTES), v4(249, &ROUTES)])
        .await;
    let id = PolicyId::generate();
    lab.policy(id, Some(lab.scope), true, &PolicyAction::default())
        .await;
    let policy = OptionOwner::Policy(id);
    lab.set(policy, vec![v4(249, ONE_ROUTE)]).await;
    by_hand(lab.check().await, &["policy:Printers"]);
    lab.set(policy, vec![v4(249, &ROUTES)]).await;
    lab.check().await.expect("Windows' routes");
}

/// Row 7: a policy of the scope itself passes once the push says Windows has one it does not
/// carry, for this scope or for none; a loss of another scope does not say so, and no loss
/// lets a policy of the whole server pass.
#[tokio::test]
async fn only_the_scopes_own_policy_passes_with_a_policy_loss() {
    const OTHER: &str = "198.51.100.0:Printers";
    let lab = Lab::new().await;
    let action = PolicyAction {
        lease: Some(LeaseTimes::fixed(3_600)),
        ..PolicyAction::default()
    };
    let (own, server) = (PolicyId::generate(), PolicyId::generate());
    let mut sequence = 2;
    for code in [losses::POLICY, losses::OPTION_POLICY] {
        for (column, passes) in [
            ("192.0.2.0:Printers", true),
            ("policy:Printers", true),
            (OTHER, false),
        ] {
            // The push holds the other scope too, so that its loss has a place.
            lab.push(sequence, |snapshot| {
                other_scope(snapshot);
                snapshot.losses.entries.push(loss(code, column));
            })
            .await;
            lab.acknowledge(lab.mirror).await;
            sequence += 1;

            lab.policy(own, Some(lab.scope), true, &action).await;
            let result = lab.check().await;
            if passes {
                result.unwrap_or_else(|error| panic!("{code} {column}: {error:?}"));
            } else {
                by_hand(result, &["policy:Printers"]);
            }
            lab.policy(own, Some(lab.scope), false, &action).await;

            lab.policy(server, None, true, &action).await;
            by_hand(lab.check().await, &["server:policy:Printers"]);
            lab.policy(server, None, false, &action).await;
            lab.check().await.expect("both switched off");
        }
    }
}

/// Row 7: a range of the scope's own policy keeps its addresses from every other client, and
/// one outside the pools leaves the policy's clients without any. It passes only when the push
/// says that Windows has a policy on this scope, and when Tenko can lease an address of the range;
/// otherwise the policy is refused until the range is taken away.
#[tokio::test]
async fn a_policys_range_passes_only_with_a_policy_of_this_scope() {
    // A range of Tenko's, and whether it passes.
    type Ranges = &'static [(u8, u8, bool)];
    const REFUSED: Ranges = &[(150, 160, false)];
    const HERE: Ranges = &[
        (150, 160, true),
        (20, 29, true),
        (90, 99, false),
        // The scope excludes .100 to .109.
        (90, 109, false),
        (90, 110, true),
        (199, 210, true),
        (200, 210, false),
        (10, 250, true),
    ];
    let lab = Lab::new().await;
    // A second pool on both sides: the range may lie in either.
    lab.put_range(&lab.another_range(20, 29)).await;
    let own = PolicyId::generate();
    let states = [
        (None, REFUSED),
        (Some((losses::POLICY, "policy:Printers")), REFUSED),
        (Some((losses::POLICY, "198.51.100.0:Printers")), REFUSED),
        // It says that Windows has an option there, not the policy.
        (Some((losses::OPTION_POLICY, "192.0.2.0:6")), REFUSED),
        (Some((losses::POLICY, "192.0.2.0:Printers")), HERE),
    ];
    for ((loss_of, ranges), sequence) in states.into_iter().zip(2..) {
        lab.push(sequence, |snapshot| {
            other_scope(snapshot);
            snapshot.dhcp.scopes[0].ranges.push(IrRange {
                first: at(20),
                last: at(29),
            });
            let entry = loss_of.map(|(code, column)| loss(code, column));
            snapshot.losses.entries.extend(entry);
        })
        .await;
        if loss_of.is_some() {
            lab.acknowledge(lab.mirror).await;
        }
        for &(first, last, passes) in ranges {
            let ranged = PolicyAction {
                range: Some(between(first, last)),
                ..PolicyAction::default()
            };
            lab.policy(own, Some(lab.scope), true, &ranged).await;
            let result = lab.check().await;
            if passes {
                result.unwrap_or_else(|error| panic!("{loss_of:?} {first}-{last}: {error:?}"));
            } else {
                by_hand(result, &["policy:Printers"]);
            }
            let bare = PolicyAction::default();
            lab.policy(own, Some(lab.scope), true, &bare).await;
            let result = lab.check().await;
            result.unwrap_or_else(|error| panic!("{loss_of:?}, no range: {error:?}"));
        }
    }
    // Two addresses of the pool, of which a host of IPAM has the first.
    lab.host_at(
        lab.admin.principal.clone(),
        AssignmentMode::Static,
        (0x41, None),
        150,
    )
    .await;
    for (last, passes) in [(150, false), (151, true)] {
        let ranged = PolicyAction {
            range: Some(between(150, last)),
            ..PolicyAction::default()
        };
        lab.policy(own, Some(lab.scope), true, &ranged).await;
        let result = lab.check().await;
        if passes {
            result.unwrap_or_else(|error| panic!("150-{last}: {error:?}"));
        } else {
            by_hand(result, &["policy:Printers"]);
        }
    }
}

/// The last octet of the MAC address of the client that the policy matches.
const PRINTER: u8 = 0x31;

/// Where Windows has the policy `Printers`; ranges, any number of them, only on a scope.
#[derive(Debug, Clone, Copy)]
enum Place {
    Server,
    Scope(&'static [(u8, u8)]),
}

impl Place {
    fn column(self) -> &'static str {
        match self {
            Self::Server => "policy:Printers",
            Self::Scope(_) => "192.0.2.0:Printers",
        }
    }

    /// The range that Tenko's policy, which holds one, gets by the act.
    fn range(self) -> Option<AddressRange> {
        match self {
            Self::Scope(&[(first, last)]) => Some(between(first, last)),
            Self::Server | Self::Scope(_) => None,
        }
    }

    /// The addresses of the pool that Windows gives a client that the policy matches, or not.
    fn gives(self, matches: bool) -> impl Iterator<Item = u8> {
        let ranges = match self {
            Self::Server => &[],
            Self::Scope(ranges) => ranges,
        };
        let held = |last| ranges.iter().any(|&(from, to)| from <= last && last <= to);
        (110..=199).filter(move |last| ranges.is_empty() || held(*last) == matches)
    }
}

/// What step 1 says of a state before anybody does anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum First {
    Refused,
    Passes,
    /// Passes and takes addresses from clients: the push does not hold Windows' range, and the
    /// guide's list names it to the person.
    ByEye,
}

/// The act of a policy, carried out with the calls' own code while Windows has it at `place`,
/// on both servers of a pair or on the partner alone. `first` is what step 1 says when Tenko has
/// it on its server level, without and with a range, and on the scope: without a range, with
/// that one, with one outside the pools. Each refusal ends in a pass, the policy's client has
/// the policy's DNS server, and every client may have each address that Windows lets it have.
async fn the_act_keeps_a_policy(place: Place, first: [First; 5]) {
    use First::{ByEye, Refused};
    let (inside, outside) = (Some(between(150, 160)), Some(between(20, 30)));
    // Tenko's policy: whether it is the scope's, and its range.
    let tenko = [
        (false, None),
        (false, inside),
        (true, None),
        (true, inside),
        (true, outside),
    ];
    let states = (tenko.into_iter().zip(first))
        .flat_map(|(tenko, first)| [(false, tenko, first), (true, tenko, first)]);
    for (partner_alone, (own, range), first) in states {
        let state = format!("{place:?}, partner alone: {partner_alone}, own: {own}, {range:?}");
        let lab = with_dns_server().await;
        let has = |snapshot: &mut MirrorSnapshot| {
            snapshot.dhcp.scopes[0].options = windows_dns();
            let entry = loss(losses::POLICY, place.column());
            snapshot.losses.entries.push(entry);
        };
        let partner = if partner_alone {
            let (partner, _) = lab.partner(has).await;
            lab.acknowledge(partner).await;
            Some(partner)
        } else {
            lab.push(3, has).await;
            lab.acknowledge(lab.mirror).await;
            None
        };
        let check = async || match partner {
            Some(partner) => lab.check_pair(partner).await,
            None => lab.check().await,
        };
        // What Windows' policy gives; on Tenko's server level a person gave 108 as well, with
        // which a client that supports it does without an IPv4 address.
        let given = [(6, [192, 0, 2, 7])];
        let mine = [given[0], (108, [0, 0, 7, 8])];
        let (scope, options) = if own {
            (Some(lab.scope), &given[..])
        } else {
            (None, &mine[..])
        };
        let policy = lab.printers(scope, range, options).await;
        let item = if own {
            "policy:printers"
        } else {
            "server:policy:printers"
        };

        let mut result = check().await;
        let refused = partner_alone || first == Refused;
        assert_eq!(result.is_err(), refused, "{state}: {result:?}");
        if partner_alone {
            // On the other one too, and the push of each.
            by_hand(result, &[item]);
            lab.push(3, has).await;
            lab.acknowledge(lab.mirror).await;
            result = check().await;
            assert_eq!(result.is_err(), first == Refused, "{state}: {result:?}");
        }
        if first == Refused {
            by_hand(result, &[item]);
            if own {
                // Only the range is wrong: Windows' one, or none.
                let action = PolicyAction {
                    range: place.range(),
                    ..PolicyAction::default()
                };
                let change = PolicyChange {
                    action: Some(action),
                    ..PolicyChange::default()
                };
                lab.change_policy(policy, change).await;
            } else {
                lab.printers(Some(lab.scope), place.range(), &given).await;
                // The server's still counts here.
                by_hand(check().await, &[item]);
                let kept = lab.option_of(PRINTER, 6).await;
                assert_eq!(kept, Some(vec![192, 0, 2, 7]), "{state}");
                let change = PolicyChange {
                    enabled: Some(false),
                    ..PolicyChange::default()
                };
                lab.change_policy(policy, change).await;
            }
            result = check().await;
        }
        result.unwrap_or_else(|error| panic!("{state}: {error:?}"));

        let mut lost = Vec::new();
        for (client, server) in [(PRINTER, 7), (0x32, 5)] {
            let found = lab.option_of(client, 6).await;
            assert_eq!(found, Some(vec![192, 0, 2, server]), "{state}");
            assert_eq!(lab.option_of(client, 108).await, None, "{state}");
            let given = place.gives(client == PRINTER);
            lost.extend(lab.withheld_from(client, given).await);
        }
        assert_eq!(lost.is_empty(), first != ByEye, "{state}: {lost:?}");
    }
}

/// Row 7: Windows has the policy on its server level, where none has a range: a range on
/// Tenko's scope is refused.
#[tokio::test]
async fn the_act_keeps_a_policy_of_windows_server() {
    use First::{Passes, Refused};
    let first = [Refused, Refused, Passes, Refused, Refused];
    the_act_keeps_a_policy(Place::Server, first).await;
}

/// Row 7: Windows has the policy on this scope with a range, which Tenko's gets.
#[tokio::test]
async fn the_act_keeps_a_policy_of_the_scope_with_its_range() {
    use First::{Passes, Refused};
    let first = [Refused, Refused, Passes, Passes, Refused];
    the_act_keeps_a_policy(Place::Scope(&[(150, 160)]), first).await;
}

/// Row 7: Windows has the policy on this scope with two ranges. Tenko's holds one, so it gets
/// none: with one of them, the policy's clients would lose their addresses in the other.
#[tokio::test]
async fn the_act_keeps_a_policy_of_two_ranges_without_any() {
    use First::{ByEye, Passes, Refused};
    let first = [Refused, Refused, Passes, ByEye, Refused];
    the_act_keeps_a_policy(Place::Scope(&[(150, 160), (170, 180)]), first).await;
}

/// Row 7: Windows has the policy on this scope without a range, and Tenko's gets none.
#[tokio::test]
async fn the_act_keeps_a_policy_of_the_scope_without_a_range() {
    use First::{ByEye, Passes, Refused};
    let first = [Refused, Refused, Passes, ByEye, Refused];
    the_act_keeps_a_policy(Place::Scope(&[]), first).await;
}

// ---------------------------------------------------------------------------------------
// Row 8: the DNS settings.

/// Row 8 (a): while Windows updates DNS, each setting that decides whose names are written, and
/// how, is Windows' in Tenko. Either side may be the one that differs; the settings set on
/// both sides are the act. When Windows updates nothing, no setting is compared.
#[tokio::test]
async fn a_dns_setting_that_is_not_windows_is_refused() {
    type Setting = (&'static str, fn(&mut DdnsPolicy));
    let settings: [Setting; 4] = [
        ("reverse", |ddns| ddns.reverse = !ddns.reverse),
        ("conflict", |ddns| ddns.conflict = DdnsConflict::Replace),
        ("client_may_update_a", |ddns| {
            ddns.client_may_update_a = !ddns.client_may_update_a;
        }),
        ("legacy_clients", |ddns| {
            ddns.legacy_clients = !ddns.legacy_clients;
        }),
    ];
    let lab = Lab::new().await;
    for ((setting, change), sequence) in settings.into_iter().zip((2..).step_by(2)) {
        lab.put_scope(|scope| change(&mut scope.ddns)).await;
        by_hand(lab.check().await, &["ddns"]);
        lab.push(sequence, |snapshot| {
            let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
            change(ddns.expect("the fixture's"));
        })
        .await;
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("{setting} on both sides: {error:?}"));
        // Now Windows alone.
        lab.put_scope(|_| {}).await;
        by_hand(lab.check().await, &["ddns"]);
        lab.push(sequence + 1, |_| {}).await;
        lab.check().await.expect("as prepared");
    }

    lab.put_scope(|scope| scope.ddns.enabled = false).await;
    by_hand(lab.check().await, &["ddns"]);
    lab.push(20, |snapshot| {
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").enabled = false;
    })
    .await;
    lab.check().await.expect("off on both sides");
    // Names Tenko writes while Windows writes none, whatever the settings.
    for (setting, change) in settings {
        lab.put_scope(|scope| change(&mut scope.ddns)).await;
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("{setting}, Windows off: {error:?}"));
    }
}

/// Row 8: a lifetime of the records that Tenko's scope sets is not compared, nor whether it
/// refuses a name of another domain, which the push says for no Windows server.
#[tokio::test]
async fn what_the_push_cannot_say_of_the_names_is_not_compared() {
    let lab = Lab::new().await;
    for change in [
        (|ddns| ddns.ttl = Some(300)) as fn(&mut DdnsPolicy),
        |ddns| ddns.refuse_foreign = true,
    ] {
        lab.put_scope(|scope| change(&mut scope.ddns)).await;
        assert_eq!(lab.rows().await, []);
        lab.check().await.expect("ready");
    }
}

/// Row 8: Hardened never replaces another client's name, so Windows' `replace` against
/// Tenko's `protect` passes there and is refused under every other profile.
#[tokio::test]
async fn hardened_does_not_compare_the_conflict_setting() {
    let lab = Lab::new().await;
    for zone in [FORWARD, REVERSE] {
        lab.change_zone(zone, |zone| zone.update.dhcp = Some(true))
            .await;
    }
    lab.push(2, |snapshot| {
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").conflict = DdnsConflict::Replace;
    })
    .await;
    for profile in [Profile::Home, Profile::Standard] {
        lab.profile(profile).await;
        by_hand(lab.check().await, &["ddns"]);
    }
    lab.profile(Profile::Hardened).await;
    lab.check().await.expect("Hardened protects names");
}

/// Row 8 (b): a DNS suffix the push does not carry means that Windows writes the names under
/// another domain than option 15: refused, for a loss of this scope or of none and of the
/// partner's push too, until the scope names its forward zone. A loss of another scope says
/// nothing of this one, and without Windows' updates there is no name to miss.
#[tokio::test]
async fn a_dns_suffix_windows_uses_needs_a_forward_zone() {
    let domain = |snapshot: &mut MirrorSnapshot| {
        snapshot.dhcp.scopes[0].options = vec![option(15, &[FORWARD])];
    };
    let lab = Lab::new().await;
    lab.scope_set(vec![OptionValue::v4(15, FORWARD.as_bytes().to_vec())])
        .await;
    for (sequence, column, refused) in [
        (2, "192.0.2.0", true),
        (3, "server", true),
        (4, "198.51.100.0", false),
    ] {
        lab.push(sequence, |snapshot| {
            domain(snapshot);
            other_scope(snapshot);
            let suffix = loss(losses::DDNS_SUFFIX, column);
            snapshot.losses.entries.push(suffix);
        })
        .await;
        lab.acknowledge(lab.mirror).await;
        lab.put_scope(|scope| scope.ddns.forward_zone = None).await;
        let result = lab.check().await;
        if refused {
            by_hand(result, &["ddns"]);
        } else {
            result.unwrap_or_else(|error| panic!("{column}: {error:?}"));
        }
        lab.put_scope(|_| {}).await;
        let named = lab.check().await;
        named.unwrap_or_else(|error| panic!("{column}, a forward zone: {error:?}"));
    }

    // Windows writes no names at all.
    lab.push(5, |snapshot| {
        domain(snapshot);
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").enabled = false;
        let suffix = loss(losses::DDNS_SUFFIX, "192.0.2.0");
        snapshot.losses.entries.push(suffix);
    })
    .await;
    lab.acknowledge(lab.mirror).await;
    lab.put_scope(|scope| {
        (scope.ddns.enabled, scope.ddns.forward_zone) = (false, None);
    })
    .await;
    lab.check().await.expect("no names on either side");

    // The partner's push alone holds the loss.
    lab.push(6, domain).await;
    let (partner, _) = lab
        .partner(|snapshot| {
            domain(snapshot);
            let suffix = loss(losses::DDNS_SUFFIX, "192.0.2.0");
            snapshot.losses.entries.push(suffix);
        })
        .await;
    lab.acknowledge(partner).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = None).await;
    by_hand(lab.check_pair(partner).await, &["ddns"]);
    lab.put_scope(|_| {}).await;
    lab.check_pair(partner).await.expect("a forward zone");
}

/// Row 8 (c): while Windows updates DNS, it writes the names under its option 15, the scope's
/// over the server's, and Tenko under the scope's forward zone. Another zone there is refused
/// until the scope names none, or names option 15's zone; the case of the letters is nothing.
#[tokio::test]
async fn a_forward_zone_other_than_windows_domain_is_refused() {
    let lab = Lab::new().await;
    let (forward, ..) = lab.zone_named(FORWARD).await;
    let other = lab.put_zone(lab.zone(OTHER, false)).await;
    let domain = |text: &str| vec![OptionValue::v4(15, text.as_bytes().to_vec())];
    // Windows' domain of the server and of the scope, its zone, and another one.
    let cases = [
        (Some(FORWARD), None, forward, other),
        (None, Some("Corp.Example.Test"), forward, other),
        (Some(FORWARD), Some(OTHER), other, forward),
    ];
    for ((server, scope, right, wrong), sequence) in cases.into_iter().zip(2..) {
        lab.push(sequence, |snapshot| {
            let given = |text: Option<&str>| text.map(|text| option(15, &[text]));
            snapshot.dhcp.server_options = given(server).into_iter().collect();
            snapshot.dhcp.scopes[0].options = given(scope).into_iter().collect();
        })
        .await;
        lab.set(OptionOwner::Server, server.map(domain).unwrap_or_default())
            .await;
        lab.scope_set(scope.map(domain).unwrap_or_default()).await;
        lab.put_scope(|scope| scope.ddns.forward_zone = Some(wrong))
            .await;
        let detail = by_hand(lab.check().await, &["ddns"]);
        assert!(detail.contains("take `forward_zone` away"), "{detail}");
        for named in [None, Some(right)] {
            lab.put_scope(|scope| scope.ddns.forward_zone = named).await;
            let result = lab.check().await;
            result.unwrap_or_else(|error| panic!("{server:?} {scope:?} {named:?}: {error:?}"));
        }
    }
}

/// Row 8 (c) says nothing where the push does not tell the zone of Windows' names: no option
/// 15, one that is no domain name, or a DNS suffix of its own; nor where Windows writes none.
#[tokio::test]
async fn a_forward_zone_is_not_compared_with_a_domain_windows_does_not_use() {
    let lab = Lab::new().await;
    let other = lab.put_zone(lab.zone(OTHER, false)).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = Some(other))
        .await;
    lab.check().await.expect("no option 15");
    let cases = [
        ("two names", true, false),
        (FORWARD, false, false),
        (FORWARD, true, true),
    ];
    for ((domain, updates, suffix), sequence) in cases.into_iter().zip(2..) {
        lab.push(sequence, |snapshot| {
            let scope = &mut snapshot.dhcp.scopes[0];
            scope.options = vec![option(15, &[domain])];
            scope.ddns.as_mut().expect("the fixture's").enabled = updates;
            let suffix = suffix.then(|| loss(losses::DDNS_SUFFIX, "192.0.2.0"));
            snapshot.losses.entries.extend(suffix);
        })
        .await;
        lab.scope_set(vec![OptionValue::v4(15, domain.as_bytes().to_vec())])
            .await;
        if suffix {
            lab.acknowledge(lab.mirror).await;
        }
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("{domain} {updates} {suffix}: {error:?}"));
    }
}

/// Row 8 (d): without option 15 Windows writes a name in the domain that the client itself
/// sends, and Tenko without a forward zone writes none: refused until a person chooses by whose
/// network it is. No option 15 is meant for all of it, on the scope and on the server; and
/// without Windows' updates there is no name to miss.
#[tokio::test]
async fn names_windows_writes_without_a_domain_need_a_choice() {
    let lab = Lab::new().await;
    let (forward, ..) = lab.zone_named(FORWARD).await;
    let other = lab.put_zone(lab.zone(OTHER, false)).await;
    let zone = async |zone: Option<ZoneId>| {
        lab.put_scope(|scope| scope.ddns.forward_zone = zone).await;
        lab.check().await
    };
    let detail = by_hand(zone(None).await, &["ddns"]);
    for act in [
        "for guests, or clients that need no name, switch DNS updates off in Windows",
        "for clients of the run's domain, set `forward_zone` to that zone",
        "for clients of one other domain, to that domain's zone",
    ] {
        assert!(detail.contains(act), "{act}: {detail}");
    }
    for chosen in [forward, other] {
        zone(Some(chosen)).await.expect("the zone of its clients");
    }

    let domain = || vec![OptionValue::v4(15, FORWARD.as_bytes().to_vec())];
    for (sequence, owner) in [(2, OptionOwner::Server), (3, OptionOwner::Scope(lab.scope))] {
        lab.push(sequence, |snapshot| {
            let dhcp = &mut snapshot.dhcp;
            let options = match owner {
                OptionOwner::Server => &mut dhcp.server_options,
                _ => &mut dhcp.scopes[0].options,
            };
            options.push(option(15, &[FORWARD]));
        })
        .await;
        lab.set(owner, domain()).await;
        zone(None).await.expect("the zone of option 15");
        lab.set(owner, Vec::new()).await;
    }

    lab.push(4, |snapshot| {
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").enabled = false;
    })
    .await;
    zone(None).await.expect("Windows writes none");
    lab.put_scope(|scope| {
        (scope.ddns.enabled, scope.ddns.forward_zone) = (false, None);
    })
    .await;
    lab.check().await.expect("no names on either side");
}

// ---------------------------------------------------------------------------------------
// Row 9: a scope nobody serves.

/// Row 9: a scope that is active on neither server is refused, since Windows' clients there
/// get nothing today; one that the partner alone serves passes.
#[tokio::test]
async fn a_scope_active_on_neither_server_is_refused() {
    let inactive = |snapshot: &mut MirrorSnapshot| snapshot.dhcp.scopes[0].active = false;
    let lab = Lab::new().await;
    lab.push(2, inactive).await;
    by_hand(lab.check().await, &["active"]);
    lab.push(3, |_| {}).await;
    lab.check().await.expect("active");

    let (partner, pusher) = lab.partner(inactive).await;
    lab.push(4, inactive).await;
    by_hand(lab.check_pair(partner).await, &["active"]);
    lab.push_as(partner, &pusher, 2, |_| {}).await;
    lab.check_pair(partner)
        .await
        .expect("the partner serves it");
}

// ---------------------------------------------------------------------------------------
// Row 10: a reservation Tenko holds and would not serve.

/// The interface's one address in the scope.
async fn address_of(lab: &Lab, interface: InterfaceId) -> Address {
    let view = lab.view().await;
    let rows = view.scan_typed(&ADDRESSES, KeyRange::all(), 10, false);
    let mut held: Vec<Address> = (rows.expect("addresses").into_iter())
        .map(|(_, address, _)| address)
        .filter(|address| address.interface == Some(interface))
        .collect();
    assert_eq!(held.len(), 1, "one address");
    held.remove(0)
}

/// The run's own row of the reservation of `00:00:5e:00:53:01` at `192.0.2.10`, as the prepare
/// writes it, under Windows' key.
async fn prepared_reservation(lab: &Lab) -> InterfaceId {
    let view = lab.view().await;
    let row = view.get_typed(&MIRRORS, &lab.mirror).expect("read");
    let (mut mirror, _) = row.expect("mirror");
    mirror.created = Stamp::new(lab.env.now(), lab.principal());
    let eth0 = lab
        .host_at(lab.principal(), AssignmentMode::Reserved, (1, Some(1)), 10)
        .await;
    lab.key_by_windows(eth0, 1).await;
    lab.write(|batch| {
        batch
            .put_typed(&MIRRORS, &mirror.id, &mirror)
            .expect("mirror");
    })
    .await;
    lab.push(2, reserving(&[(10, 1)])).await;
    lab.check().await.expect("as prepared");
    eth0
}

impl Lab {
    /// The interface holds the key of `00:00:5e:00:53:<k>` as the prepare writes it.
    async fn key_by_windows(&self, interface: InterfaceId, k: u8) {
        self.hold_key(interface, &[0, 0, 0x5e, 0, 0x53, k]).await;
    }

    /// The interface holds Windows' key `key` alone.
    async fn hold_key(&self, interface: InterfaceId, key: &[u8]) {
        let view = self.view().await;
        let row = view.get_typed(&INTERFACES, &interface).expect("read");
        let (mut row, _) = row.expect("the interface");
        (row.mac, row.client_id) = (None, None);
        row.windows_key = Some(HexBytes(key.to_vec()));
        self.write(|batch| {
            batch
                .put_typed(&INTERFACES, &interface, &row)
                .expect("the interface");
        })
        .await;
    }

    /// The host of `interface`, which has no other, deleted with its one address.
    async fn delete_reservation(&self, interface: InterfaceId) {
        let address = address_of(self, interface).await;
        self.delete_address(&address).await;
        let view = self.view().await;
        let row = view.get_typed(&INTERFACES, &interface).expect("read");
        let (row, _) = row.expect("the interface");
        let host = view.get_typed(&HOSTS, &row.host).expect("read");
        let (host, _) = host.expect("the host");
        self.write(|batch| {
            batch.delete_typed(&INTERFACES, &interface);
            batch.delete_typed(&HOST_INTERFACES, &(host.id, interface));
            batch.delete_typed(&HOSTS, &host.id);
            batch.delete_typed(&HOST_NAMES, &(host.tenant, host.name));
        })
        .await;
    }

    async fn put_address(&self, address: &Address) {
        self.write(|batch| {
            let id = address.id;
            batch.put_typed(&ADDRESSES, &id, address).expect("address");
            let at = (address.vrf, address.ip);
            batch.put_typed(&ADDRESS_IPS, &at, &id).expect("index");
            if let Some(interface) = address.interface {
                batch
                    .put_typed(&INTERFACE_ADDRESSES, &(interface, id), &())
                    .expect("index");
            }
        })
        .await;
    }

    async fn delete_address(&self, address: &Address) {
        self.write(|batch| {
            batch.delete_typed(&ADDRESSES, &address.id);
            batch.delete_typed(&ADDRESS_IPS, &(address.vrf, address.ip));
            if let Some(interface) = address.interface {
                batch.delete_typed(&INTERFACE_ADDRESSES, &(interface, address.id));
            }
        })
        .await;
    }
}

/// Row 10: the run's own reservation at a deprecated address is no row of the diff, and the
/// engine serves no such address: refused by its address until a person makes it active.
#[tokio::test]
async fn a_reservation_at_a_deprecated_address_is_refused() {
    let lab = Lab::new().await;
    let eth0 = prepared_reservation(&lab).await;
    let mut address = address_of(&lab, eth0).await;
    address.status = Status::Deprecated;
    lab.put_address(&address).await;
    assert_eq!(lab.rows().await, Vec::<(String, DiffAction)>::new());
    by_hand(lab.check().await, &["192.0.2.10"]);
    address.status = Status::Active;
    lab.put_address(&address).await;
    lab.check().await.expect("ready");
}

/// Row 10: the reserved address lies in a smaller network inside the scope's, which has no
/// scope of its own: no row of the diff, and the engine does not serve it.
#[tokio::test]
async fn a_reservation_in_a_smaller_network_is_refused() {
    let lab = Lab::new().await;
    let eth0 = prepared_reservation(&lab).await;
    let reserved = address_of(&lab, eth0).await;
    let mut moved = reserved.clone();
    moved.prefix = PrefixId::generate();
    lab.put_address(&moved).await;
    assert_eq!(lab.rows().await, Vec::<(String, DiffAction)>::new());
    by_hand(lab.check().await, &["192.0.2.10"]);
    lab.put_address(&reserved).await;
    lab.check().await.expect("ready");
}

/// Row 10: an interface with two addresses in the scope is served one of them. When that is
/// not Windows', the reservation is refused by its address until the other one is gone; the
/// diff lists only the address Windows does not reserve, which blocks nothing by itself.
#[tokio::test]
async fn a_reservation_behind_a_second_address_is_refused() {
    let lab = Lab::new().await;
    let eth0 = prepared_reservation(&lab).await;
    let reserved = address_of(&lab, eth0).await;
    // The image takes an interface's addresses in the order of their identifiers.
    let first: AddressId = "00000000-0000-7000-8000-000000000001".parse().expect("id");
    assert!(first < reserved.id, "before the reserved address");
    let second = Address {
        id: first,
        ip: at(9),
        ..reserved
    };
    lab.put_address(&second).await;
    assert_eq!(
        lab.rows().await,
        [("192.0.2.9".to_owned(), DiffAction::Remove)]
    );
    by_hand(lab.check().await, &["192.0.2.10"]);
    lab.delete_address(&second).await;
    lab.check().await.expect("ready");
}

/// Row 10: a reservation that Windows renames or describes anew after the prepare is an
/// `update` row, and Tenko still serves the address to that client: nothing a client sees
/// differs, so it passes.
#[tokio::test]
async fn a_reservation_renamed_in_windows_passes() {
    let lab = Lab::new().await;
    prepared_reservation(&lab).await;
    let name = || Some(HostName::new("printer").expect("a name"));
    let text = || Some("second floor".to_owned());
    for (sequence, name, description) in [(3, name(), None), (4, None, text()), (5, name(), text())]
    {
        lab.push(sequence, |snapshot| {
            reserving(&[(10, 1)])(snapshot);
            let reservation = &mut snapshot.dhcp.scopes[0].reservations[0];
            (reservation.name, reservation.description) = (name, description);
        })
        .await;
        assert_eq!(
            lab.rows().await,
            [("192.0.2.10".to_owned(), DiffAction::Update)]
        );
        lab.check().await.expect("served to the same client");
    }
}

/// Row 10: an `update` row whose client Tenko would not serve is refused with an act of its
/// own, since the run's host is there. Another client at the address: the run's host goes and
/// a new one comes. The client at another address: that address on the run's host. The act
/// done, it passes.
#[tokio::test]
async fn a_reservation_windows_changed_says_what_to_do_with_the_runs_host() {
    let lab = Lab::new().await;
    let eth0 = prepared_reservation(&lab).await;
    lab.push(3, reserving(&[(10, 2)])).await;
    let update = |item: &str| (item.to_owned(), DiffAction::Update);
    assert_eq!(lab.rows().await, [update("192.0.2.10")]);
    let detail = by_hand(lab.check().await, &["192.0.2.10"]);
    assert!(
        detail.contains("delete the address and that host"),
        "{detail}"
    );
    lab.delete_reservation(eth0).await;
    let person = lab.admin.principal.clone();
    lab.host_at(person, AssignmentMode::Reserved, (2, None), 10)
        .await;
    lab.check().await.expect("the new client's host");

    let lab = Lab::new().await;
    let eth0 = prepared_reservation(&lab).await;
    lab.push(3, reserving(&[(11, 1)])).await;
    let detail = by_hand(lab.check().await, &["192.0.2.11"]);
    assert!(
        detail.contains("create the address on that host's interface"),
        "{detail}"
    );
    let old = address_of(&lab, eth0).await;
    let new = Address {
        id: AddressId::generate(),
        ip: at(11),
        meta: Meta::new(lab.stamp()),
        ..old.clone()
    };
    lab.put_address(&new).await;
    lab.delete_address(&old).await;
    lab.check().await.expect("the client's new address");
}

/// Row 10: no person can give an interface Windows' key, so a reservation Windows keys by
/// something else than a MAC address needs a new run, but not one that Windows only moved:
/// the run's host holds the key, and its address is a person's to move. Another key at the
/// address, and a row an earlier build keyed as a client identifier, need the new run.
#[tokio::test]
async fn a_keyed_reservation_that_windows_only_moved_is_settled_by_hand() {
    let key = |last| HexBytes(vec![0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, last]);
    let reserved = |at: u8, last: u8| {
        move |snapshot: &mut MirrorSnapshot| {
            reserving(&[(at, 1)])(snapshot);
            snapshot.dhcp.scopes[0].reservations[0].client = IrClientId {
                mac: None,
                client_id: Some(key(last)),
            };
        }
    };
    let lab = Lab::new().await;
    let eth0 = prepared_reservation(&lab).await;
    let view = lab.view().await;
    let row = view.get_typed(&INTERFACES, &eth0).expect("read");
    let (keyed, _) = row.expect("eth0");
    let holding = async |windows_key, client_id| {
        let row = Interface {
            windows_key,
            client_id,
            ..keyed.clone()
        };
        lab.write(|batch| {
            batch.put_typed(&INTERFACES, &eth0, &row).expect("eth0");
        })
        .await;
    };
    holding(Some(key(1)), None).await;
    lab.push(3, reserved(10, 1)).await;
    lab.check().await.expect("as prepared");

    lab.push(4, reserved(10, 2)).await;
    let detail = differing(lab.check().await, &["192.0.2.10"]);
    assert!(detail.ends_with(NEW_RUN), "another key: {detail}");
    holding(None, Some(key(2))).await;
    let detail = differing(lab.check().await, &["192.0.2.10"]);
    assert!(detail.ends_with(NEW_RUN), "an earlier build's: {detail}");

    // The key and the address are there, and the act of a moved one would send a person to make
    // a host by a MAC address that this client does not have.
    holding(Some(key(1)), None).await;
    lab.push(5, |snapshot| {
        reserved(10, 1)(snapshot);
        let reservation = &mut snapshot.dhcp.scopes[0].reservations[0];
        reservation.description = Some("second floor".to_owned());
    })
    .await;
    let mut address = address_of(&lab, eth0).await;
    address.status = Status::Deprecated;
    lab.put_address(&address).await;
    let detail = differing(lab.check().await, &["192.0.2.10"]);
    assert!(detail.ends_with(NEW_RUN), "not moved: {detail}");
    address.status = Status::Active;
    lab.put_address(&address).await;

    lab.push(6, reserved(11, 1)).await;
    let detail = by_hand(lab.check().await, &["192.0.2.11"]);
    assert!(
        detail.contains("create the address on that host's interface"),
        "{detail}"
    );
    let old = address_of(&lab, eth0).await;
    let new = Address {
        id: AddressId::generate(),
        ip: at(11),
        meta: Meta::new(lab.stamp()),
        ..old.clone()
    };
    lab.put_address(&new).await;
    lab.delete_address(&old).await;
    lab.check().await.expect("the client's new address");
}

/// Row 10: a reservation that Windows moved to an address IPAM holds for another host is a
/// person's to decide, and its reason leaves the writing to the prepare, which this run does no
/// more. The run's host holds the client's key, so the address goes on that host, whatever the
/// key is: a host made by hand would be a second one with it. Where no host holds a key that is
/// no MAC address, only a new run writes it; one that Tenko serves already needs none.
#[tokio::test]
async fn a_reservation_moved_to_an_address_of_ipam_goes_on_the_runs_host() {
    const LONG_KEY: [u8; 7] = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60];
    for keyed in [false, true] {
        let moved = |snapshot: &mut MirrorSnapshot| {
            reserving(&[(11, 1)])(snapshot);
            if keyed {
                snapshot.dhcp.scopes[0].reservations[0].client = IrClientId {
                    mac: None,
                    client_id: Some(HexBytes(LONG_KEY.to_vec())),
                };
            }
        };
        let lab = Lab::new().await;
        let refused = async |ending: &str| {
            let error = lab.check().await.expect_err("a decision");
            let detail = error.detail.clone();
            assert!(detail.ends_with(ending), "keyed {keyed}: {detail}");
            assert_eq!(verdict(Err(error)), Some(differs("192.0.2.11")));
            detail
        };
        let eth0 = prepared_reservation(&lab).await;
        let person = lab.admin.principal.clone();
        let other = lab
            .host_at(person, AssignmentMode::Reserved, (2, None), 11)
            .await;
        lab.push(3, moved).await;
        if keyed {
            refused(NEW_RUN).await;
            lab.hold_key(eth0, &LONG_KEY).await;
        }
        let detail = refused(BY_HAND).await;
        assert!(
            detail.contains("create the address on that host's interface"),
            "{detail}"
        );

        lab.delete_address(&address_of(&lab, other).await).await;
        let old = address_of(&lab, eth0).await;
        let new = Address {
            id: AddressId::generate(),
            ip: at(11),
            meta: Meta::new(lab.stamp()),
            ..old.clone()
        };
        lab.put_address(&new).await;
        lab.delete_address(&old).await;
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("keyed {keyed}: {error:?}"));

        // A second holder of the key: it goes, and the first one serves the client as before.
        let third = lab
            .host_at(lab.principal(), AssignmentMode::Reserved, (3, None), 12)
            .await;
        let key: &[u8] = if keyed {
            &LONG_KEY
        } else {
            &[0, 0, 0x5e, 0, 0x53, 1]
        };
        lab.hold_key(third, key).await;
        refused(BY_HAND).await;
    }
}

/// Row 10: of several rows only those Tenko would not serve are named, a new one and a changed
/// one each with its act; the renamed one beside them is not.
#[tokio::test]
async fn a_new_a_changed_and_a_renamed_reservation_are_told_apart() {
    let lab = Lab::new().await;
    prepared_reservation(&lab).await;
    let eth0 = lab
        .host_at(lab.principal(), AssignmentMode::Reserved, (3, Some(1)), 12)
        .await;
    lab.key_by_windows(eth0, 3).await;
    lab.push(3, |snapshot| {
        reserving(&[(10, 1), (11, 2), (12, 4)])(snapshot);
        let first = &mut snapshot.dhcp.scopes[0].reservations[0];
        first.description = Some("second floor".to_owned());
    })
    .await;
    let detail = by_hand(lab.check().await, &["192.0.2.11", "192.0.2.12"]);
    for act in [
        "192.0.2.11: make a host with the client's MAC address, which the row in the scope's diff holds",
        "192.0.2.12: the run's host",
    ] {
        assert!(detail.contains(act), "{act}: {detail}");
    }
}

/// Row 10: a row of the run that an earlier build keyed by Windows' key as if it were a client
/// identifier reaches no request, though it holds the key: still refused.
#[tokio::test]
async fn a_row_of_an_earlier_build_that_reaches_no_client_is_refused() {
    let lab = Lab::new().await;
    let eth0 = prepared_reservation(&lab).await;
    let view = lab.view().await;
    let row = view.get_typed(&INTERFACES, &eth0).expect("read");
    let (mut interface, _) = row.expect("eth0");
    interface.client_id = interface.windows_key.take();
    lab.write(|batch| {
        batch
            .put_typed(&INTERFACES, &eth0, &interface)
            .expect("eth0");
    })
    .await;
    assert_eq!(
        lab.rows().await,
        [("192.0.2.10".to_owned(), DiffAction::Update)]
    );
    by_hand(lab.check().await, &["192.0.2.10"]);
}

/// Row 10: a second interface that holds the reservation's key is a decision row of the diff,
/// refused as one, by the reserved address, until that interface is gone: without its address
/// it still holds the key.
#[tokio::test]
async fn a_second_interface_with_the_reservations_key_is_refused() {
    let lab = Lab::new().await;
    let eth0 = prepared_reservation(&lab).await;
    let person = lab.admin.principal.clone();
    let second = lab
        .host_at(person, AssignmentMode::Reserved, (1, None), 11)
        .await;
    let address = address_of(&lab, second).await;
    for step in ["with its address", "without"] {
        let decide = ("192.0.2.10".to_owned(), DiffAction::Decide);
        assert!(lab.rows().await.contains(&decide), "{step}");
        let error = lab.check().await.expect_err(step);
        assert!(error.detail.ends_with(BY_HAND), "{}", error.detail);
        assert_eq!(verdict(Err(error)), Some(differs("192.0.2.10")), "{step}");
        lab.delete_address(&address).await;
    }
    let view = lab.view().await;
    let interface = |id| {
        let row = view.get_typed(&INTERFACES, &id).expect("read");
        row.expect("the interface").0
    };
    let (kept, gone) = (interface(eth0), interface(second));
    let row = view.get_typed(&HOSTS, &gone.host).expect("read");
    let (host, _) = row.expect("the second host");
    lab.write(|batch| {
        batch.delete_typed(&INTERFACES, &second);
        batch.delete_typed(&HOST_INTERFACES, &(gone.host, second));
        batch.delete_typed(&HOSTS, &gone.host);
        let mac = gone.mac.expect("its MAC address");
        batch.delete_typed(&INTERFACE_MACS, &(mac, second));
        // Both hosts have one name here, and the index holds the last one written.
        batch
            .put_typed(&HOST_NAMES, &(host.tenant, host.name.clone()), &kept.host)
            .expect("index");
    })
    .await;
    lab.check().await.expect("ready");
}

// ---------------------------------------------------------------------------------------
// The endings of an unwritten reservation.

/// An unwritten reservation of a MAC address is a person's to write, and the text says how;
/// written by hand it passes. One that Windows keys by anything else only a prepare writes,
/// which a run with a window does not do: a new run, also when the other rows need none.
#[tokio::test]
async fn an_unwritten_reservation_says_who_writes_it() {
    let lab = Lab::new().await;
    lab.push(2, reserving(&[(10, 1)])).await;
    let detail = by_hand(lab.check().await, &["192.0.2.10"]);
    assert!(
        detail.contains(
            "make a host with the client's MAC address, which the row in the scope's diff holds"
        ),
        "{detail}"
    );
    let person = lab.admin.principal.clone();
    lab.host_at(person, AssignmentMode::Reserved, (1, None), 10)
        .await;
    lab.check().await.expect("reserved by hand");

    let long_key = |snapshot: &mut MirrorSnapshot| {
        let reservations = &mut snapshot.dhcp.scopes[0].reservations;
        let last = reservations.last_mut().expect("a reservation");
        last.client = IrClientId {
            mac: None,
            client_id: Some(HexBytes(vec![0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60])),
        };
    };
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        reserving(&[(10, 1)])(snapshot);
        long_key(snapshot);
    })
    .await;
    let detail = differing(lab.check().await, &["192.0.2.10"]);
    assert!(detail.ends_with(NEW_RUN), "{detail}");
    lab.push(3, |snapshot| {
        reserving(&[(10, 1), (11, 2)])(snapshot);
        long_key(snapshot);
    })
    .await;
    let detail = differing(lab.check().await, &["192.0.2.10", "192.0.2.11"]);
    assert!(detail.ends_with(NEW_RUN), "{detail}");
}

// ---------------------------------------------------------------------------------------
// The octets a client gets.

/// The operator's own definition of `code` on Windows.
fn windows_def(code: u16, kind: OptionKind) -> IrOptionDef {
    IrOptionDef {
        code,
        name: "own".to_owned(),
        kind,
        array: false,
        vendor_class: None,
        description: None,
        origin: SourceLocation::default(),
    }
}

/// A code of the operator's own is compared by what each side sends: Windows' text by Windows'
/// definition, Tenko's value as it stands. The word 5 is not the octet 5, and the text `65` is
/// not the octet `A`. The act is the right definition and the value again; for a text also
/// Tenko's bytes with the zero that Windows closes it with.
#[tokio::test]
async fn an_own_option_is_compared_by_its_octets() {
    for (code, windows, text, wrong, kind, right) in [
        (
            225,
            OptionKind::U16,
            "5",
            vec![5],
            OptionKind::U16,
            vec![0, 5],
        ),
        (
            233,
            OptionKind::String,
            "65",
            vec![0x41],
            OptionKind::String,
            b"65".to_vec(),
        ),
        (
            233,
            OptionKind::String,
            "65",
            vec![0x41],
            OptionKind::Binary,
            b"65\0".to_vec(),
        ),
    ] {
        let lab = Lab::new().await;
        lab.push(2, |snapshot| {
            snapshot.dhcp.option_defs.push(windows_def(code, windows));
            snapshot.dhcp.scopes[0].options = vec![option(code, &[text])];
        })
        .await;
        let item = format!("scope:{code}");
        let own = u8::try_from(code).expect("a DHCPv4 code");
        let def = OptionDefId::generate();
        lab.define(def, code, OptionKind::U8).await;
        lab.scope_set(vec![OptionValue::v4(own, wrong)]).await;
        by_hand(lab.check().await, &[&item]);
        lab.scope_set(Vec::new()).await;
        lab.define(def, code, kind).await;
        by_hand(lab.check().await, &[&item]);
        lab.scope_set(vec![OptionValue::v4(own, right)]).await;
        assert_eq!(lab.rows().await, Vec::<(String, DiffAction)>::new());
        lab.check().await.expect("the same octets");
    }
}

/// The values of the catalog's types as Windows writes them: equal ones leave no row and pass,
/// other ones are refused.
#[tokio::test]
async fn a_catalog_option_is_compared_by_its_octets() {
    /// A code, Windows' text, the same octets, other ones.
    type Case = (u8, &'static [&'static str], &'static [u8], &'static [u8]);
    let names = b"\x04corp\x04test\x00";
    let others = b"\x05other\x04test\x00";
    let cases: [Case; 8] = [
        // An hour west of UTC: Windows writes the 32 bits without their sign.
        (
            2,
            &["4294963696"],
            &[0xff, 0xff, 0xf1, 0xf0],
            &[0, 0, 0x0e, 0x10],
        ),
        (
            6,
            &["192.0.2.5", "192.0.2.6"],
            &[192, 0, 2, 5, 192, 0, 2, 6],
            // The same servers in another order.
            &[192, 0, 2, 6, 192, 0, 2, 5],
        ),
        (15, &["corp.example.test"], b"corp.example.test", b"corp"),
        (19, &["0x01"], &[1], &[0]),
        (26, &["1500"], &[0x05, 0xdc], &[0x05, 0x78]),
        (46, &["0x08"], &[8], &[4]),
        (108, &["1800"], &[0, 0, 0x07, 0x08], &[0, 0, 0, 60]),
        // `Corp.Test`, which Windows holds as the octets an operator typed.
        (
            119,
            &[
                "0x04", "0x43", "0x6F", "0x72", "0x70", "0x04", "0x54", "0x65", "0x73", "0x74",
                "0x00",
            ],
            names,
            others,
        ),
    ];
    for (code, text, right, wrong) in cases {
        let lab = Lab::new().await;
        lab.push(2, |snapshot| {
            snapshot.dhcp.scopes[0].options = vec![option(code.into(), text)];
        })
        .await;
        lab.scope_set(vec![OptionValue::v4(code, wrong.to_vec())])
            .await;
        by_hand(lab.check().await, &[&format!("scope:{code}")]);
        lab.scope_set(vec![OptionValue::v4(code, right.to_vec())])
            .await;
        assert_eq!(
            lab.rows().await,
            Vec::<(String, DiffAction)>::new(),
            "{code}"
        );
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("option {code}: {error:?}"));
    }
}

/// Row 5b: a value of a vendor space reaches the clients of its class in option 43, instead of
/// Windows' 43 or where Windows gives none. It is refused as 43 of its level, unless a raw 43
/// at that level or a more specific one wins over it; so Windows' octets there are an act.
#[tokio::test]
async fn a_vendor_value_that_reaches_a_client_is_refused_as_option_43() {
    let lab = Lab::new().await;
    let person = lab.admin.principal.clone();
    let eth0 = lab
        .host_at(person, AssignmentMode::Reserved, (1, None), 10)
        .await;
    let network = lab.shared_network().await;
    lab.put_scope(|scope| scope.shared_network = Some(network))
        .await;
    let space = OptionSpace::new("phones").expect("a vendor space");
    let define = async |id, vendor_class: Option<&str>| {
        let def = OptionDef {
            id,
            space: space.clone(),
            code: 1,
            name: "mode".to_owned(),
            kind: OptionKind::U8,
            array: false,
            vendor_class: vendor_class.map(str::to_owned),
            description: None,
            created: lab.stamp(),
            updated: lab.stamp(),
        };
        lab.write(|batch| {
            batch
                .put_typed(&OPTION_DEFS, &def.id, &def)
                .expect("definition");
        })
        .await;
    };
    let def = OptionDefId::generate();
    define(def, Some("phones")).await;
    let vendor = || OptionValue {
        space: space.clone(),
        code: 1,
        data: HexBytes(vec![2]),
    };
    let raw = || OptionValue::v4(43, vec![1, 1, 2]);
    let push = async |sequence, given: bool| {
        lab.push(sequence, |snapshot| {
            reserving(&[(10, 1)])(snapshot);
            let superscope = loss(losses::SUPERSCOPE, "superscope:Campus");
            snapshot.losses.entries.push(superscope);
            if given {
                let raw = option(43, &["0x01", "0x01", "0x02"]);
                snapshot.dhcp.scopes[0].options.push(raw);
            }
        })
        .await;
        lab.acknowledge(lab.mirror).await;
    };
    let host = OptionOwner::Host(eth0);
    let scope = OptionOwner::Scope(lab.scope);
    let shared = OptionOwner::SharedNetwork(network);
    let server = OptionOwner::Server;
    let levels = [
        (host, "192.0.2.10:43"),
        (scope, "scope:43"),
        (shared, "shared_network:43"),
        (server, "server:43"),
    ];

    push(2, false).await;
    for (owner, item) in levels {
        lab.set(owner, vec![vendor()]).await;
        let detail = by_hand(lab.check().await, &[item]);
        assert!(detail.contains("take that value away"), "{detail}");
        lab.set(owner, Vec::new()).await;
        lab.check().await.expect("taken away");
    }

    push(3, true).await;
    by_hand(lab.check().await, &["scope:43"]);
    for (owner, item) in levels {
        // Windows' octets on the server lose to a vendor value of a more specific level.
        if owner != server {
            lab.set(server, vec![raw()]).await;
        }
        lab.set(owner, vec![vendor()]).await;
        by_hand(lab.check().await, &[item]);
        // At the vendor value's own level Windows' octets win.
        lab.set(owner, vec![vendor(), raw()]).await;
        let result = lab.check().await;
        result.unwrap_or_else(|error| panic!("{item}: {error:?}"));
        lab.set(owner, Vec::new()).await;
        lab.set(server, Vec::new()).await;
    }
    // From the scope they win over a vendor value of the server.
    lab.set(server, vec![vendor()]).await;
    lab.set(scope, vec![raw()]).await;
    lab.check().await.expect("Windows' octets on the scope");

    // A definition that names no class sends nothing.
    push(4, false).await;
    lab.set(server, Vec::new()).await;
    define(def, None).await;
    lab.set(scope, vec![vendor()]).await;
    lab.check().await.expect("no client gets it");
}

/// Row 7: a policy that gives a vendor value gives its clients another option 43 than Windows
/// does, unless it holds Windows' octets beside it.
#[tokio::test]
async fn a_policys_vendor_value_is_refused() {
    let lab = Lab::new().await;
    let space = OptionSpace::new("phones").expect("a vendor space");
    let def = OptionDef {
        id: OptionDefId::generate(),
        space: space.clone(),
        code: 1,
        name: "mode".to_owned(),
        kind: OptionKind::U8,
        array: false,
        vendor_class: Some("phones".to_owned()),
        description: None,
        created: lab.stamp(),
        updated: lab.stamp(),
    };
    lab.write(|batch| {
        batch
            .put_typed(&OPTION_DEFS, &def.id, &def)
            .expect("definition");
    })
    .await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = vec![option(43, &["0x01", "0x01", "0x02"])];
    })
    .await;
    let raw = OptionValue::v4(43, vec![1, 1, 2]);
    lab.scope_set(vec![raw.clone()]).await;
    let id = PolicyId::generate();
    lab.policy(id, Some(lab.scope), true, &PolicyAction::default())
        .await;
    let vendor = OptionValue {
        space,
        code: 1,
        data: HexBytes(vec![2]),
    };
    let policy = OptionOwner::Policy(id);
    lab.set(policy, vec![vendor.clone()]).await;
    by_hand(lab.check().await, &["policy:Printers"]);
    lab.set(policy, vec![vendor, raw]).await;
    lab.check().await.expect("Windows' octets beside it");
}
