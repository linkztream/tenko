//! A DHCP scope switched on while a takeover or revert job of a network it overlaps is open
//! would answer addresses of that network behind the takeover's back, in whatever VRF it
//! lies. The real turn-ons are refused, judged on the written scope's own network: a create
//! that is on, and a change of a stored scope from off to on. A write that leaves the scope
//! off, a change of a scope that is on already, a network beside the job's, and the same
//! turn-ons when no job is open or the job is final, are accepted as today.
//!
//! The job is staged directly: tenko-dhcp cannot run the takeover's start. Documentation
//! addresses (RFC 5737).
//!
//! | Given (an open job on 192.0.2.0/24; another VRF's network) | Write | Expected |
//! |---|---|---|
//! | the /23 around, the /24 equal, the /25 inside; a takeover or a revert job | create the scope on (default and explicit) | 409 `migrate.takeover.running`, `reason` `job`, `scope` = the written network; no scope row; store revision unchanged; the job's network not named |
//! | the same, the scope created off | change it to on | 409 as above; the scope row unchanged |
//! | the same | create it off; change a scope on already (on again, its description) | accepted |
//! | a network beside the job's | create on; off to on | accepted |
//! | no job; the job final | create on; off to on | accepted |
//! | the same, a caller without the DHCP right over every network | create on; off to on | 403 `auth.out_of_scope`, never the 409: the rights refusal comes first and tells nothing of the job; nothing written |

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use tenko_core::{
    CodedError, JobId, MessageKey, ObjectRef, PrefixId, Principal, RequestCtx, Revision,
    SystemComponent, Timestamp, VrfId,
    dhcp::tables::SCOPES,
    ipam::Stamp,
    migrate::{
        codes::TAKEOVER_RUNNING,
        jobs::{REVERT, TAKEOVER},
    },
};
use tenko_dhcp::config::{
    ConfigError, ConfigService,
    scopes::{NewScope, ScopeChange},
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{PrefixInput, VrfInput},
};
use tenko_jobs::{
    Job, JobKind, JobSpec, JobState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_store::{MemStore, ReadConsistency, ReadViewExt as _, Store, WriteBatch};

/// The network of the job.
const OWN: &str = "192.0.2.0/24";
/// A network beside it.
const BESIDE: &str = "198.51.100.0/24";
/// The networks of another VRF that overlap it: around, equal, inside.
const OVERLAPPING: [&str; 3] = ["192.0.2.0/23", OWN, "192.0.2.128/25"];

fn principal() -> Principal {
    Principal::system(SystemComponent::Api)
}

fn cx() -> RequestCtx {
    RequestCtx::new(principal())
}

fn at() -> Timestamp {
    "2026-12-01T12:00:00Z".parse().expect("time")
}

/// The job's network in the default VRF, another VRF with one network at `other`, and the
/// services over one store.
struct World {
    store: Arc<MemStore>,
    config: Arc<ConfigService>,
    own: PrefixId,
    other: PrefixId,
}

fn prefix(id: PrefixId, vrf: Option<VrfId>, cidr: &str) -> PrefixInput {
    PrefixInput {
        id: Some(id),
        vrf,
        cidr: cidr.parse().expect("cidr"),
        role: None,
        status: None,
        vlan: None,
        site: None,
        alarm: None,
        alloc: None,
        dns_reverse: None,
        tags: BTreeSet::new(),
        custom: BTreeMap::new(),
        description: None,
    }
}

fn new_scope(prefix: PrefixId, enabled: Option<bool>) -> NewScope {
    NewScope {
        prefix,
        enabled,
        lease: None,
        authoritative: None,
        server_id: None,
        ddns: None,
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
    }
}

fn on() -> ScopeChange {
    ScopeChange {
        enabled: Some(true),
        ..ScopeChange::default()
    }
}

async fn world(cidr: &str) -> World {
    let store = Arc::new(MemStore::default());
    let writes: Arc<dyn Store> = store.clone();
    let ipam = IpamService::with_direct_jobs(Arc::clone(&writes)).expect("IPAM");
    let config = ConfigService::with_direct_jobs(writes);
    let (own, other, vrf) = (
        PrefixId::generate(),
        PrefixId::generate(),
        VrfId::generate(),
    );
    let first = [IpamCommand::CreatePrefix(prefix(own, None, OWN))];
    (ipam.execute(&first, &cx(), &PlanOptions::default()).await).expect("the job's network");
    let commands = [
        IpamCommand::CreateVrf(VrfInput {
            id: Some(vrf),
            tenant: None,
            name: "b".to_owned(),
            rd: None,
            tags: BTreeSet::new(),
            custom: BTreeMap::new(),
            description: None,
        }),
        IpamCommand::CreatePrefix(prefix(other, Some(vrf), cidr)),
    ];
    (ipam
        .execute(&commands, &cx(), &PlanOptions::default())
        .await)
        .expect("the other network");
    (config
        .create_scope(&cx(), new_scope(own, Some(false)), true)
        .await)
        .expect("the job's scope");
    World {
        store,
        config,
        own,
        other,
    }
}

impl World {
    /// A job of `kind` in `state` on the job's network, as a submission and its transitions
    /// leave it.
    async fn job(&self, kind: &'static str, state: JobState) {
        let job = Job {
            id: JobId::generate(),
            spec: JobSpec {
                kind: JobKind::from_static(kind),
                title: MessageKey::from_static("jobs.test.title"),
                targets: vec![ObjectRef::from(self.own)],
                steps: Vec::new(),
                timeout: Duration::from_secs(3_600),
                group: None,
                group_limit: None,
                idempotency: None,
                node: None,
            },
            state,
            steps: Vec::new(),
            created: Stamp::new(at(), principal()),
            started: None,
            runner: None,
            revision: Revision::ZERO,
            cancel_requested: None,
            error: None,
            finished: None,
        };
        let mut batch = WriteBatch::new(principal(), at());
        batch.put_typed(&JOBS, &job.id, &job).expect("job");
        (batch.put_typed(&BY_STATE, &(job.state, job.id), &())).expect("state");
        for target in &job.spec.targets {
            (batch.put_typed(&BY_TARGET, &(*target, job.id), &())).expect("target");
        }
        self.store.propose(batch).await.expect("the job");
    }

    fn revision(&self) -> Revision {
        self.store.status().revision
    }

    /// The other network's scope row, with its revision.
    async fn scope(&self) -> Option<(bool, Revision)> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let found = view.get_typed(&SCOPES, &self.other).expect("read");
        found.map(|(scope, revision)| (scope.enabled, revision))
    }

    async fn create(&self, enabled: Option<bool>) -> Result<(), ConfigError> {
        let new = new_scope(self.other, enabled);
        self.config.create_scope(&cx(), new, true).await.map(drop)
    }

    async fn update(&self, change: ScopeChange) -> Result<(), ConfigError> {
        let cx = cx();
        let updated = self
            .config
            .update_scope(&cx, self.other, change, None, true);
        updated.await.map(drop)
    }
}

/// 409 `migrate.takeover.running`, `reason` `job`, `scope` = the written network; the job's
/// network is not named unless it is the written one.
#[track_caller]
fn assert_held(result: Result<(), ConfigError>, cidr: &str, what: &str) {
    let error = result.expect_err(what);
    let coded: &CodedError = error.coded();
    assert_eq!(
        (coded.code.as_ref(), coded.status),
        (TAKEOVER_RUNNING, 409),
        "{what}: {coded:?}"
    );
    assert_eq!(
        coded.params.get("reason").map(String::as_str),
        Some("job"),
        "{what}"
    );
    assert_eq!(
        coded.params.get("scope").map(String::as_str),
        Some(cidr),
        "{what}"
    );
    if cidr != OWN {
        let told = coded.params.values().chain(std::iter::once(&coded.detail));
        for text in told {
            assert!(
                !text.contains(OWN),
                "{what}: the job's network told: {text}"
            );
        }
    }
}

#[track_caller]
fn assert_accepted(result: Result<(), ConfigError>, what: &str) {
    if let Err(error) = result {
        panic!("{what} refused: {error:?}");
    }
}

#[tokio::test]
async fn a_scope_created_on_over_an_open_job_s_network_is_refused() {
    for cidr in OVERLAPPING {
        for kind in [TAKEOVER, REVERT] {
            for enabled in [None, Some(true)] {
                let world = world(cidr).await;
                world.job(kind, JobState::Waiting).await;
                let before = world.revision();
                let what = format!("{cidr} {kind} {enabled:?}");
                assert_held(world.create(enabled).await, cidr, &what);
                assert_eq!(world.scope().await, None, "{what}: no scope");
                assert_eq!(world.revision(), before, "{what}: nothing written");
            }
        }
    }
}

#[tokio::test]
async fn a_scope_switched_from_off_to_on_over_an_open_job_s_network_is_refused() {
    for cidr in OVERLAPPING {
        let world = world(cidr).await;
        world.job(TAKEOVER, JobState::Waiting).await;
        assert_accepted(world.create(Some(false)).await, "create off");
        let (before, revision) = (world.scope().await, world.revision());
        assert_held(world.update(on()).await, cidr, cidr);
        assert_eq!(world.scope().await, before, "{cidr}: the scope unchanged");
        assert_eq!(world.revision(), revision, "{cidr}: nothing written");
    }
}

#[tokio::test]
async fn writes_that_turn_no_scope_on_pass_over_an_open_job_s_network() {
    for cidr in OVERLAPPING {
        let off = world(cidr).await;
        off.job(TAKEOVER, JobState::Waiting).await;
        assert_accepted(off.create(Some(false)).await, &format!("{cidr}: off"));

        let world = world_on(cidr).await;
        world.job(TAKEOVER, JobState::Waiting).await;
        assert_accepted(world.update(on()).await, &format!("{cidr}: on again"));
        let text = ScopeChange {
            description: Some("edited".to_owned()),
            ..ScopeChange::default()
        };
        assert_accepted(world.update(text).await, &format!("{cidr}: description"));
        assert_eq!(world.scope().await.map(|(on, _)| on), Some(true));
    }
}

/// The other network's scope created on before any job.
async fn world_on(cidr: &str) -> World {
    let world = world(cidr).await;
    assert_accepted(world.create(Some(true)).await, "setup: on");
    world
}

#[tokio::test]
async fn turn_ons_pass_beside_the_job_s_network_without_a_job_or_after_it() {
    let mut cases: Vec<(&'static str, Option<JobState>)> = vec![(BESIDE, Some(JobState::Waiting))];
    for cidr in OVERLAPPING {
        cases.push((cidr, None));
        cases.push((cidr, Some(JobState::Succeeded)));
        cases.push((cidr, Some(JobState::RolledBack)));
    }
    for (cidr, job) in cases {
        let what = format!("{cidr} {job:?}");
        let created = world(cidr).await;
        if let Some(state) = job {
            created.job(TAKEOVER, state).await;
        }
        assert_accepted(created.create(None).await, &format!("{what}: create on"));

        let switched = world(cidr).await;
        if let Some(state) = job {
            switched.job(TAKEOVER, state).await;
        }
        assert_accepted(switched.create(Some(false)).await, &format!("{what}: off"));
        assert_accepted(switched.update(on()).await, &format!("{what}: off to on"));
        let now = switched.scope().await.map(|(on, _)| on);
        assert_eq!(now, Some(true), "{what}");
    }
}

/// A caller without the DHCP right over every network is refused for the switch-on itself
/// (403 `auth.out_of_scope`) before the job is looked at, so the answer does not tell it
/// whether a job is open on the network.
#[tokio::test]
async fn a_limited_caller_learns_nothing_of_the_job_from_a_switch_on() {
    for cidr in OVERLAPPING {
        for job in [None, Some(JobState::Waiting)] {
            let what = format!("{cidr} {job:?}");
            let world = world(cidr).await;
            if let Some(state) = job {
                world.job(TAKEOVER, state).await;
            }
            let before = world.revision();
            let new = new_scope(world.other, None);
            let created = world.config.create_scope_with(&cx(), new, &[], false).await;
            assert_out_of_scope(created.map(drop), &format!("{what}: create on"));
            assert_eq!(world.revision(), before, "{what}: nothing written");

            assert_accepted(world.create(Some(false)).await, &format!("{what}: off"));
            let (scope, before) = (world.scope().await, world.revision());
            let cx = cx();
            let updated = world
                .config
                .update_scope(&cx, world.other, on(), None, false);
            assert_out_of_scope(updated.await.map(drop), &format!("{what}: off to on"));
            assert_eq!(world.scope().await, scope, "{what}: the scope unchanged");
            assert_eq!(world.revision(), before, "{what}: nothing written");
        }
    }
}

#[track_caller]
fn assert_out_of_scope(result: Result<(), ConfigError>, what: &str) {
    let error = result.expect_err(what);
    let coded: &CodedError = error.coded();
    assert_eq!(
        (coded.code.as_ref(), coded.status),
        ("auth.out_of_scope", 403),
        "{what}: {coded:?}"
    );
}
