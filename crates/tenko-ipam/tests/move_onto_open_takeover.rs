//! A network whose DHCP scope is on, moved or resized in any VRF so that it overlaps a network
//! with an open takeover or revert job, would answer addresses of that network behind the
//! takeover's back: the move is refused, judged at the new network. The same move with the
//! scope off, onto a network beside the job's, or when no job is open or the job is final,
//! is accepted as today.
//!
//! The scope rows and the job are written directly: tenko-ipam cannot run the DHCP
//! configuration service or the takeover's start. Documentation addresses (RFC 5737).
//!
//! | Given (an open job on 192.0.2.0/24; another VRF's network, its scope on) | Write | Expected |
//! |---|---|---|
//! | 198.51.100.0/24 moved to 192.0.2.0/24; 198.51.100.128/25 moved to 192.0.2.128/25; 192.0.3.0/24 resized to 192.0.2.0/23; a takeover or a revert job | update the prefix | 409 `migrate.takeover.running`, `reason` `job`, `scope` = the new network; the prefix unchanged; store revision unchanged; the job's network not named |
//! | the same with the scope off; no job; the job final | the same | accepted |
//! | 198.51.100.0/24 moved to 203.0.113.0/24, beside the job's | update the prefix | accepted |

mod common;

use std::{sync::Arc, time::Duration};

use ipnet::IpNet;
use tenko_core::{
    JobId, MessageKey, ObjectRef, PrefixId, Principal, RequestCtx, Revision, SystemComponent,
    Timestamp,
    dhcp::{DdnsPolicy, Scope, tables::SCOPES},
    ipam::Stamp,
    migrate::{
        codes::TAKEOVER_RUNNING,
        jobs::{REVERT, TAKEOVER},
    },
};
use tenko_ipam::{
    IpamCommand, IpamError, IpamService, PlanOptions,
    command::{PrefixInput, PrefixPatch, UpdatePrefix},
    tables::PREFIXES,
};
use tenko_jobs::{
    Job, JobKind, JobSpec, JobState,
    tables::{BY_STATE, BY_TARGET, JOBS},
};
use tenko_store::{MemStore, ReadConsistency, ReadViewExt as _, Store, WriteBatch};

/// The network of the job.
const OWN: &str = "192.0.2.0/24";
/// Moves and resizes onto it: around, equal, inside.
const ONTO: [(&str, &str); 3] = [
    ("192.0.3.0/24", "192.0.2.0/23"),
    ("198.51.100.0/24", OWN),
    ("198.51.100.128/25", "192.0.2.128/25"),
];
/// A move beside it.
const BESIDE: (&str, &str) = ("198.51.100.0/24", "203.0.113.0/24");

fn principal() -> Principal {
    Principal::system(SystemComponent::Api)
}

fn cx() -> RequestCtx {
    RequestCtx::new(principal())
}

fn at() -> Timestamp {
    "2026-12-01T12:00:00Z".parse().expect("time")
}

/// The job's network in the default VRF, another VRF with one network at `from` and its
/// scope (`on` or off).
struct World {
    store: Arc<MemStore>,
    ipam: Arc<IpamService>,
    own: PrefixId,
    other: PrefixId,
}

fn scope(prefix: PrefixId, enabled: bool) -> Scope {
    let stamp = Stamp::new(at(), principal());
    Scope {
        prefix,
        enabled,
        lease: None,
        authoritative: Some(false),
        server_id: None,
        ddns: DdnsPolicy::default(),
        shared_network: None,
        restricted: false,
        classes: Vec::new(),
        description: None,
        v6: None,
        created: stamp.clone(),
        updated: stamp,
    }
}

async fn world(from: &str, on: bool) -> World {
    let store = Arc::new(MemStore::default());
    let ipam = IpamService::with_direct_jobs(store.clone() as Arc<dyn Store>).expect("IPAM");
    let vrf = common::vrf("b");
    let b = vrf.id.expect("an id");
    let (own, other) = (PrefixId::generate(), PrefixId::generate());
    let commands = vec![
        IpamCommand::CreatePrefix(PrefixInput {
            id: Some(own),
            ..common::prefix(None, OWN)
        }),
        IpamCommand::CreateVrf(vrf),
        IpamCommand::CreatePrefix(PrefixInput {
            id: Some(other),
            ..common::prefix(Some(b), from)
        }),
    ];
    common::run(&ipam, commands).await;
    let mut batch = WriteBatch::new(principal(), at());
    for (prefix, enabled) in [(own, false), (other, on)] {
        (batch.put_typed(&SCOPES, &prefix, &scope(prefix, enabled))).expect("scope");
    }
    store.propose(batch).await.expect("the scopes");
    World {
        store,
        ipam,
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

    async fn cidr(&self) -> IpNet {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let (prefix, _) = (view.get_typed(&PREFIXES, &self.other))
            .expect("read")
            .expect("the prefix");
        prefix.cidr
    }

    async fn move_to(&self, to: &str) -> Result<(), IpamError> {
        let update = UpdatePrefix {
            id: self.other,
            expected: None,
            patch: PrefixPatch {
                cidr: Some(to.parse().expect("cidr")),
                ..PrefixPatch::default()
            },
        };
        let commands = [IpamCommand::UpdatePrefix(update)];
        let (cx, options) = (cx(), PlanOptions::default());
        self.ipam.execute(&commands, &cx, &options).await.map(drop)
    }
}

#[tokio::test]
async fn a_network_with_its_scope_on_moved_onto_an_open_job_s_network_is_refused() {
    for (from, to) in ONTO {
        for kind in [TAKEOVER, REVERT] {
            let what = format!("{from} to {to}, {kind}");
            let world = world(from, true).await;
            world.job(kind, JobState::Waiting).await;
            let before = world.revision();
            let error = world.move_to(to).await.expect_err(&what);
            let coded = error.coded();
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
                Some(to),
                "{what}"
            );
            if to != OWN {
                let told = coded.params.values().chain(std::iter::once(&coded.detail));
                for text in told {
                    assert!(
                        !text.contains(OWN),
                        "{what}: the job's network told: {text}"
                    );
                }
            }
            assert_eq!(world.revision(), before, "{what}: nothing written");
            assert_eq!(world.cidr().await.to_string(), from, "{what}: not moved");
        }
    }
}

#[tokio::test]
async fn a_move_that_turns_no_scope_on_over_an_open_job_s_network_is_accepted() {
    let mut cases: Vec<((&str, &str), bool, Option<JobState>)> =
        vec![(BESIDE, true, Some(JobState::Waiting))];
    for onto in ONTO {
        cases.push((onto, false, Some(JobState::Waiting)));
        cases.push((onto, true, None));
        cases.push((onto, true, Some(JobState::Succeeded)));
    }
    for ((from, to), on, job) in cases {
        let what = format!("{from} to {to}, scope on: {on}, job {job:?}");
        let world = world(from, on).await;
        if let Some(state) = job {
            world.job(TAKEOVER, state).await;
        }
        if let Err(error) = world.move_to(to).await {
            panic!("{what}: {error:?}");
        }
        assert_eq!(world.cidr().await.to_string(), to, "{what}: moved");
    }
}
