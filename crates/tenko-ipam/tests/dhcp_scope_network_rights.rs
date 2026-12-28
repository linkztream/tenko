//! Resizing the network of a DHCP scope moves the scope to other clients, so it needs the
//! DHCP right over all networks: the plan check refuses a principal whose rights are
//! limited to some prefixes with `auth.out_of_scope` on the prefix, and the queue drain
//! refuses the same change with the author's rights when it settles, with or without the
//! anchors index. A network without a scope, an edit that keeps the network, and a write
//! that puts the scope's row back unchanged stay open to the limited principal.

mod common;

use std::sync::{Arc, Mutex, PoisonError};

use common::*;
use serde_json::json;
use tenko_core::{
    Action, AuthStrength, Authorizer, Denied, DenyReason, NodeId, ObjectKind, ObjectRef, PrefixId,
    Principal, RequestCtx, Revision, ScopeFilter, ScopeRule, SessionId, SystemComponent, Timestamp,
    UserId,
    dhcp::{DdnsPolicy, Lease, LeaseTimes, Scope, tables as dhcp_tables},
    ipam::{AssignmentMode, Prefix, RangeRole, Stamp},
    testing::TempDir,
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{PrefixPatch, UpdatePrefix},
    queue::{
        self, ChangeState, Drainer, Fingerprint, LocalQueue, QueueItem, QueuedRequest,
        SummaryAction,
    },
    scope::ScopeIndex,
};
use tenko_store::{
    KeyRange, MemStore, ReadConsistency, ReadView, ReadViewExt as _, Store, WriteBatch, tables,
};
use uuid::Uuid;

const NODE: NodeId = NodeId(1);

/// What people may do now; system principals reach everything.
#[derive(Debug, Clone)]
enum Rights {
    Everywhere,
    Only(Vec<ScopeRule>),
}

/// An authorizer whose answer for people changes during a test, as the authorizer of
/// `tenko-auth` does when a grant changes. Its scope is the same for every action and kind;
/// a limited principal holds its own prefixes, so every single-object check passes.
struct Switch(Mutex<Rights>);

impl Switch {
    fn new(rights: Rights) -> Arc<Self> {
        Arc::new(Self(Mutex::new(rights)))
    }

    fn set(&self, rights: Rights) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = rights;
    }
}

impl Authorizer for Switch {
    fn check(&self, _: &Principal, _: Action, _: &ObjectRef) -> Result<(), Denied> {
        Ok(())
    }

    fn scope(&self, principal: &Principal, _: Action, _: ObjectKind) -> ScopeFilter {
        if matches!(principal, Principal::System { .. }) {
            return ScopeFilter::All;
        }
        match &*self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            Rights::Everywhere => ScopeFilter::All,
            Rights::Only(rules) => ScopeFilter::Only(rules.clone()),
        }
    }
}

/// 192.0.2.0/24 with a scope and 198.51.100.0/24 without one; the author holds both.
struct World {
    store: Arc<dyn Store>,
    service: Arc<IpamService>,
    index: Arc<ScopeIndex>,
    queue: Arc<LocalQueue>,
    _dir: TempDir,
    with_scope: PrefixId,
    without_scope: PrefixId,
    author: Principal,
}

impl World {
    async fn new(enabled: bool) -> Self {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let index = Arc::new(ScopeIndex::new());
        store
            .register_index(Arc::clone(&index) as _)
            .expect("register the anchors index");
        let service = IpamService::with_direct_jobs(Arc::clone(&store)).expect("service");
        let first = prefix(None, "192.0.2.0/24");
        let second = prefix(None, "198.51.100.0/24");
        let with_scope = first.id.expect("id");
        let without_scope = second.id.expect("id");
        run(
            &service,
            vec![
                IpamCommand::CreatePrefix(first),
                IpamCommand::CreatePrefix(second),
            ],
        )
        .await;
        let dir = TempDir::new("queue");
        let queue = Arc::new(LocalQueue::open(dir.path().join("queue"), NODE).expect("queue"));
        let world = Self {
            store,
            service,
            index,
            queue,
            _dir: dir,
            with_scope,
            without_scope,
            author: Principal::User {
                id: UserId::generate(),
                session: SessionId::generate(),
                strength: AuthStrength::Password,
                delegation: None,
            },
        };
        world.scope(with_scope, enabled).await;
        world
    }

    /// Writes the scope row of `prefix`, as the DHCP configuration does.
    async fn scope(&self, prefix: PrefixId, enabled: bool) {
        let now = Timestamp::now();
        let stamp = Stamp::new(now, Principal::system(SystemComponent::Dhcp));
        let scope = Scope {
            v6: None,
            prefix,
            enabled,
            lease: Some(LeaseTimes::fixed(7_200)),
            authoritative: None,
            server_id: None,
            ddns: DdnsPolicy::default(),
            shared_network: None,
            restricted: false,
            classes: Vec::new(),
            description: None,
            created: stamp.clone(),
            updated: stamp,
        };
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
        batch
            .put_typed(&dhcp_tables::SCOPES, &prefix, &scope)
            .expect("scope");
        self.store.propose(batch).await.expect("commit");
    }

    fn limited(&self) -> Rights {
        Rights::Only(vec![
            ScopeRule::Prefix {
                id: self.with_scope,
                subtree: true,
            },
            ScopeRule::Prefix {
                id: self.without_scope,
                subtree: true,
            },
        ])
    }

    async fn plan(&self, commands: &[IpamCommand]) -> tenko_ipam::IpamPlan {
        self.service
            .preview(
                commands,
                &RequestCtx::new(self.author.clone()),
                &PlanOptions::default(),
                None,
            )
            .await
            .expect("plan")
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.store
            .read(ReadConsistency::Linearizable)
            .await
            .expect("view")
    }

    async fn cidr(&self, id: PrefixId) -> String {
        let prefix: Prefix = fetch(&self.service, id).await;
        prefix.cidr.to_string()
    }

    async fn scope_revision(&self) -> Option<Revision> {
        self.view()
            .await
            .get_typed(&dhcp_tables::SCOPES, &self.with_scope)
            .expect("read")
            .map(|(_, revision): (Scope, Revision)| revision)
    }

    /// The audit actions that name the prefix with the scope.
    async fn audit_of_prefix(&self) -> Vec<String> {
        let object = ObjectRef::from(self.with_scope);
        self.view()
            .await
            .scan_typed(&tables::AUDIT, KeyRange::all(), usize::MAX, false)
            .expect("audit")
            .into_iter()
            .filter(|(_, record, _)| record.draft.objects.contains(&object))
            .map(|(_, record, _)| record.draft.action.as_str().to_owned())
            .collect()
    }

    /// A queued change built the way the API builds it: planned as the author.
    async fn item(&self, commands: Vec<IpamCommand>) -> QueueItem {
        let options = PlanOptions::default();
        let plan = self.plan(&commands).await;
        let view = plan.view();
        let queued_at = Timestamp::now();
        QueueItem {
            id: Uuid::now_v7(),
            queued_at,
            queued_on: NODE,
            expires_at: queued_at.checked_add(queue::EXPIRY).expect("expiry"),
            principal: self.author.clone(),
            request: QueuedRequest {
                method: "PATCH".to_owned(),
                path: format!("/prefixes/{}", self.with_scope),
                query: None,
                body: None,
                if_match: None,
            },
            commands,
            options,
            base: plan.base,
            summary: queue::summarize(SummaryAction::Update, &view).expect("summary"),
            fingerprint: Fingerprint::of_plan(&plan),
            plan: view,
            applying: false,
        }
    }

    fn drainer(&self, authorizer: &Arc<Switch>, with_index: bool) -> Drainer {
        Drainer::new(
            Arc::clone(&self.service),
            Some(Arc::clone(authorizer) as Arc<dyn Authorizer>),
            with_index.then(|| Arc::clone(&self.index)),
            Arc::clone(&self.queue),
        )
    }
}

fn resize(id: PrefixId, cidr: &str) -> IpamCommand {
    IpamCommand::UpdatePrefix(UpdatePrefix {
        id,
        expected: None,
        patch: PrefixPatch {
            cidr: Some(net(cidr)),
            ..PrefixPatch::default()
        },
    })
}

// ----- the plan check ----------------------------------------------------------------------

#[tokio::test]
async fn a_limited_resize_of_a_network_with_a_scope_is_refused_on_the_prefix_enabled_or_not() {
    for enabled in [true, false] {
        let world = World::new(enabled).await;
        let auth = Switch::new(world.limited());
        let plan = world
            .plan(&[resize(world.with_scope, "192.0.2.0/25")])
            .await;
        let refused = world
            .index
            .check_plan(auth.as_ref(), &world.author, &plan)
            .expect_err("a limited resize of a network with a scope");
        assert_eq!(refused.reason, DenyReason::OutOfScope, "enabled {enabled}");
        assert_eq!(refused.action, Action::Update, "enabled {enabled}");
        assert_eq!(
            refused.object,
            ObjectRef::from(world.with_scope),
            "enabled {enabled}"
        );
    }
}

#[tokio::test]
async fn a_resize_of_a_network_with_a_scope_passes_for_a_principal_everywhere() {
    let world = World::new(true).await;
    let auth = Switch::new(Rights::Everywhere);
    let plan = world
        .plan(&[resize(world.with_scope, "192.0.2.0/25")])
        .await;
    world
        .index
        .check_plan(auth.as_ref(), &world.author, &plan)
        .expect("everywhere");
}

#[tokio::test]
async fn a_limited_resize_of_a_network_without_a_scope_passes() {
    let world = World::new(true).await;
    let auth = Switch::new(world.limited());
    let plan = world
        .plan(&[resize(world.without_scope, "198.51.100.0/25")])
        .await;
    world
        .index
        .check_plan(auth.as_ref(), &world.author, &plan)
        .expect("no scope on the network");
}

#[tokio::test]
async fn a_limited_edit_that_keeps_the_network_of_a_scope_passes() {
    let world = World::new(true).await;
    let auth = Switch::new(world.limited());
    let plan = world
        .plan(&[IpamCommand::UpdatePrefix(UpdatePrefix {
            id: world.with_scope,
            expected: None,
            patch: PrefixPatch {
                description: Some(Some("office".to_owned())),
                ..PrefixPatch::default()
            },
        })])
        .await;
    world
        .index
        .check_plan(auth.as_ref(), &world.author, &plan)
        .expect("the network stays");
}

/// A fixed address taken in the pool or over an old lease row, a pool that loses addresses and
/// the end of a reservation write the scope's row again with the same content (issue 205). The
/// network stays, so the rights over the prefix are enough: in the dry run, the write and the
/// queue.
#[tokio::test]
async fn a_limited_write_that_puts_the_scope_row_back_unchanged_is_saved() {
    let world = World::new(true).await;
    let auth = Switch::new(world.limited());
    let pool = range(
        world.with_scope,
        "192.0.2.100",
        "192.0.2.199",
        RangeRole::DhcpPool,
    );
    let applied = run(&world.service, vec![IpamCommand::CreateRange(pool)]).await;
    let pool = applied.results[0].id;
    let vrf = fetch::<Prefix>(&world.service, world.with_scope).await.vrf;
    let now = Timestamp::now();
    let lease: Lease = serde_json::from_value(json!({
        "addr": "192.0.2.20", "vrf": vrf, "scope": world.with_scope, "state": "released",
        "client": { "htype": 1, "chaddr": "00005e005309" }, "cltt": now, "ends": now, "node": 1
    }))
    .expect("a lease");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dhcp), now);
    (batch.put_typed(&dhcp_tables::LEASES, &(vrf, lease.addr), &lease)).expect("a row");
    world.store.propose(batch).await.expect("commit");
    let mac = Some("00:00:5e:00:53:01");
    let (reserved, interface) = host("printer01", AssignmentMode::Reserved, mac);
    let mut at = address(None, "192.0.2.50");
    at.interface = Some(interface);
    let setup = vec![
        IpamCommand::CreateHost(reserved),
        IpamCommand::CreateAddress(at),
    ];
    let reservation = run(&world.service, setup).await.results[1].id;

    let take = |ip: &str| IpamCommand::CreateAddress(address(None, ip));
    let smaller =
        json!({ "op": "update_range", "args": { "id": pool, "patch": { "last": "192.0.2.180" } } });
    let gone = json!({ "op": "delete", "args": { "object": applied.results[0] } });
    // The host keeps its address: one without any lies outside the limited rights.
    let ended = json!({ "op": "update_address", "args": { "id": reservation, "patch": { "status": "deprecated" } } });
    let cx = RequestCtx::new(world.author.clone());
    let options = PlanOptions::default();
    for (what, commands) in [
        ("an address in the pool", vec![take("192.0.2.150")]),
        ("an address over a released row", vec![take("192.0.2.20")]),
        (
            "an address in the pool beside a resize of the other network",
            vec![
                take("192.0.2.151"),
                resize(world.without_scope, "198.51.100.0/25"),
            ],
        ),
        (
            "a smaller pool",
            vec![serde_json::from_value(smaller).expect("a command")],
        ),
        (
            "no pool",
            vec![serde_json::from_value(gone).expect("a command")],
        ),
        (
            "the end of a reservation outside every pool",
            vec![serde_json::from_value(ended).expect("a command")],
        ),
    ] {
        let (auth, ipam) = (auth.as_ref(), world.service.as_ref());
        let before = world.scope_revision().await;
        (world
            .index
            .preview_checked(ipam, auth, &commands, &cx, &options))
        .await
        .unwrap_or_else(|error| panic!("{what}, dry run: {error:?}"));
        assert_eq!(world.scope_revision().await, before, "{what}, dry run");
        (world
            .index
            .execute_checked(ipam, auth, &commands, &cx, &options))
        .await
        .unwrap_or_else(|error| panic!("{what}: {error:?}"));
        assert_ne!(world.scope_revision().await, before, "{what}");
    }

    let pool = range(
        world.with_scope,
        "192.0.2.100",
        "192.0.2.199",
        RangeRole::DhcpPool,
    );
    run(&world.service, vec![IpamCommand::CreateRange(pool)]).await;
    for (with_index, ip) in [(false, "192.0.2.152"), (true, "192.0.2.153")] {
        let item = world.item(vec![take(ip)]).await;
        world.queue.add(&item).expect("queue");
        let before = world.scope_revision().await;
        let report = (world.drainer(&auth, with_index).drain().await).expect("drain");
        assert_eq!(report.applied, vec![item.id], "index {with_index}");
        assert_ne!(world.scope_revision().await, before, "index {with_index}");
    }
}

// ----- the queue drain ---------------------------------------------------------------------

/// Drains one queued resize of the network with a scope and expects the author's current
/// rights to refuse it: a conflict `auth.out_of_scope`, nothing written.
async fn drain_refuses(world: &World, authorizer: &Arc<Switch>, with_index: bool) {
    let item = world
        .item(vec![resize(world.with_scope, "192.0.2.0/25")])
        .await;
    world.queue.add(&item).expect("queue");
    let scope_before = world.scope_revision().await;
    let audit_before = world.audit_of_prefix().await;
    let report = world
        .drainer(authorizer, with_index)
        .drain()
        .await
        .expect("drain");
    assert_eq!(report.applied, Vec::<Uuid>::new(), "index {with_index}");
    assert_eq!(report.conflicts, vec![item.id], "index {with_index}");
    let (record, _) = queue::record::get(world.view().await.as_ref(), item.id)
        .expect("read")
        .expect("the record");
    assert_eq!(record.state, ChangeState::Conflict, "index {with_index}");
    assert_eq!(
        record
            .conflict
            .as_ref()
            .map(|conflict| conflict.code.as_str()),
        Some("auth.out_of_scope"),
        "index {with_index}"
    );
    assert_eq!(world.cidr(world.with_scope).await, "192.0.2.0/24");
    assert_eq!(world.scope_revision().await, scope_before);
    assert_eq!(world.audit_of_prefix().await, audit_before);
}

#[tokio::test]
async fn a_drain_without_the_anchors_index_refuses_a_limited_authors_resize_of_a_scoped_network() {
    let world = World::new(true).await;
    let auth = Switch::new(world.limited());
    drain_refuses(&world, &auth, false).await;
}

#[tokio::test]
async fn a_drain_with_the_anchors_index_refuses_a_limited_authors_resize_of_a_scoped_network() {
    let world = World::new(false).await;
    let auth = Switch::new(world.limited());
    drain_refuses(&world, &auth, true).await;
}

#[tokio::test]
async fn a_drain_checks_the_authors_rights_when_it_settles_not_when_it_queued() {
    for with_index in [false, true] {
        let world = World::new(true).await;
        let auth = Switch::new(Rights::Everywhere);
        // Queued while the author reached everything ...
        let item = world
            .item(vec![resize(world.with_scope, "192.0.2.0/25")])
            .await;
        world
            .index
            .check_plan(
                auth.as_ref(),
                &world.author,
                &world.plan(&item.commands).await,
            )
            .expect("everywhere at queue time");
        world.queue.add(&item).expect("queue");
        // ... and limited when the controller drains it.
        auth.set(world.limited());
        let report = world
            .drainer(&auth, with_index)
            .drain()
            .await
            .expect("drain");
        assert_eq!(report.conflicts, vec![item.id], "index {with_index}");
        assert_eq!(world.cidr(world.with_scope).await, "192.0.2.0/24");
    }
}

#[tokio::test]
async fn a_drain_applies_the_resize_of_an_author_everywhere() {
    for with_index in [false, true] {
        let world = World::new(true).await;
        let auth = Switch::new(Rights::Everywhere);
        let item = world
            .item(vec![resize(world.with_scope, "192.0.2.0/25")])
            .await;
        world.queue.add(&item).expect("queue");
        let report = world
            .drainer(&auth, with_index)
            .drain()
            .await
            .expect("drain");
        assert_eq!(report.applied, vec![item.id], "index {with_index}");
        assert_eq!(world.cidr(world.with_scope).await, "192.0.2.0/25");
    }
}
