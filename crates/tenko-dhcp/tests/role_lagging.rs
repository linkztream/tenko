//! The warning `dhcp.role.lagging` (WP14.2 T4d-a) forgets a scope that left the store: the
//! lease fence keeps one entry per scope, and a scope deleted leaves the list of scopes the
//! fence warned about. Documentation addresses (RFC 5737) only.

mod lease_support;

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use lease_support::{NODE, addr, change, decided_on, from_now, scope_rows};
use tenko_core::{
    PrefixId, Principal, SystemComponent, Timestamp, VrfId,
    dhcp::{BindingState, LeaseEventKind, tables},
    testing::wait_until_async,
};
use tenko_dhcp::{
    lease::CommitSettings,
    role::{DhcpNode as _, Role, RoleSettings},
    server::ServerConfig,
    store::{LeaseStore as _, Ticket},
    v6::server::Server6Config,
};
use tenko_store::{MemStore, Store, WriteBatch};

static SKEW: AtomicU64 = AtomicU64::new(0);

fn clock() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now) + Duration::from_secs(SKEW.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_scope_leaves_the_scopes_of_the_lagging_warning() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let (vrf, s) = (VrfId::generate(), PrefixId::generate());
    let old = scope_rows(store.as_ref(), &[s]).await;
    scope_rows(store.as_ref(), &[s]).await;
    let role = Role::start(
        Arc::clone(&store),
        NODE,
        RoleSettings {
            server: ServerConfig::default(),
            commit: CommitSettings {
                now: clock,
                ..CommitSettings::default()
            },
            probe: false,
            probe_expected: false,
            server6: Server6Config::default(),
        },
    )
    .await
    .expect("the role");
    let node = role.node();

    // Changes decided on the old row, 5 s apart: the fence warns about s.
    let lease_store = node.lease_store();
    for (k, secs) in [(1u8, 0u64), (2, 5)] {
        SKEW.store(secs, Ordering::SeqCst);
        let granted = change(
            LeaseEventKind::Granted,
            vrf,
            s,
            addr(100 + k),
            u32::from(k),
            BindingState::Active,
            Timestamp::now(),
            from_now(3_600),
        );
        lease_store
            .submit(&decided_on(granted, old), Ticket(u64::from(k)))
            .expect("taken");
        wait_until_async("the fence refuses the change", async || {
            lease_store.stats().fenced == u64::from(k)
        })
        .await;
    }
    let lagging = node.status().lagging.expect("the fence's warning");
    assert_eq!(lagging.scopes, vec![s]);

    // The scope is deleted: the warning names it no more, well inside its 600 s.
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
    batch.delete_typed(&tables::SCOPES, &s);
    store.propose(batch).await.expect("the delete");
    wait_until_async("the deleted scope leaves the warning", async || {
        node.status().lagging.is_none()
    })
    .await;
    role.stop().await;
}
