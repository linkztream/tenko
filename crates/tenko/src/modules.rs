//! The module switch of `tenko serve` (OPS-25): which product modules this installation
//! runs.
//!
//! The set is decided once, at start, in this order:
//!
//! 1. `modules` in `tenko.toml` (or `TENKO_MODULES`), when set: it pins the set;
//! 2. else the installation's choice, stored by `PUT /system/modules` (the first-run
//!    wizard asks what the installation is for) in the table `sys.modules`;
//! 3. else every module.
//!
//! A disabled module registers no routes (`tenko_api::routes::router_for`), shows no UI
//! area (the UI reads `modules` from `GET /system/status`), registers no job steps, starts
//! no background task and builds nothing in memory. A changed choice applies at the next
//! start: a server under a service manager restarts itself at once
//! ([`crate::upgrade::restart`]); otherwise `/system/status` says a restart is required.
//!
//! The steps of a DHCP takeover need both the DHCP and the DNS module: a set without either
//! is refused while a takeover or revert job is open, and a server that starts without them
//! while one is open says so in its log ([`open_takeovers`]).

#![allow(
    clippy::result_large_err,
    reason = "the errors are the CodedError of the API, handed on to problem details as they are"
)]

use std::{sync::Arc, time::Duration};

use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tenko_api::{routes::system::modules::ModuleService, state::AppState};
use tenko_core::{
    CodedError, JobId, ObjectKind, ObjectRef, RequestCtx, Timestamp,
    audit::{AuditAction, AuditDetails, AuditDraft, FieldChange},
    migrate::{codes::TAKEOVER_RUNNING, jobs::HOLDING},
    table::TableDef,
};
use tenko_jobs::{JobKind, query::open_jobs};
use tenko_migrate::takeover::start::START_LOCK;
use tenko_store::{ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, WriteBatch};

pub use tenko_api::modules::{Module, ModuleRestart, ModuleSet, ModuleSettings};

use crate::upgrade::restart::{self, Restart};

/// The installation's choice of modules, under the key `()`.
pub const TABLE: TableDef<(), StoredModules> = TableDef::new("sys.modules");

/// The status warning while a module change waits for a restart.
pub const RESTART_NOTICE: &str = "sys.modules.restart_required";

/// How long a scheduled restart waits, so that the answer of the request reaches the client.
const RESTART_DELAY: Duration = Duration::from_secs(2);

/// The stored choice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredModules {
    /// The modules.
    pub modules: ModuleSet,
    /// When they were chosen.
    pub changed_at: Timestamp,
}

/// The module set of a start: the pinned one, else the stored one, else every module.
pub fn effective(pinned: Option<ModuleSet>, stored: Option<ModuleSet>) -> ModuleSet {
    pinned.or(stored).unwrap_or(ModuleSet::ALL)
}

/// Reads the installation's choice.
///
/// # Errors
///
/// The store's error.
pub async fn stored(store: &dyn Store) -> Result<Option<ModuleSet>, StoreError> {
    let view = store.read(ReadConsistency::Local).await?;
    Ok(view
        .get_typed(&TABLE, &())?
        .map(|(stored, _)| stored.modules))
}

/// One line for the start log.
pub fn describe(running: ModuleSet, pinned: Option<ModuleSet>) -> String {
    let source = if pinned.is_some() {
        "set in tenko.toml"
    } else {
        "the installation's choice"
    };
    format!("modules {running} ({source})")
}

/// The open takeover, revert and restore jobs, whose steps need the DHCP and the DNS module.
///
/// # Errors
///
/// The store's error.
pub async fn open_takeovers(
    store: &dyn Store,
    consistency: ReadConsistency,
) -> Result<Vec<JobId>, StoreError> {
    let view = store.read(consistency).await?;
    let kinds = HOLDING.map(JobKind::from_static);
    let open = open_jobs(view.as_ref(), &kinds)?;
    Ok(open.into_iter().map(|job| job.id).collect())
}

/// Refuses a takeover start while the installation's stored choice, under `pinned`, lacks the
/// DHCP or the DNS module: the node would start without the window's steps at its next start.
///
/// # Errors
///
/// 409 `migrate.takeover.running` with `reason` `module`; the store's error.
pub fn refuse_start(view: &dyn ReadView, pinned: Option<ModuleSet>) -> Result<(), CodedError> {
    let stored = view
        .get_typed(&TABLE, &())
        .map_err(|error| store_error(&error))?
        .map(|(stored, _)| stored.modules);
    let next = effective(pinned, stored);
    if next.contains(Module::Dhcp) && next.contains(Module::Dns) {
        return Ok(());
    }
    Err(CodedError::new(
        TAKEOVER_RUNNING,
        409,
        format!(
            "the installation's modules changed to {next}, and the window's steps need the DHCP \
             and the DNS module; choose both again before the window starts"
        ),
    )
    .with_param("reason", "module"))
}

/// The ids of `jobs`, comma-separated.
pub fn job_list(jobs: &[JobId]) -> String {
    let ids: Vec<String> = jobs.iter().map(ToString::to_string).collect();
    ids.join(",")
}

/// The module service behind `/system/modules`.
pub struct ModuleSwitch {
    store: Arc<dyn Store>,
    state: AppState,
    running: ModuleSet,
    pinned: Option<ModuleSet>,
    restart: Restart,
    supervised: bool,
}

impl std::fmt::Debug for ModuleSwitch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModuleSwitch")
            .field("running", &self.running)
            .field("pinned", &self.pinned)
            .field("supervised", &self.supervised)
            .finish_non_exhaustive()
    }
}

impl ModuleSwitch {
    /// The service for a server that runs `running`; `pinned` is the set of `tenko.toml`.
    pub fn new(
        store: Arc<dyn Store>,
        state: AppState,
        running: ModuleSet,
        pinned: Option<ModuleSet>,
        restart: Restart,
    ) -> Self {
        Self {
            store,
            state,
            running,
            pinned,
            restart,
            supervised: restart::supervised(),
        }
    }

    /// The same with an explicit answer to "does a service manager restart us" (tests).
    #[must_use]
    pub fn with_supervised(mut self, supervised: bool) -> Self {
        self.supervised = supervised;
        self
    }

    async fn configured(&self) -> Result<ModuleSet, CodedError> {
        let stored = stored(self.store.as_ref())
            .await
            .map_err(|error| store_error(&error))?;
        Ok(effective(self.pinned, stored))
    }

    fn settings_for(&self, configured: ModuleSet) -> ModuleSettings {
        let restart = if configured == self.running {
            ModuleRestart::None
        } else if self.restart.reason().is_some() || self.supervised {
            ModuleRestart::Scheduled
        } else {
            ModuleRestart::Required
        };
        ModuleSettings {
            running: self.running,
            configured,
            pinned: self.pinned.is_some(),
            restart,
        }
    }

    /// Publishes the restart notice of `/system/status` for `configured`.
    pub fn publish_notice(&self, configured: ModuleSet) {
        if configured == self.running {
            self.state.clear_notice(RESTART_NOTICE);
        } else {
            self.state
                .set_notice(tenko_api::dto::system::StatusWarning {
                    code: RESTART_NOTICE.to_owned(),
                    detail: format!(
                        "the installation's modules changed to {configured}; restart the server to \
                     apply the change (running: {})",
                        self.running
                    ),
                    params: [
                        ("configured".to_owned(), configured.to_string()),
                        ("running".to_owned(), self.running.to_string()),
                    ]
                    .into_iter()
                    .collect(),
                });
        }
    }

    async fn store_choice(&self, ctx: &RequestCtx, modules: ModuleSet) -> Result<(), CodedError> {
        let view = self
            .store
            .read(ReadConsistency::Local)
            .await
            .map_err(|error| store_error(&error))?;
        let current = view
            .get_typed(&TABLE, &())
            .map_err(|error| store_error(&error))?;
        drop(view);
        let before = current.as_ref().map(|(stored, _)| stored.modules);
        let mut batch = WriteBatch::for_request(ctx);
        batch.expect_typed(&TABLE, &(), current.as_ref().map(|(_, revision)| *revision));
        batch
            .put_typed(
                &TABLE,
                &(),
                &StoredModules {
                    modules,
                    changed_at: ctx.now,
                },
            )
            .map_err(|error| store_error(&error))?;
        let mut details = AuditDetails::default();
        details.changes.push(FieldChange {
            object: None,
            field: "modules".to_owned(),
            old: Some(before.unwrap_or(ModuleSet::ALL).to_string()),
            new: Some(modules.to_string()),
        });
        batch.audit(AuditDraft {
            details,
            source_ip: ctx.source_ip,
            ..AuditDraft::success(
                AuditAction::from_static("sys.modules.update"),
                vec![ObjectRef::singleton(ObjectKind::System)],
            )
        });
        self.store
            .propose(batch)
            .await
            .map(drop)
            .map_err(|error| match error {
                StoreError::PreconditionFailed(_) => CodedError::new(
                    "modules.conflict",
                    409,
                    "the modules changed meanwhile; read them again",
                ),
                other => store_error(&other),
            })
    }
}

/// What ends an open takeover, revert or restore job, for the refusals that name such jobs.
/// A restore job never waits for a person: its one step's compensation does nothing, and a
/// step found running without a handler fails without one.
pub const WAY_OUT: &str = "cancel the window while its jobs wait; a job that rolls back and \
     waits for a person ends once its manual undo steps are completed (the Jobs page, or POST \
     /api/v1/jobs/{id}/steps/{index}/complete); a restore job ends on its own";

/// 409 `migrate.takeover.running` with `reason` while `jobs` are open: `why` they hold, and
/// the way out.
pub fn takeovers_open(reason: &'static str, jobs: &[JobId], why: &str) -> CodedError {
    let list = job_list(jobs);
    CodedError::new(
        TAKEOVER_RUNNING,
        409,
        format!("takeover jobs are open ({list}), and {why}; {WAY_OUT}"),
    )
    .with_param("reason", reason)
    .with_param("jobs", list)
}

fn store_error(error: &StoreError) -> CodedError {
    CodedError::new(
        "modules.store",
        503,
        format!("the store is unavailable: {error}"),
    )
}

impl ModuleService for ModuleSwitch {
    fn settings<'a>(
        &'a self,
        _ctx: &'a RequestCtx,
    ) -> BoxFuture<'a, Result<ModuleSettings, CodedError>> {
        Box::pin(async move { Ok(self.settings_for(self.configured().await?)) })
    }

    fn set<'a>(
        &'a self,
        ctx: &'a RequestCtx,
        modules: ModuleSet,
    ) -> BoxFuture<'a, Result<ModuleSettings, CodedError>> {
        Box::pin(async move {
            if let Some(pinned) = self.pinned {
                return Err(CodedError::new(
                    "modules.pinned",
                    409,
                    format!(
                        "modules = [{pinned}] in tenko.toml decides the modules of this server; \
                         change it there"
                    ),
                )
                .with_param("pinned", pinned.to_string()));
            }
            // A takeover start or revert submit on this node waits for the stored choice, and
            // the choice waits for it: neither slips between the other's read and write.
            let start = START_LOCK.lock().await;
            if !(modules.contains(Module::Dhcp) && modules.contains(Module::Dns)) {
                let open = open_takeovers(self.store.as_ref(), ReadConsistency::Linearizable)
                    .await
                    .map_err(|error| store_error(&error))?;
                if !open.is_empty() {
                    return Err(takeovers_open(
                        "module",
                        &open,
                        "their steps need the DHCP and the DNS module",
                    ));
                }
            }
            self.store_choice(ctx, modules).await?;
            drop(start);
            if modules != self.running && self.supervised {
                let restart = self.restart.clone();
                let reason = format!("the modules changed to {modules}");
                tokio::spawn(async move {
                    tokio::time::sleep(RESTART_DELAY).await;
                    restart.request(reason);
                });
            }
            self.publish_notice(modules);
            Ok(self.settings_for(modules))
        })
    }
}

/// What the tests of this crate share about open takeover jobs.
#[cfg(test)]
pub(crate) mod testing {
    use std::{
        collections::BTreeMap,
        sync::{Mutex, PoisonError},
    };

    use tenko_core::{MessageKey, Principal, Revision, SystemComponent};
    use tenko_jobs::{EngineConfig, JobEngine, JobSpec, ManualStep, ManualTask};
    use tenko_store::{
        ChangeStream, Committed, DerivedIndex, Leadership, MemStore, StoreStatus, WatchFilter,
    };
    use tokio::sync::oneshot;

    use super::*;

    /// Fabricated: an open job of `kind` with one manual step, as a takeover start or a
    /// revert submits one (any targets: the switch looks at the kind only).
    pub(crate) async fn open_job(store: &Arc<dyn Store>, kind: &'static str) -> JobId {
        let task = ManualTask {
            instruction: MessageKey::from_static("migrate.test.step"),
            args: BTreeMap::new(),
            undo: None,
        };
        let spec = JobSpec {
            kind: JobKind::from_static(kind),
            title: MessageKey::from_static("migrate.test.title"),
            targets: Vec::new(),
            steps: vec![ManualStep::spec(&task, None).expect("the task encodes")],
            timeout: Duration::from_secs(3_600),
            group: None,
            group_limit: None,
            idempotency: None,
            node: None,
        };
        let engine = JobEngine::new(Arc::clone(store), EngineConfig::default());
        let ctx = RequestCtx::new(Principal::system(SystemComponent::Api));
        engine.submit(spec, &ctx).await.expect("submitted")
    }

    /// A store whose next proposal, or with `on_read` its next read, waits until the test
    /// lets it go.
    pub(crate) struct Held {
        pub(crate) inner: MemStore,
        pub(crate) on_read: bool,
        pub(crate) gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    }

    impl Held {
        /// The store, the signal that the held call is reached, and its release.
        pub(crate) fn new(
            on_read: bool,
        ) -> (Arc<Self>, oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (reached, at) = oneshot::channel();
            let (release, gate) = oneshot::channel();
            let held = Arc::new(Self {
                inner: MemStore::default(),
                on_read,
                gate: Mutex::new(Some((reached, gate))),
            });
            (held, at, release)
        }

        async fn wait(&self, read: bool) {
            if read != self.on_read {
                return;
            }
            let gate = self
                .gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some((reached, release)) = gate {
                let _ = reached.send(());
                let _ = release.await;
            }
        }
    }

    #[async_trait::async_trait]
    impl Store for Held {
        async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
            self.wait(false).await;
            self.inner.propose(batch).await
        }

        async fn read(
            &self,
            consistency: ReadConsistency,
        ) -> Result<Arc<dyn tenko_store::ReadView>, StoreError> {
            self.wait(true).await;
            self.inner.read(consistency).await
        }

        fn watch(
            &self,
            from: Option<Revision>,
            filter: WatchFilter,
        ) -> Result<ChangeStream, StoreError> {
            self.inner.watch(from, filter)
        }

        fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
            self.inner.register_index(index)
        }

        fn status(&self) -> StoreStatus {
            self.inner.status()
        }

        fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
            self.inner.leadership()
        }
    }
}

#[cfg(test)]
mod tests {
    use tenko_core::{Principal, SystemComponent, migrate::jobs::TAKEOVER};
    use tenko_store::MemStore;

    use super::{
        testing::{Held, open_job},
        *,
    };

    fn ctx() -> RequestCtx {
        RequestCtx::new(Principal::system(SystemComponent::Api))
    }

    fn switch(
        store: Arc<dyn Store>,
        running: ModuleSet,
        pinned: Option<ModuleSet>,
    ) -> ModuleSwitch {
        let state = AppState::new(Arc::clone(&store));
        ModuleSwitch::new(store, state, running, pinned, Restart::new())
    }

    #[test]
    fn the_file_pins_then_the_choice_then_all() {
        let ipam = ModuleSet::only(Module::Ipam);
        let dns = ModuleSet::only(Module::Dns);
        assert_eq!(effective(Some(ipam), Some(dns)), ipam);
        assert_eq!(effective(None, Some(dns)), dns);
        assert_eq!(effective(None, None), ModuleSet::ALL);
        assert_eq!(
            describe(ipam, Some(ipam)),
            "modules ipam (set in tenko.toml)"
        );
    }

    #[tokio::test]
    async fn a_choice_is_stored_audited_and_needs_a_restart() {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let service = switch(Arc::clone(&store), ModuleSet::ALL, None).with_supervised(false);
        let before = service.settings(&ctx()).await.expect("settings");
        assert_eq!(before.configured, ModuleSet::ALL);
        assert_eq!(before.restart, ModuleRestart::None);
        let mut without_ipam = ModuleSet::ALL;
        without_ipam.remove(Module::Ipam);
        let after = service.set(&ctx(), without_ipam).await.expect("set");
        assert_eq!(after.running, ModuleSet::ALL);
        assert_eq!(after.configured, without_ipam);
        assert_eq!(after.restart, ModuleRestart::Required);
        assert_eq!(
            stored(store.as_ref()).await.expect("read"),
            Some(without_ipam)
        );
        let notices = service.state.notices_list();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].code, RESTART_NOTICE);
        // Back to the running set: nothing pending.
        let again = service.set(&ctx(), ModuleSet::ALL).await.expect("set");
        assert_eq!(again.restart, ModuleRestart::None);
        assert_eq!(service.state.notices_list(), Vec::new());
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let audit = view
            .scan(
                tenko_store::tables::AUDIT.name(),
                tenko_store::KeyRange::all(),
                10,
                false,
            )
            .expect("audit");
        assert_eq!(audit.len(), 2);
    }

    #[tokio::test]
    async fn a_supervised_server_restarts_itself() {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let service = switch(store, ModuleSet::ALL, None).with_supervised(true);
        let restart = service.restart.clone();
        let settings = service
            .set(&ctx(), ModuleSet::only(Module::Ipam))
            .await
            .expect("set");
        assert_eq!(settings.restart, ModuleRestart::Scheduled);
        let reason = tokio::time::timeout(Duration::from_secs(10), restart.requested())
            .await
            .expect("the restart is requested");
        assert!(reason.contains("ipam"), "{reason}");
    }

    #[tokio::test]
    async fn a_pinned_set_cannot_be_changed() {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let pinned = ModuleSet::only(Module::Ipam);
        let service = switch(store, pinned, Some(pinned));
        let error = service
            .set(&ctx(), ModuleSet::ALL)
            .await
            .expect_err("pinned");
        assert_eq!(error.code, "modules.pinned");
        assert_eq!(error.status, 409);
        let settings = service.settings(&ctx()).await.expect("settings");
        assert!(settings.pinned);
        assert_eq!(settings.configured, pinned);
    }

    fn without(module: Module) -> ModuleSet {
        let mut set = ModuleSet::ALL;
        set.remove(module);
        set
    }

    #[track_caller]
    fn assert_held(error: &CodedError, jobs: &[JobId]) {
        assert_eq!(error.code, TAKEOVER_RUNNING);
        assert_eq!(error.status, 409);
        assert_eq!(
            error.params.get("reason").map(String::as_str),
            Some("module")
        );
        assert_eq!(error.params.get("jobs"), Some(&job_list(jobs)));
        assert!(error.detail.contains(WAY_OUT), "{}", error.detail);
    }

    #[tokio::test]
    async fn an_open_holding_job_keeps_dhcp_and_dns_on() {
        for kind in HOLDING {
            let store: Arc<dyn Store> = Arc::new(MemStore::default());
            let job = open_job(&store, kind).await;
            // The start's event without the modules lists the same jobs.
            let listed = open_takeovers(store.as_ref(), tenko_store::ReadConsistency::Local);
            assert_eq!(listed.await.expect("read"), [job], "{kind}");
            let service = switch(Arc::clone(&store), ModuleSet::ALL, None).with_supervised(false);
            for set in [without(Module::Dhcp), without(Module::Dns)] {
                let error = service.set(&ctx(), set).await.expect_err(kind);
                assert_held(&error, &[job]);
            }
            assert_eq!(stored(store.as_ref()).await.expect("read"), None, "{kind}");
            // A set with both keeps the window's steps: stored.
            let kept = service.set(&ctx(), without(Module::Ipam)).await;
            assert_eq!(kept.expect("stored").configured, without(Module::Ipam));
        }
    }

    /// The switch first: once it stored a set without DHCP or DNS, a start is refused with the
    /// switch's code and no `jobs`; a set pinned in `tenko.toml` with both decides instead.
    #[tokio::test]
    async fn a_stored_choice_without_dhcp_or_dns_refuses_a_start() {
        for module in [Module::Dhcp, Module::Dns] {
            let store: Arc<dyn Store> = Arc::new(MemStore::default());
            let view = store
                .read(ReadConsistency::Linearizable)
                .await
                .expect("view");
            assert!(refuse_start(view.as_ref(), None).is_ok(), "nothing stored");
            let service = switch(Arc::clone(&store), ModuleSet::ALL, None).with_supervised(false);
            service.set(&ctx(), without(module)).await.expect("stored");
            let view = store
                .read(ReadConsistency::Linearizable)
                .await
                .expect("view");
            let error = refuse_start(view.as_ref(), None).expect_err("refused");
            assert_eq!(error.code, TAKEOVER_RUNNING);
            assert_eq!(error.status, 409);
            assert_eq!(
                error.params.get("reason").map(String::as_str),
                Some("module")
            );
            assert_eq!(error.params.get("jobs"), None);
            assert!(refuse_start(view.as_ref(), Some(ModuleSet::ALL)).is_ok());
            assert!(refuse_start(view.as_ref(), Some(without(Module::Ipam))).is_ok());
        }
    }

    #[tokio::test]
    async fn another_kind_of_open_job_does_not_hold_the_modules() {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        open_job(&store, "migrate.test.other").await;
        let service = switch(Arc::clone(&store), ModuleSet::ALL, None).with_supervised(false);
        let set = service.set(&ctx(), without(Module::Dns)).await;
        assert_eq!(set.expect("stored").configured, without(Module::Dns));
    }

    /// The start first: it holds the start lock while it submits; the switch waits for it,
    /// then sees its job and refuses.
    #[tokio::test]
    async fn a_switch_during_a_start_waits_for_it_and_sees_its_job() {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let service =
            Arc::new(switch(Arc::clone(&store), ModuleSet::ALL, None).with_supervised(false));
        let start = START_LOCK.lock().await;
        let set = tokio::spawn({
            let service = Arc::clone(&service);
            async move { service.set(&ctx(), without(Module::Dns)).await }
        });
        // One thread: the switch runs until it waits for the lock.
        tokio::task::yield_now().await;
        assert!(!set.is_finished(), "the switch waits for the start");
        let job = open_job(&store, TAKEOVER).await;
        drop(start);
        let error = set.await.expect("joined").expect_err("refused");
        assert_held(&error, &[job]);
        assert_eq!(stored(store.as_ref()).await.expect("read"), None);
    }

    /// The switch first: it holds the start lock until its choice is stored, so a start
    /// cannot take the lock before that.
    #[tokio::test]
    async fn a_start_during_a_switch_waits_until_the_choice_is_stored() {
        let (held, at_write, release) = Held::new(false);
        let store: Arc<dyn Store> = held;
        let service =
            Arc::new(switch(Arc::clone(&store), ModuleSet::ALL, None).with_supervised(false));
        let set = tokio::spawn({
            let service = Arc::clone(&service);
            async move { service.set(&ctx(), without(Module::Dns)).await }
        });
        at_write.await.expect("the switch writes its choice");
        // test-lint: allow is-err try_lock's only error is that the lock is held, which carries nothing
        assert!(
            START_LOCK.try_lock().is_err(),
            "a start waits for the choice"
        );
        release.send(()).expect("released");
        let settings = set.await.expect("joined").expect("stored");
        assert_eq!(settings.configured, without(Module::Dns));
        drop(START_LOCK.try_lock().expect("the switch let the lock go"));
        assert_eq!(
            stored(store.as_ref()).await.expect("read"),
            Some(without(Module::Dns))
        );
    }
}
