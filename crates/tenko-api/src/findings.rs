//! The findings service of a controller (U1): the [`FindingsIndex`] kept current from the
//! store journal, the health conditions of the status, and the live topic `findings`.
//!
//! One task ([`FindingsService::spawn`]) loads the index from the store, then follows the
//! journal: each change set is applied record by record (proposals, alarms, jobs), and a
//! change of a table the reconciliation view reads schedules a refresh of the view's
//! findings, debounced by two seconds and at most once per `reconcile_refresh_secs`; the
//! view is also refreshed once a minute, for what ages with time. After every change the
//! service publishes a `findings` event (kind `findings.changed`) with the source records
//! whose findings changed, so every surface reads one query and one subscription. A
//! subscriber that falls behind or a journal gap reloads the index from the store.
//!
//! Until a load has been good, the routes answer that the index is not loaded, or the error of
//! the last load ([`FindingsService::wait_loaded`]); after it the last list always answers.
//! A load that fails is tried again after a second, then after twice the time, at most a
//! minute. What cannot be read after a good load is one finding of the list, the marker
//! ([`tenko_ipam::findings::of_unread`]), and so is a lease view that was never built or is
//! [`LEASES_LATE`] behind the store, since the findings of the reconciliation view read it.
//!
//! The topology's findings (its root and the WLAN rules, U7) come from the topology service
//! ([`FindingsService::set_topology`]): they are derived again with the view's findings and
//! at least every [`TOPOLOGY_EVERY`], in a task of their own so that a slow network
//! controller never holds the journal.
//!
//! Health conditions are the warnings of `GET /system/status`: the status sets them on every
//! read, and the findings routes assemble them again when they are older than
//! [`HEALTH_TTL`]. The lease-conflict warning (`ipam.lease_conflict`) is left out, because
//! the conflict rows of the view are findings of their own. Low disk space names its own
//! severity ([`health_level`]).

use std::{
    borrow::Cow,
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use futures::StreamExt;
use tenko_core::{Coded, CodedError, ObjectRef, Revision, Timestamp};
use tenko_ipam::{
    IpamResult,
    findings::{FindingLevel, FindingsConfig, FindingsIndex, HealthItem, UNREAD_ID, Unread},
    observe::dhcp::LeaseFacts,
    topology::TopologyService,
};
use tenko_store::{ReadConsistency, Store, StoreError, WatchError, WatchFilter};
use tenko_vault::kek_state::DOWNGRADE_CODE;
use tokio::{sync::watch, task::JoinHandle, time::Instant};

use crate::{
    dto::{
        events::{EventData, Topic},
        system::{FindingSeverity, StatusWarning},
    },
    host::disk_watch::Severity,
    problem::{ApiError, codes},
    routes::system::{
        DISK_LOW, IPAM_LEASE_CONFLICT,
        diagnostics::{is_review, severity_of},
    },
    sse::EventHub,
};

/// How old the health conditions may be before a findings request assembles them again.
pub const HEALTH_TTL: Duration = Duration::from_secs(15);

/// The severity of the finding of a health condition: an error of the diagnostics is to act
/// on, a warning to review, an informational state is information. Low disk space names its
/// own: `review` is to review, `act` and `error` are to act on; `both_silent` too: `review`
/// is to review, any other value is to act on. So is a key-encryption key in clear.
pub fn health_level(code: &str, params: &BTreeMap<String, String>) -> FindingLevel {
    if code == DISK_LOW {
        return match Severity::from_param(params) {
            Some(Severity::Review) => FindingLevel::Review,
            _ => FindingLevel::Act,
        };
    }
    if code == tenko_core::migrate::findings::TAKEOVER_BOTH_SILENT {
        return if is_review(params) {
            FindingLevel::Review
        } else {
            FindingLevel::Act
        };
    }
    // A key that lies in clear beside the data is never by design, and a person can end it.
    if code == DOWNGRADE_CODE && params.get("cause").is_some_and(|cause| cause != "provider") {
        return FindingLevel::Act;
    }
    match severity_of(code) {
        FindingSeverity::Error => FindingLevel::Act,
        FindingSeverity::Warning => FindingLevel::Review,
        FindingSeverity::Info => FindingLevel::Info,
    }
}

/// The kind of the events of the topic `findings`.
pub const CHANGED: &str = "findings.changed";

/// How long a burst of changes to the view's inputs is collected before the view's
/// findings are refreshed.
const DEBOUNCE: Duration = Duration::from_secs(2);

/// The view's findings are refreshed at least this often, for what ages with time.
const PERIODIC: Duration = Duration::from_secs(60);

/// The topology's findings are derived again at least this often: the controllers' tables
/// change without a write to the store.
pub const TOPOLOGY_EVERY: Duration = Duration::from_secs(30);

/// The time to the next load after one that failed: this, then twice the time before, at most
/// [`RETRY_MAX`].
const RETRY: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);

/// How long after its start the first load waits for the first build of the lease view: less
/// than a request waits for the load.
const LEASES_BUILD_WAIT: Duration = Duration::from_secs(4);

/// How far behind the store the lease view may be before the findings of the reconciliation
/// view, which read it, count as unread.
const LEASES_LATE: Duration = Duration::from_secs(30);

/// How far the index is.
#[derive(Debug, Clone)]
enum Progress {
    /// The first load has not ended.
    Starting,
    /// No load has been good: the error of the last one.
    Failed(ApiError),
    /// A load has been good.
    Loaded,
}

/// Why something could not be read.
struct Failure {
    /// What a caller is told.
    error: ApiError,
    /// What the log says.
    log: String,
}

impl<E: Coded> From<E> for Failure {
    fn from(error: E) -> Self {
        // The text of a decoding error can quote the stored value.
        let log = if error.code() == StoreError::CODEC {
            error.code().to_owned()
        } else {
            format!("{}: {error}", error.code())
        };
        Self {
            error: error.into(),
            log,
        }
    }
}

impl Failure {
    /// The lease view, which the findings of the reconciliation view read, is not there or
    /// late. Only the log says so.
    fn of_leases() -> Self {
        Self {
            error: StoreError::Timeout.into(),
            log: "the lease view has not followed the store".to_owned(),
        }
    }

    fn code(&self) -> &Cow<'static, str> {
        &self.error.coded_error().code
    }
}

/// Runs `read` on a blocking thread. A panic is an internal error, and only the log has its
/// text.
async fn blocking<T: Send + 'static>(
    read: impl FnOnce() -> IpamResult<T> + Send + 'static,
) -> Result<T, Failure> {
    match tokio::task::spawn_blocking(read).await {
        Ok(done) => Ok(done?),
        Err(error) => Err(Failure {
            error: ApiError::from_coded_error(CodedError::internal(
                "the read of the findings stopped unexpectedly",
            )),
            log: error.to_string(),
        }),
    }
}

/// What the task of the service remembers from one read to the next.
#[derive(Default)]
struct Memory {
    /// The code of the last load, if it failed.
    load: Option<Cow<'static, str>>,
    /// The code of the last read of the reconciliation view, if it failed.
    view: Option<Cow<'static, str>>,
    /// The revisions that the reads asked the lease view for, with their times: the newest
    /// one that is [`LEASES_LATE`] old, and the ones after it.
    asked: VecDeque<(Revision, Instant)>,
    /// The last read did not find the lease view at the revision it asked for.
    behind: bool,
}

impl Memory {
    /// Waits for `leases` to follow the store to `revision`, a second at most.
    ///
    /// # Errors
    ///
    /// The lease view was never built, which is not waited for, or it has not reached a
    /// revision that a read asked for [`LEASES_LATE`] ago. One that is less late is read as it
    /// is.
    async fn follow(&mut self, leases: &LeaseFacts, revision: Revision) -> Result<(), Failure> {
        if leases.is_unbuilt() {
            self.behind = true;
            return Err(Failure::of_leases());
        }
        self.asked.push_back((revision, Instant::now()));
        let reached = leases.caught_up(revision).await;
        // A view without a follower is built by its reader.
        self.behind = !reached && leases.is_following();
        while (self.asked.get(1)).is_some_and(|(_, at)| at.elapsed() >= LEASES_LATE) {
            self.asked.pop_front();
        }
        let late = self.behind
            && self.asked.front().is_some_and(|(revision, at)| {
                at.elapsed() >= LEASES_LATE && *revision > leases.revision()
            });
        if late {
            return Err(Failure::of_leases());
        }
        Ok(())
    }
}

/// The findings index of this controller with the task that keeps it current.
pub struct FindingsService {
    index: FindingsIndex,
    store: Arc<dyn Store>,
    /// Whether the IPAM module runs: without it there is no reconciliation view.
    with_view: bool,
    events: EventHub,
    progress: watch::Sender<Progress>,
    health_at: Mutex<Option<Instant>>,
    topology: Mutex<Option<Arc<TopologyService>>>,
    topology_running: AtomicBool,
}

impl std::fmt::Debug for FindingsService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FindingsService")
            .field("findings", &self.index.len())
            .field("with_view", &self.with_view)
            .finish_non_exhaustive()
    }
}

impl FindingsService {
    /// A service over `store` that publishes on `events`; `with_view` when the IPAM module
    /// runs. The index is empty until [`FindingsService::spawn`] loaded it.
    pub fn new(
        store: Arc<dyn Store>,
        config: FindingsConfig,
        with_view: bool,
        events: EventHub,
    ) -> Arc<Self> {
        Arc::new(Self {
            index: FindingsIndex::new(config),
            store,
            with_view,
            events,
            progress: watch::channel(Progress::Starting).0,
            health_at: Mutex::new(None),
            topology: Mutex::new(None),
            topology_running: AtomicBool::new(false),
        })
    }

    // ADR 0031: the reconciliation view reads the leases through the lease view.
    /// Gives the index the lease view of the IPAM service, once.
    pub fn set_leases(&self, leases: Arc<LeaseFacts>) {
        self.index.set_leases(leases);
    }

    /// Sets the topology service whose findings (the root, the WLAN rules) the index holds.
    pub fn set_topology(&self, topology: Arc<TopologyService>) {
        *self.topology.lock().unwrap_or_else(PoisonError::into_inner) = Some(topology);
    }

    /// Derives the topology's findings again in a task of its own, unless a derivation runs;
    /// publishes a `findings` event when they changed.
    pub fn refresh_topology(self: &Arc<Self>) {
        let Some(topology) = self
            .topology
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        if self.topology_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let service = Arc::clone(self);
        tokio::spawn(async move {
            match topology.findings(None).await {
                Ok(findings) => {
                    if service.index.set_topology(findings, Timestamp::now()) {
                        service.publish(&[]);
                    }
                }
                Err(error) => {
                    tracing::debug!(error = %error.code_str(), "the topology's findings cannot be derived now");
                }
            }
            service.topology_running.store(false, Ordering::Release);
        });
    }

    /// The index.
    pub fn index(&self) -> &FindingsIndex {
        &self.index
    }

    /// Waits until the first load has ended, at most `limit`.
    ///
    /// # Errors
    ///
    /// While no load has been good: `sys.not_ready` before the first one has ended, then the
    /// error of the last one.
    pub async fn wait_loaded(&self, limit: Duration) -> Result<(), ApiError> {
        let mut progress = self.progress.subscribe();
        let ended = progress.wait_for(|progress| !matches!(progress, Progress::Starting));
        let _ = tokio::time::timeout(limit, ended).await;
        match self.progress.borrow().clone() {
            Progress::Loaded => Ok(()),
            Progress::Failed(error) => Err(error),
            Progress::Starting => {
                Err(
                    ApiError::new(codes::NOT_READY, 503, "the findings are still being loaded")
                        .with_param("reason", "starting"),
                )
            }
        }
    }

    fn is_loaded(&self) -> bool {
        matches!(*self.progress.borrow(), Progress::Loaded)
    }

    /// Adds to the warnings of the status what the findings cannot read, unless they have its
    /// code already (the disk guard reports a stopped store too): the error of the last load
    /// while none has been good, then the marker. The caller gives its warnings to the index
    /// first ([`Self::set_health`]), so that this one never becomes a second finding.
    pub fn add_unread(&self, warnings: &mut Vec<StatusWarning>) {
        let warning = if let Progress::Failed(error) = &*self.progress.borrow() {
            let error = error.coded_error();
            StatusWarning {
                code: error.code.to_string(),
                detail: error.detail.clone(),
                params: error.params.clone(),
            }
        } else if let Some(marker) = self.index.get(UNREAD_ID) {
            StatusWarning {
                code: marker.code,
                detail: marker.summary,
                params: marker.params,
            }
        } else {
            return;
        };
        if warnings.iter().all(|held| held.code != warning.code) {
            warnings.push(warning);
        }
    }

    /// Whether the health conditions are older than [`HEALTH_TTL`] or were never set.
    pub fn health_stale(&self) -> bool {
        self.health_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none_or(|at| at.elapsed() >= HEALTH_TTL)
    }

    /// Makes the health conditions as old as [`HEALTH_TTL`], so that a test does not wait.
    #[cfg(test)]
    pub(crate) fn age_health(&self) {
        *self
            .health_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Instant::now().checked_sub(HEALTH_TTL);
    }

    /// Sets the health conditions from the warnings of the status at `now`, and publishes a
    /// `findings` event when they changed.
    pub fn set_health(&self, warnings: &[StatusWarning], now: Timestamp) {
        let items: Vec<HealthItem> = warnings
            .iter()
            .filter(|warning| warning.code != IPAM_LEASE_CONFLICT)
            .map(|warning| HealthItem {
                code: warning.code.clone(),
                detail: warning.detail.clone(),
                params: warning.params.clone(),
                level: health_level(&warning.code, &warning.params),
            })
            .collect();
        *self
            .health_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
        if self.index.set_health(&items, now) {
            self.publish(&[]);
        }
    }

    /// Publishes a `findings` event naming `objects` (none: the view or health changed).
    fn publish(&self, objects: &[ObjectRef]) {
        let mut data = EventData::new(Topic::Findings, None);
        data.kind = Some(CHANGED.to_owned());
        data.objects = objects.to_vec();
        data.params = BTreeMap::from([(
            "revision".to_owned(),
            self.index.revision().get().to_string(),
        )]);
        self.events.publish_system(&data);
    }

    /// Starts the task that loads the index and follows the journal; it ends when `stop`
    /// turns true or the store shuts down.
    pub fn spawn(self: &Arc<Self>, stop: watch::Receiver<bool>) -> JoinHandle<()> {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            service.run(stop).await;
            // The node ended before the first load did.
            if matches!(*service.progress.borrow(), Progress::Starting) {
                let ended = Progress::Failed(StoreError::ShuttingDown.into());
                service.progress.send_replace(ended);
                service.publish(&[]);
            }
        })
    }

    /// Loads everything from the store; answers the revision loaded. The load is good when the
    /// records were read; a view that could not be read is said by the marker.
    async fn load(
        self: &Arc<Self>,
        memory: &mut Memory,
        stop: &watch::Receiver<bool>,
    ) -> Result<Revision, Failure> {
        let began = Instant::now();
        let view = self.store.read(ReadConsistency::Local).await?;
        let revision = view.revision();
        let service = Arc::clone(self);
        blocking(move || service.index.load(view, Timestamp::now())).await?;
        if self.with_view {
            // The records come first, so that their error is answered at once.
            if let Some(leases) = self.index.leases().filter(|_| !self.is_loaded()) {
                let mut stop = stop.clone();
                tokio::select! {
                    _ = tokio::time::timeout_at(began + LEASES_BUILD_WAIT, leases.built()) => {}
                    _ = stop.wait_for(|stop| *stop) => {
                        return Err(StoreError::ShuttingDown.into());
                    }
                }
            }
            self.refresh_view(memory).await;
        }
        self.progress.send_replace(Progress::Loaded);
        self.publish(&[]);
        self.refresh_topology();
        Ok(revision)
    }

    /// Says that a load failed: to the routes while none has been good, with the marker after.
    /// One warning and one event per code.
    fn load_failed(&self, failure: Failure, memory: &mut Memory) {
        let code = failure.code().clone();
        if code == StoreError::SHUTTING_DOWN {
            return;
        }
        let news = memory.load.as_ref() != Some(&code);
        if news {
            tracing::warn!(error = %failure.log, "the findings index could not be loaded");
            memory.load = Some(code);
        }
        let changed = if self.is_loaded() {
            self.index.set_unread(Unread::Load, Timestamp::now())
        } else {
            self.progress.send_replace(Progress::Failed(failure.error));
            news
        };
        if changed {
            self.publish(&[]);
        }
    }

    /// Refreshes the view's findings from the newest local state, or says that the view is
    /// unread. Answers whether the list changed.
    async fn refresh_view(self: &Arc<Self>, memory: &mut Memory) -> bool {
        let failure = match self.read_view(memory).await {
            Ok(changed) => {
                memory.view = None;
                return changed;
            }
            Err(failure) => failure,
        };
        let code = failure.code().clone();
        if code == StoreError::SHUTTING_DOWN {
            return false;
        }
        if memory.view.as_ref() != Some(&code) {
            tracing::warn!(error = %failure.log, "the findings of the view could not be refreshed");
            memory.view = Some(code);
        }
        self.index.set_unread(Unread::View, Timestamp::now())
    }

    async fn read_view(self: &Arc<Self>, memory: &mut Memory) -> Result<bool, Failure> {
        let view = self.store.read(ReadConsistency::Local).await?;
        // ADR 0031: the lease view has followed this view first.
        if let Some(leases) = self.index.leases() {
            memory.follow(leases, view.revision()).await?;
        }
        let service = Arc::clone(self);
        blocking(move || {
            let read = service.index.read_view(view.as_ref(), Timestamp::now());
            // An open view keeps the store from reusing the pages written meanwhile: it goes
            // before the findings are computed.
            drop(view);
            read.map(|read| service.index.refresh_view(&read))
        })
        .await
    }

    /// Loads until a load is good; answers the revision loaded, or none when the node or its
    /// store ends.
    async fn load_until_good(
        self: &Arc<Self>,
        memory: &mut Memory,
        stop: &mut watch::Receiver<bool>,
    ) -> Option<Revision> {
        let mut retry = RETRY;
        while !*stop.borrow() {
            let failure = match self.load(memory, stop).await {
                Ok(revision) => {
                    if memory.load.take().is_some() {
                        tracing::info!("the findings index is loaded again");
                    }
                    return Some(revision);
                }
                Err(failure) => failure,
            };
            let ends =
                [StoreError::SHUTTING_DOWN, StoreError::STOPPED].contains(&&**failure.code());
            self.load_failed(failure, memory);
            if ends {
                return None;
            }
            tokio::select! {
                () = tokio::time::sleep(retry) => {}
                _ = stop.changed() => return None,
            }
            retry = (retry * 2).min(RETRY_MAX);
        }
        None
    }

    async fn run(self: &Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut memory = Memory::default();
        while let Some(from) = self.load_until_good(&mut memory, &mut stop).await {
            let mut changes = match self.store.watch(Some(from), WatchFilter::all()) {
                Ok(changes) => changes,
                Err(error @ (StoreError::ShuttingDown | StoreError::Stopped)) => {
                    self.load_failed(error.into(), &mut memory);
                    return;
                }
                Err(error) => {
                    tracing::warn!(%error, "the findings index cannot follow the store; retrying");
                    tokio::select! {
                        () = tokio::time::sleep(RETRY) => continue,
                        _ = stop.changed() => return,
                    }
                }
            };
            let mut dirty: Option<Instant> = None;
            let mut refreshed = Instant::now();
            let mut topology_at = Instant::now();
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    item = changes.next() => match item {
                        Some(Ok(change_set)) => {
                            // Most change sets (leases, facts, audit) touch no record the
                            // index follows: they cost no read.
                            let (records, inputs, load) = self.index.touches(&change_set);
                            if load {
                                break;
                            }
                            if inputs && self.with_view {
                                dirty.get_or_insert_with(Instant::now);
                            }
                            if !records {
                                self.index.advance(change_set.revision);
                                continue;
                            }
                            let view = match self
                                .store
                                .read(ReadConsistency::AtLeast(change_set.revision))
                                .await
                            {
                                Ok(view) => view,
                                Err(StoreError::ShuttingDown) => return,
                                Err(_) => break,
                            };
                            match self.index.apply(view.as_ref(), &change_set) {
                                // Who may read the system, or something of one source, gets the
                                // marker and an event without an object. One that names the
                                // changed records reaches only those who may read one of them.
                                Ok(applied) if applied.marker => self.publish(&[]),
                                Ok(applied) => {
                                    if !applied.changed.is_empty() {
                                        self.publish(&applied.changed);
                                    }
                                }
                                Err(error) => {
                                    tracing::warn!(error = %error.code_str(), "a change could not be applied to the findings; reloading");
                                    break;
                                }
                            }
                        }
                        Some(Err(WatchError::Lagged { .. } | WatchError::Compacted { .. })) => break,
                        None => return,
                    },
                    _ = tick.tick() => {
                        if !self.with_view {
                            continue;
                        }
                        // The findings of a lease view that was behind are read again as after
                        // a change.
                        let stale = memory.behind
                            || dirty.is_some_and(|since| since.elapsed() >= DEBOUNCE);
                        let due = stale
                            && refreshed.elapsed() >= self.index.config().reconcile_refresh();
                        if due || refreshed.elapsed() >= PERIODIC {
                            dirty = None;
                            refreshed = Instant::now();
                            if self.refresh_view(&mut memory).await {
                                self.publish(&[]);
                            }
                            topology_at = Instant::now();
                            self.refresh_topology();
                        } else if topology_at.elapsed() >= TOPOLOGY_EVERY {
                            topology_at = Instant::now();
                            self.refresh_topology();
                        }
                    }
                    _ = stop.changed() => return,
                }
            }
        }
    }
}
