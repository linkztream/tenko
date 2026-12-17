//! The in-app update service (OPS-24, TGL-23, R17): the scheduled check of the release
//! source, the stored manifest, the update status, the install job, uploads for air-gapped
//! installations, and the what's-new notes after an upgrade.
//!
//! | Store table | Key | Value |
//! |---|---|---|
//! | `sys.update_manifest` | `()` | the last manifest fetched from the release source, and when ([`StoredManifest`]) |
//! | `sys.update_manifest_uploaded` | `()` | the last manifest an administrator uploaded, and when ([`StoredManifest`]) |
//! | `sys.update_seen` | user id | the version whose notes the user saw last ([`Seen`]) |
//!
//! A changed manifest is written once, so the journal turns it into one `admin` event for
//! the UI. The check runs only when TGL-23 has it on and `updates.air_gapped` is off; it
//! sends nothing but the running version.
//!
//! # Pre-releases (OPS-30)
//!
//! A node offers and installs a pre-release only when the switch TGL-45 is on and
//! `updates.prereleases` in `tenko.toml` is not `false`. With both, the check also searches
//! the pinned release location for the next release candidate ([`Updates::probe_prerelease`]):
//! at most [`MAX_RC`] requests for each of at most four versions, so at most 120 a check. The
//! install job checks the rule again before it verifies, dry-runs and switches.
//!
//! # The two manifests
//!
//! An install from the release source takes the file's URL and digest from the fetched
//! manifest only. An uploaded manifest serves only installs of an uploaded file, which take
//! the digest from the uploaded manifest, or from the fetched one for a version the upload
//! lacks. Uploading a manifest needs the same fresh sign-in as an install (TGL-23). So a
//! session that may not install cannot decide what a later install downloads. A manifest
//! that an earlier version stored in `sys.update_manifest` as uploaded was accepted without
//! that sign-in and decides nothing; the next upload removes it.
//!
//! An install is a job of kind `sys.update` with the steps of [`super::steps`]: the backup
//! (when the request asked for one), fetch (not for uploads), verify, check and switch. When
//! it succeeds the server restarts through its service manager into the new version, which
//! is on probation ([`super::probation`]).
//!
//! # The backup before an update (ADR 0023)
//!
//! Every install request answers whether to take a backup first. `run` makes the backup the
//! job's first step; `skip` installs without one and the install's audit record
//! `sys.update.install` says so; without an answer the install starts only while the newest
//! good backup is younger than [`BACKUP_MAX_AGE_SECS`], and is refused with 409
//! `update.backup_required` otherwise. The Hardened profile refuses `skip` (TGL-37).

#![allow(
    clippy::result_large_err,
    reason = "the errors are the CodedError of the API, handed on to problem details as they are"
)]

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::Duration,
};

use futures::{StreamExt as _, future::BoxFuture};
use serde::{Deserialize, Serialize};
use tenko_api::{
    dto::{
        backup::BackupRunView,
        release::{
            Release, ReleaseAsset, ReleaseManifest, ReleaseVersion, current_platform,
            parse_changelog,
        },
        system::StatusWarning,
        updates::{
            CheckOff, InstallAbility, InstallBlock, InstallPolicy, InstallRequest, InstallStarted,
            ManifestInfo, ManifestOrigin, PreUpdateBackup, PreUpdateBackupStatus, UpdateCheck,
            UpdateStatus, UploadQuery, WhatsNew,
        },
    },
    routes::system::updates::{UpdateService, UploadBody},
};
use tenko_auth::settings::{Profile, UpdateInstall, UpdatePolicy};
use tenko_core::{
    CodedError, JobId, NodeId, Principal, RequestCtx, SystemComponent, Timestamp, UserId,
    audit::{AuditAction, AuditDetails, AuditDraft},
    table::TableDef,
};
use tenko_jobs::{JobEngine, JobState, StepState};
use tenko_store::{
    ReadConsistency, ReadViewExt as _, Store, StoreError, WriteBatch, raft::RaftStore,
};
use tokio::{sync::watch, task::JoinHandle};

use super::{
    layout::Layout,
    probation::{self, Attempt},
    restart::Restart,
    source::{Source, StagedWriter},
    steps,
};
use crate::config::UpdatesSection;

/// The manifest fetched from the release source (and, written by an earlier version, an
/// uploaded one, which [`StoredManifest::origin`] tells apart).
pub const MANIFEST: TableDef<(), StoredManifest> = TableDef::new("sys.update_manifest");

/// The manifest an administrator uploaded.
pub const UPLOADED_MANIFEST: TableDef<(), StoredManifest> =
    TableDef::new("sys.update_manifest_uploaded");

/// The audit action of a downloaded release file: the URL the manifest named, the URL the
/// file finally came from, its size and SHA-256.
pub const DOWNLOAD_AUDIT: &str = "sys.update.download";

/// The version whose notes each user saw last.
pub const SEEN: TableDef<UserId, Seen> = TableDef::new("sys.update_seen");

/// The changelog compiled into this binary: the notes of this version and the earlier ones.
const CHANGELOG: &str = include_str!("../../../../CHANGELOG.md");

/// The highest `-rc.N` the pre-release search asks for in each of its at most four rows.
pub const MAX_RC: u64 = 30;

/// How long the first check waits after the start.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(60);

/// How long the restart after a successful install waits, so that the job's last event
/// reaches the UI.
const RESTART_DELAY: Duration = Duration::from_secs(2);

/// How often the start tries again to audit the last attempt's outcome: while this version's
/// confirmation is not on disk yet, or the audit record or its mark could not be written.
const OUTCOME_RETRY: Duration = Duration::from_secs(5);

/// The age up to which the newest good backup counts as the restore point of an install
/// that does not answer whether to take a backup first: one hour. The one place of the
/// limit; the UI and the client read it from the status (`install.backup.max_age_seconds`).
pub const BACKUP_MAX_AGE_SECS: u64 = 3_600;

/// The audit action of a started install: the version, the source of the file and what was
/// decided about the backup before it.
pub const INSTALL_AUDIT: &str = "sys.update.install";

/// Refuses an install, or its switch, while a takeover, revert or restore job is open: the
/// window's notice was counted by the running binary, and the restart into another version
/// would end the steps that wait on this node. The switch asks under the takeover start lock,
/// so a start and a switch never slip between each other's read and write.
///
/// # Errors
///
/// 409 `migrate.takeover.running` with `reason` `update` and `jobs`; the store's error.
pub(crate) async fn refuse_in_window(store: &dyn Store) -> Result<(), CodedError> {
    let open = crate::modules::open_takeovers(store, ReadConsistency::Linearizable)
        .await
        .map_err(|error| store_error(&error))?;
    if open.is_empty() {
        return Ok(());
    }
    let why = "an update must not start inside their window, so install after they ended";
    Err(crate::modules::takeovers_open("update", &open, why))
}

/// What the backup service tells the update service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackupReadiness {
    /// Seconds since the newest good backup of any controller.
    pub age_seconds: Option<u64>,
    /// Whether a recipient is configured, so that a backup needs no passphrase.
    pub recipient: bool,
}

/// The backups an install takes before it (the backup service, or a fake in tests).
pub trait Backups: Send + Sync + 'static {
    /// The age of the newest good backup and whether a recipient is configured.
    fn readiness(&self) -> BoxFuture<'_, Result<BackupReadiness, CodedError>>;

    /// Writes and records a backup before the update to `version`, wrapped to the
    /// configured recipient; recorded with the reason `before_update`.
    fn run_before_update<'a>(
        &'a self,
        ctx: &'a RequestCtx,
        version: &'a ReleaseVersion,
    ) -> BoxFuture<'a, Result<BackupRunView, CodedError>>;
}

/// What an install does about the backup before it, once the request is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackupPlan {
    /// A good backup is younger than the limit; nothing more is taken.
    Recent {
        /// Its age.
        age_seconds: u64,
    },
    /// The job's first step takes one.
    Run,
    /// The administrator declined one.
    Skipped,
}

impl BackupPlan {
    /// The value of the audit context `backup`.
    fn as_str(self) -> &'static str {
        match self {
            Self::Recent { .. } => "recent",
            Self::Run => "run",
            Self::Skipped => "skipped",
        }
    }
}

/// Whether `backup: "skip"` is accepted under `profile`: not under Hardened (TGL-37).
pub const fn skip_allowed(profile: Profile) -> bool {
    !matches!(profile, Profile::Hardened)
}

/// The stored manifest and its origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredManifest {
    /// The manifest.
    pub manifest: ReleaseManifest,
    /// Fetched or uploaded.
    pub origin: ManifestOrigin,
    /// When.
    pub at: Timestamp,
}

/// The two stored manifests.
#[derive(Debug, Clone, Default)]
struct Manifests {
    /// Fetched from the release source.
    fetched: Option<StoredManifest>,
    /// Uploaded by an administrator.
    uploaded: Option<StoredManifest>,
}

impl Manifests {
    /// The one stored last, which the status describes.
    fn newest(&self) -> Option<&StoredManifest> {
        match (&self.fetched, &self.uploaded) {
            (Some(fetched), Some(uploaded)) if uploaded.at > fetched.at => Some(uploaded),
            (Some(fetched), _) => Some(fetched),
            (None, uploaded) => uploaded.as_ref(),
        }
    }

    /// The releases of both, each version once (the fetched entry wins), newest first.
    fn releases(&self) -> Vec<&Release> {
        let mut releases: Vec<&Release> = self
            .fetched
            .iter()
            .flat_map(|stored| stored.manifest.releases.iter())
            .collect();
        for release in self
            .uploaded
            .iter()
            .flat_map(|stored| stored.manifest.releases.iter())
        {
            if !releases
                .iter()
                .any(|known| known.version == release.version)
            {
                releases.push(release);
            }
        }
        releases.sort_by(|a, b| b.version.cmp(&a.version));
        releases
    }
}

/// Which manifest a version is looked up in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lookup {
    /// An install from the release source: the fetched manifest only.
    Source,
    /// An install of an uploaded file: the uploaded manifest, then the fetched one.
    Upload,
}

/// The version whose notes a user saw last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    /// The version.
    pub version: ReleaseVersion,
    /// When.
    pub at: Timestamp,
}

/// TGL-23, TGL-45 and the step-up check, from the authentication service (or a fixed value
/// in tests).
pub trait Policy: Send + Sync + 'static {
    /// The effective TGL-23 value.
    fn policy(&self) -> UpdatePolicy;

    /// The effective TGL-45 value: the pre-release switch.
    fn prereleases(&self) -> bool;

    /// The selected security profile (TGL-37 follows it).
    fn profile(&self) -> Profile;

    /// Checks that the session of `ctx` authenticated recently enough for an install.
    fn require_fresh<'a>(&'a self, ctx: &'a RequestCtx) -> BoxFuture<'a, Result<(), CodedError>>;
}

impl Policy for tenko_auth::AuthService {
    fn policy(&self) -> UpdatePolicy {
        self.settings().updates()
    }

    fn prereleases(&self) -> bool {
        self.settings().update_prereleases()
    }

    fn profile(&self) -> Profile {
        self.settings().profile
    }

    fn require_fresh<'a>(&'a self, ctx: &'a RequestCtx) -> BoxFuture<'a, Result<(), CodedError>> {
        Box::pin(async move {
            self.require_fresh_session(ctx)
                .await
                .map_err(|error| CodedError::from_coded(&error))
        })
    }
}

/// The deployment facts the service cannot learn from the store.
#[derive(Debug, Clone)]
pub struct Environment {
    /// The data directory.
    pub data_dir: PathBuf,
    /// This node's Raft id.
    pub node: NodeId,
    /// The running version.
    pub running: ReleaseVersion,
    /// The platform, `<os>-<arch>`.
    pub platform: String,
    /// A service manager restarts the process on exit status 12.
    pub supervised: bool,
    /// The process runs in a container.
    pub container: bool,
    /// The process runs from the `current` link layout.
    pub layout: bool,
    /// The configuration file of this process, handed to the new binary's check so that a
    /// version that does not accept it is refused before the switch.
    pub config_file: Option<PathBuf>,
}

impl Environment {
    /// The facts of this process.
    pub fn detect(data_dir: PathBuf, node: NodeId, section: &UpdatesSection) -> Self {
        let layout = Layout::new(&data_dir).runs_self();
        Self {
            node,
            running: super::running_version(),
            platform: current_platform(),
            supervised: super::restart::supervised(),
            container: section.in_container(),
            layout,
            data_dir,
            config_file: None,
        }
    }
}

#[derive(Debug, Default)]
struct CheckState {
    last_checked: Option<Timestamp>,
    last_error: Option<String>,
}

/// What the steps share with the service.
pub(crate) struct Inner {
    pub(crate) env: Environment,
    pub(crate) layout: Layout,
    pub(crate) section: UpdatesSection,
    pub(crate) store: Arc<dyn Store>,
    pub(crate) raft: Option<RaftStore>,
    pub(crate) policy: Arc<dyn Policy>,
    pub(crate) engine: JobEngine,
    pub(crate) restart: Restart,
    pub(crate) source: Source,
    /// The backup service, set once it exists (it starts after the job steps are
    /// registered); without it no backup is known and `run` is refused.
    pub(crate) backups: OnceLock<Arc<dyn Backups>>,
    check: Mutex<CheckState>,
    /// Held while a check runs (one at a time).
    checking: tokio::sync::Mutex<()>,
    job: Mutex<Option<JobId>>,
    /// The `at` of the outcome whose audit record is written but not yet marked `reported`
    /// in the attempt record: a retry of the mark writes no second audit record.
    audited: Mutex<Option<Timestamp>>,
    changelog: Vec<Release>,
    cluster: Box<dyn Fn() -> bool + Send + Sync>,
}

/// The update service behind `/system/updates`.
#[derive(Clone)]
pub struct Updates {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Updates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Updates")
            .field("running", &self.inner.env.running)
            .field("layout", &self.inner.env.layout)
            .finish_non_exhaustive()
    }
}

impl Inner {
    /// Whether pre-releases are offered and installed (OPS-30): the switch is on and
    /// `tenko.toml` does not forbid them. Read live, so a change needs no restart.
    pub(crate) fn prereleases(&self) -> bool {
        self.section.prereleases && self.policy.prereleases()
    }

    /// Refuses `version` when it is a pre-release the rule does not allow: when an install or
    /// upload is asked for, and again by the job steps that act on the file, since the rule
    /// can change while a job runs.
    ///
    /// # Errors
    ///
    /// 409 `update.prerelease_off`.
    pub(crate) fn require_allowed(&self, version: &ReleaseVersion) -> Result<(), CodedError> {
        if version.is_prerelease() && !self.prereleases() {
            return Err(CodedError::new(
                "update.prerelease_off",
                409,
                format!(
                    "{version} is a pre-release, and pre-releases are off on this installation \
                     (the switch on the Updates page, or updates.prereleases in tenko.toml)"
                ),
            ));
        }
        Ok(())
    }
}

/// The code of the status notice for a node that runs a pre-release while pre-releases are
/// off (OPS-30).
pub const PRERELEASES_OFF: &str = "sys.update.prereleases_off";

/// The notice [`PRERELEASES_OFF`] from `updates.prereleases` and the switch; `None` for a
/// final release or both on. Neither is turned on here: the switch is a security setting
/// that a person changes.
/// The audit action of a confirmed attempt, written by the new version.
const CONFIRM_ACTION: &str = "sys.update.confirm";
/// The audit action of a switch back, written by the previous version.
const ROLLBACK_ACTION: &str = "sys.update.rollback";

/// The audit action of an outcome that `running` still has to audit: a confirmation of it,
/// or a switch back to it, not yet `reported`.
fn unaudited(attempt: &Attempt, running: &ReleaseVersion) -> Option<&'static str> {
    if attempt.reported {
        return None;
    }
    match attempt.state {
        probation::State::Confirmed if &attempt.to == running => Some(CONFIRM_ACTION),
        probation::State::RolledBack if &attempt.from == running => Some(ROLLBACK_ACTION),
        _ => None,
    }
}

fn prereleases_notice(inner: &Inner) -> Option<StatusWarning> {
    let running = &inner.env.running;
    let (turn_on, what) = match (inner.section.prereleases, inner.policy.prereleases()) {
        _ if !running.is_prerelease() => return None,
        (true, true) => return None,
        (true, false) => ("switch", "the switch on the Updates page is off"),
        (false, true) => ("config", "updates.prereleases in tenko.toml is false"),
        (false, false) => (
            "both",
            "updates.prereleases in tenko.toml is false and the switch on the Updates page is off",
        ),
    };
    Some(StatusWarning {
        code: PRERELEASES_OFF.to_owned(),
        detail: format!(
            "the server runs the pre-release {running}, but {what}: only a newer final release \
             is offered, no later pre-release"
        ),
        params: [
            ("version".to_owned(), running.to_string()),
            ("turn_on".to_owned(), turn_on.to_owned()),
        ]
        .into_iter()
        .collect(),
    })
}

fn store_error(error: &StoreError) -> CodedError {
    CodedError::new(
        "update.store",
        503,
        format!("the store is unavailable: {error}"),
    )
}

fn blocked(reason: InstallBlock) -> CodedError {
    let name = serde_json::to_value(reason)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default();
    CodedError::new(
        "update.install_blocked",
        409,
        format!("this installation cannot install now: {name}"),
    )
    .with_param("reason", name)
}

/// The settings that the service needs besides its environment.
pub struct Parts {
    /// `[updates]` of `tenko.toml`.
    pub section: UpdatesSection,
    /// The store.
    pub store: Arc<dyn Store>,
    /// The Raft store, for the state copy of the dry run.
    pub raft: Option<RaftStore>,
    /// TGL-23 and step-up.
    pub policy: Arc<dyn Policy>,
    /// The job engine.
    pub engine: JobEngine,
    /// The restart handle of `tenko serve`.
    pub restart: Restart,
    /// Whether the store has more than one voter.
    pub cluster: Box<dyn Fn() -> bool + Send + Sync>,
}

impl Updates {
    /// The service.
    ///
    /// # Errors
    ///
    /// `update.fetch_failed` when the HTTP client cannot be built, `update.source_invalid`
    /// when the pinned release location of `[updates]` is not usable (the configuration
    /// check refuses such a file first).
    pub fn new(env: Environment, parts: Parts) -> Result<Self, CodedError> {
        let pin = parts
            .section
            .pin()
            .map_err(|detail| CodedError::new("update.source_invalid", 500, detail))?;
        let source = Source::new(pin)?;
        let changelog = match parse_changelog(CHANGELOG) {
            Ok(sections) => sections
                .iter()
                .filter_map(tenko_api::dto::release::ChangelogSection::to_release)
                .collect(),
            Err(error) => {
                tracing::warn!(%error, "the compiled-in changelog does not parse");
                Vec::new()
            }
        };
        Ok(Self {
            inner: Arc::new(Inner {
                layout: Layout::new(&env.data_dir),
                env,
                section: parts.section,
                store: parts.store,
                raft: parts.raft,
                policy: parts.policy,
                engine: parts.engine,
                restart: parts.restart,
                source,
                backups: OnceLock::new(),
                check: Mutex::new(CheckState::default()),
                checking: tokio::sync::Mutex::new(()),
                job: Mutex::new(None),
                audited: Mutex::new(None),
                changelog,
                cluster: parts.cluster,
            }),
        })
    }

    /// Registers the steps of the install job.
    pub fn register_steps(&self, engine: &mut JobEngine) {
        steps::register(engine, &self.inner);
    }

    /// Hands the service the backups it takes before an install; the first call wins.
    pub fn set_backups(&self, backups: Arc<dyn Backups>) {
        if self.inner.backups.set(backups).is_err() {
            tracing::debug!("the backup service of the updates was already set");
        }
    }

    /// The age of the newest good backup and whether a recipient is configured; nothing
    /// without a backup service.
    async fn backup_readiness(&self) -> Result<BackupReadiness, CodedError> {
        match self.inner.backups.get() {
            Some(backups) => backups.readiness().await,
            None => Ok(BackupReadiness::default()),
        }
    }

    /// The backup part of the status.
    async fn backup_status(&self) -> PreUpdateBackupStatus {
        let readiness = self.backup_readiness().await.unwrap_or_else(|error| {
            tracing::debug!(code = %error.code, "the backup status could not be read");
            BackupReadiness::default()
        });
        PreUpdateBackupStatus {
            age_seconds: readiness.age_seconds,
            max_age_seconds: BACKUP_MAX_AGE_SECS,
            skip_allowed: skip_allowed(self.inner.policy.profile()),
            recipient: readiness.recipient,
        }
    }

    /// Checks the request's answer about the backup before an install (ADR 0023).
    ///
    /// # Errors
    ///
    /// 409 `update.backup_required` without an answer while no good backup is younger than
    /// the limit, and for `skip` under the Hardened profile; 422 `backup.key.missing` for
    /// `run` without a configured recipient; the store's error.
    async fn backup_plan(&self, answer: Option<PreUpdateBackup>) -> Result<BackupPlan, CodedError> {
        let readiness = self.backup_readiness().await?;
        let required = |skip_refused: bool| {
            let mut error = CodedError::new(
                "update.backup_required",
                409,
                if skip_refused {
                    "this security profile requires a backup before every update: answer with backup \"run\""
                        .to_owned()
                } else if tenko_core::clock::plausible_now().is_err() {
                    "the clock is held, so no backup has an age to trust: answer with backup \"run\" or \"skip\""
                        .to_owned()
                } else {
                    format!(
                        "no good backup is younger than {} minutes: answer with backup \"run\" or \"skip\"",
                        BACKUP_MAX_AGE_SECS / 60
                    )
                },
            )
            .with_param("max_age_seconds", BACKUP_MAX_AGE_SECS.to_string());
            if let Some(age) = readiness.age_seconds {
                error = error.with_param("age_seconds", age.to_string());
            }
            if skip_refused {
                error = error.with_param("skip_allowed", "false");
            }
            error
        };
        match answer {
            Some(PreUpdateBackup::Run) => {
                if self.inner.backups.get().is_none() {
                    return Err(CodedError::new(
                        "update.backup_unavailable",
                        503,
                        "this server has no backup service",
                    ));
                }
                if !readiness.recipient {
                    return Err(CodedError::new(
                        "backup.key.missing",
                        422,
                        "an install cannot take a backup without a recipient in the backup settings; take one with a passphrase on the Backup page first",
                    ));
                }
                Ok(BackupPlan::Run)
            }
            Some(PreUpdateBackup::Skip) => {
                if skip_allowed(self.inner.policy.profile()) {
                    Ok(BackupPlan::Skipped)
                } else {
                    Err(required(true))
                }
            }
            None => match readiness.age_seconds {
                Some(age_seconds) if age_seconds < BACKUP_MAX_AGE_SECS => {
                    Ok(BackupPlan::Recent { age_seconds })
                }
                _ => Err(required(false)),
            },
        }
    }

    fn prereleases(&self) -> bool {
        self.inner.prereleases()
    }

    /// Whether the scheduled check runs, and why not.
    fn check_off(&self) -> Option<CheckOff> {
        if self.inner.section.air_gapped {
            Some(CheckOff::AirGapped)
        } else if !self.inner.policy.policy().check {
            Some(CheckOff::Setting)
        } else {
            None
        }
    }

    /// Runs the scheduled check until `stop`: the first one a minute after the start, then
    /// every `updates.check_interval_hours`.
    pub fn spawn_checks(&self, mut stop: watch::Receiver<bool>) -> JoinHandle<()> {
        let service = self.clone();
        let interval = Duration::from_secs(service.inner.section.check_interval_hours * 3_600);
        tokio::spawn(async move {
            let mut wait = FIRST_CHECK_DELAY;
            loop {
                tokio::select! {
                    _ = stop.wait_for(|stopped| *stopped) => return,
                    () = tokio::time::sleep(wait) => {}
                }
                wait = interval;
                if service.check_off().is_some() {
                    continue;
                }
                if let Err(error) = service.check().await {
                    if service.source_has_answered().await {
                        tracing::warn!(code = %error.code, detail = %error.detail, "the update check failed");
                    } else {
                        tracing::info!(code = %error.code, detail = %error.detail, "the update check failed; no release source has answered yet");
                    }
                }
            }
        })
    }

    /// Whether a release source has answered on this installation: the stored manifest was
    /// fetched, not uploaded. A failed check is a warning only then; before that (a fresh
    /// node, no release published yet) it is expected and logged as a notice. A store that
    /// cannot be read counts as answered, so that the failure is not hidden.
    async fn source_has_answered(&self) -> bool {
        match self.stored_manifest().await {
            Ok(stored) => {
                stored.is_some_and(|(stored, _)| stored.origin == ManifestOrigin::Fetched)
            }
            Err(_) => true,
        }
    }

    /// Asks the source once and stores a changed manifest. One check runs at a time: a check
    /// asked for while one runs returns at once, so parallel requests send no more probes.
    ///
    /// # Errors
    ///
    /// The fetch or store error (also kept for the status).
    pub async fn check(&self) -> Result<(), CodedError> {
        let Ok(_running) = self.inner.checking.try_lock() else {
            return Ok(());
        };
        let result = self.fetch_and_store().await;
        let mut state = self.check_state();
        state.last_checked = Some(Timestamp::now());
        state.last_error = result.as_ref().err().map(|error| error.code.to_string());
        result
    }

    /// Fetches the manifest, adds the release candidate the search finds, and stores it. A
    /// failed search fails the check but still stores the final releases, so a broken or
    /// unreachable candidate never hides a final release (a security fix among them).
    async fn fetch_and_store(&self) -> Result<(), CodedError> {
        let mut manifest = self.inner.source.manifest().await?;
        let probed = if self.prereleases() {
            self.probe_prerelease(&manifest).await
        } else {
            Ok(None)
        };
        if let Ok(Some(release)) = &probed
            && manifest.release(&release.version).is_none()
        {
            // Only the one entry: a final release that came out after the candidate is
            // missing from the candidate's own manifest.
            manifest.releases.push(release.clone());
            manifest.releases.sort_by(|a, b| b.version.cmp(&a.version));
        }
        let ctx = RequestCtx::system(SystemComponent::Api);
        self.store_manifest(&ctx, manifest, ManifestOrigin::Fetched)
            .await?;
        probed.map(drop)
    }

    /// Searches the pinned release location for a pre-release newer than the running version
    /// and the newest final release of `stable`. The rows are the base's own version when the
    /// base is a pre-release, and the next patch, minor and major version; each asks for
    /// `-rc.1`, `-rc.2`, ... (the base's own row from the number after its own) up to
    /// [`MAX_RC`] and ends after two answers "not found" in a row,
    /// so one missing number is crossed. A source not of the release-hosting form is not
    /// searched. The newest entry found is returned with its file URLs resolved against its
    /// own manifest; an entry with a file outside the release prefix is dropped.
    ///
    /// # Errors
    ///
    /// Any answer but a manifest or "not found" fails the check, as for the stable manifest.
    async fn probe_prerelease(
        &self,
        stable: &ReleaseManifest,
    ) -> Result<Option<Release>, CodedError> {
        let running = &self.inner.env.running;
        let base = stable
            .latest(false)
            .map_or(running, |release| (&release.version).max(running));
        let (x, y, z) = (base.major(), base.minor(), base.patch());
        let next = |n: u64| n.saturating_add(1);
        // The base's own row starts after its own `-rc.N`: the numbers up to it are not newer.
        let own_rc = base
            .to_string()
            .rsplit_once("-rc.")
            .and_then(|(_, n)| n.parse::<u64>().ok())
            .unwrap_or(0);
        let own = base
            .is_prerelease()
            .then_some((x, y, z, own_rc.saturating_add(1)));
        let rows =
            own.into_iter()
                .chain([(x, y, next(z), 1), (x, next(y), 0, 1), (next(x), 0, 0, 1)]);
        let pin = self.inner.source.pin();
        let mut found: Option<Release> = None;
        for (major, minor, patch, first) in rows {
            let mut misses = 0;
            for n in first..=MAX_RC {
                let Ok(version) =
                    format!("{major}.{minor}.{patch}-rc.{n}").parse::<ReleaseVersion>()
                else {
                    break;
                };
                let Some(url) = pin.prerelease_source(&version) else {
                    return Ok(found);
                };
                let Some(manifest) = self.inner.source.manifest_at(url.clone()).await? else {
                    misses += 1;
                    if misses == 2 {
                        break;
                    }
                    continue;
                };
                misses = 0;
                let Some(mut release) = manifest.release(&version).cloned() else {
                    continue;
                };
                let resolved = release.assets.iter_mut().try_for_each(|asset| {
                    asset.url = pin.resolve(&url, &asset.url)?.into();
                    Ok::<_, String>(())
                });
                if let Err(detail) = resolved {
                    tracing::warn!(%version, %detail, "a pre-release was found but not offered");
                } else if &release.version > base
                    && found
                        .as_ref()
                        .is_none_or(|newest| release.version > newest.version)
                {
                    found = Some(release);
                }
            }
        }
        Ok(found)
    }

    fn check_state(&self) -> std::sync::MutexGuard<'_, CheckState> {
        self.inner
            .check
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    async fn stored_manifest(
        &self,
    ) -> Result<Option<(StoredManifest, tenko_core::Revision)>, CodedError> {
        let view = self
            .inner
            .store
            .read(ReadConsistency::Local)
            .await
            .map_err(|error| store_error(&error))?;
        view.get_typed(&MANIFEST, &())
            .map_err(|error| store_error(&error))
    }

    /// Both stored manifests. A manifest in `sys.update_manifest` that an earlier version
    /// stored as uploaded is neither: it was accepted without the fresh sign-in an upload
    /// needs now, so it decides nothing until it is uploaded again.
    async fn manifests(&self) -> Result<Manifests, CodedError> {
        let view = self
            .inner
            .store
            .read(ReadConsistency::Local)
            .await
            .map_err(|error| store_error(&error))?;
        let fetched = view
            .get_typed(&MANIFEST, &())
            .map_err(|error| store_error(&error))?
            .map(|(stored, _)| stored)
            .filter(|stored| stored.origin == ManifestOrigin::Fetched);
        let uploaded = view
            .get_typed(&UPLOADED_MANIFEST, &())
            .map_err(|error| store_error(&error))?
            .map(|(stored, _)| stored);
        Ok(Manifests { fetched, uploaded })
    }

    /// Stores `manifest` in the table of its origin unless the stored one has the same
    /// releases; a new one is one `admin` event for the UI. An upload also removes an
    /// uploaded manifest an earlier version left in `sys.update_manifest`.
    async fn store_manifest(
        &self,
        ctx: &RequestCtx,
        manifest: ReleaseManifest,
        origin: ManifestOrigin,
    ) -> Result<(), CodedError> {
        let table = match origin {
            ManifestOrigin::Fetched => &MANIFEST,
            ManifestOrigin::Uploaded => &UPLOADED_MANIFEST,
        };
        let view = self
            .inner
            .store
            .read(ReadConsistency::Local)
            .await
            .map_err(|error| store_error(&error))?;
        let current = view
            .get_typed(table, &())
            .map_err(|error| store_error(&error))?;
        let legacy = match origin {
            ManifestOrigin::Uploaded => view
                .get_typed(&MANIFEST, &())
                .map_err(|error| store_error(&error))?
                .filter(|(stored, _)| stored.origin == ManifestOrigin::Uploaded),
            ManifestOrigin::Fetched => None,
        };
        drop(view);
        if let Some((stored, _)) = &current
            && stored.manifest == manifest
            && stored.origin == origin
            && legacy.is_none()
        {
            return Ok(());
        }
        let latest = manifest
            .latest(self.prereleases())
            .map(|release| release.version.to_string());
        let mut batch = WriteBatch::for_request(ctx);
        batch.expect_typed(table, &(), current.as_ref().map(|(_, revision)| *revision));
        batch
            .put_typed(
                table,
                &(),
                &StoredManifest {
                    manifest,
                    origin,
                    at: ctx.now,
                },
            )
            .map_err(|error| store_error(&error))?;
        if let Some((_, revision)) = legacy {
            batch.expect_typed(&MANIFEST, &(), Some(revision));
            batch.delete_typed(&MANIFEST, &());
        }
        if origin == ManifestOrigin::Uploaded {
            let mut details = AuditDetails::default();
            if let Some(latest) = &latest {
                details.context.insert("latest".to_owned(), latest.clone());
            }
            batch.audit(AuditDraft {
                details,
                source_ip: ctx.source_ip,
                ..AuditDraft::success(AuditAction::from_static("sys.update.manifest"), Vec::new())
            });
        }
        self.inner
            .store
            .propose(batch)
            .await
            .map_err(|error| store_error(&error))?;
        tracing::info!(latest = ?latest, "stored a new release manifest");
        Ok(())
    }

    /// The releases this binary knows notes for: the compiled-in changelog, then the stored
    /// manifests (fetched first) for versions the changelog lacks.
    fn notes_between(
        &self,
        manifests: &[ReleaseManifest],
        from: &ReleaseVersion,
        to: &ReleaseVersion,
    ) -> Vec<Release> {
        let mut releases: Vec<Release> = self
            .inner
            .changelog
            .iter()
            .filter(|release| &release.version > from && &release.version <= to)
            .cloned()
            .collect();
        for manifest in manifests {
            for release in manifest.between(from, to) {
                if !releases
                    .iter()
                    .any(|known| known.version == release.version)
                {
                    releases.push(release.clone());
                }
            }
        }
        releases.sort_by(|a, b| b.version.cmp(&a.version));
        releases
    }

    fn attempt(&self) -> Option<Attempt> {
        probation::read(&self.inner.layout).ok().flatten()
    }

    /// An install runs, or waits for its restart, its confirmation or the audit record of its
    /// outcome. A record that cannot be read may hide one, and the probation may still be
    /// writing its confirmation into it. A newer attempt would replace the record before the
    /// outcome is audited.
    fn in_progress(&self) -> bool {
        let job = *self
            .inner
            .job
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        job.is_some()
            || probation::read(&self.inner.layout).map_or(true, |attempt| {
                attempt.is_some_and(|attempt| {
                    attempt.state == probation::State::Restarting
                        || unaudited(&attempt, &self.inner.env.running).is_some()
                })
            })
    }

    /// The block shared by both install paths.
    fn structural_block(&self) -> Option<InstallBlock> {
        let env = &self.inner.env;
        if env.container {
            Some(InstallBlock::Container)
        } else if (self.inner.cluster)() {
            Some(InstallBlock::Cluster)
        } else if !env.layout {
            Some(InstallBlock::LayoutMissing)
        } else if !env.supervised {
            Some(InstallBlock::Unsupervised)
        } else if self.in_progress() {
            Some(InstallBlock::InProgress)
        } else {
            None
        }
    }

    /// `takeover` while a takeover, revert or restore job is open: an install is refused then.
    /// Open jobs that cannot be read claim no block: the install asks again itself.
    async fn window_block(&self) -> Option<InstallBlock> {
        let store = self.inner.store.as_ref();
        match crate::modules::open_takeovers(store, ReadConsistency::Local).await {
            Ok(open) => (!open.is_empty()).then_some(InstallBlock::Takeover),
            Err(error) => {
                tracing::warn!(%error, "the open takeover jobs cannot be read for the update status");
                None
            }
        }
    }

    /// The status of `GET /system/updates`.
    ///
    /// # Errors
    ///
    /// `update.store` when the store cannot be read.
    pub async fn status_now(&self) -> Result<UpdateStatus, CodedError> {
        let inner = &self.inner;
        let env = &inner.env;
        let manifests = self.manifests().await?;
        let backup = self.backup_status().await;
        let window = self.window_block().await;
        let prereleases = self.prereleases();
        let offered = |release: &&Release| {
            release.version > env.running && (prereleases || !release.version.is_prerelease())
        };
        // Both manifests feed the notes and the releases an upload may install.
        let releases: Vec<Release> = manifests
            .releases()
            .into_iter()
            .filter(offered)
            .cloned()
            .collect();
        // What an install from the source may take: the fetched manifest only.
        let fetched = manifests.fetched.as_ref().map(|stored| &stored.manifest);
        let source_releases: Vec<&Release> = fetched
            .map(|manifest| manifest.newer_than(&env.running, prereleases))
            .unwrap_or_default();
        let latest = fetched
            .or_else(|| manifests.uploaded.as_ref().map(|stored| &stored.manifest))
            .and_then(|manifest| manifest.latest(prereleases))
            .map(|release| release.version.clone());
        let policy = inner.policy.policy();
        let off = self.check_off();
        let check_state = self.check_state();
        let check = UpdateCheck {
            enabled: off.is_none(),
            off_reason: off,
            source: inner.source.url().to_owned(),
            interval_hours: u32::try_from(inner.section.check_interval_hours).unwrap_or(u32::MAX),
            last_checked: check_state.last_checked,
            last_error: check_state.last_error.clone(),
            prereleases: inner.policy.prereleases(),
            prereleases_allowed: inner.section.prereleases,
            prerelease_notice: prereleases_notice(inner),
        };
        drop(check_state);
        let newest = source_releases.first();
        let structural = self.structural_block().or(window);
        let from_source_blocked = structural
            .or_else(|| (!policy.install.allows_download()).then_some(InstallBlock::UploadOnly))
            .or_else(|| inner.section.air_gapped.then_some(InstallBlock::AirGapped))
            .or_else(|| fetched.is_none().then_some(InstallBlock::NotFetched))
            .or_else(|| newest.is_none().then_some(InstallBlock::UpToDate))
            .or_else(|| {
                // No release of the fetched manifest has a file for this platform at all, or
                // only the newest one lacks it.
                let published = fetched.is_some_and(|manifest| {
                    manifest
                        .releases
                        .iter()
                        .any(|release| release.asset(&env.platform).is_some())
                });
                newest
                    .is_some_and(|release| release.asset(&env.platform).is_none())
                    .then_some(if published {
                        InstallBlock::NoAsset
                    } else {
                        InstallBlock::UnsupportedPlatform
                    })
            });
        let pull_command = env.container.then(|| {
            let tag = latest
                .as_ref()
                .map_or_else(|| "latest".to_owned(), ToString::to_string);
            format!("docker pull {}:{tag}", inner.section.image)
        });
        Ok(UpdateStatus {
            running: env.running.clone(),
            format: super::migrations::CURRENT,
            platform: env.platform.clone(),
            update_available: !releases.is_empty(),
            security: releases.iter().any(|release| release.security),
            requires_action: releases.iter().any(|release| release.requires_action),
            latest,
            manifest: manifests.newest().map(|stored| ManifestInfo {
                origin: stored.origin,
                at: stored.at,
                releases: stored.manifest.releases.len(),
            }),
            releases,
            check,
            install: InstallAbility {
                policy: match policy.install {
                    UpdateInstall::Ui => InstallPolicy::Ui,
                    UpdateInstall::UiStepUp => InstallPolicy::UiStepUp,
                    UpdateInstall::UploadOnly => InstallPolicy::UploadOnly,
                },
                step_up: policy.install.needs_step_up(),
                from_source: from_source_blocked.is_none(),
                from_source_blocked,
                upload: structural.is_none(),
                upload_blocked: structural,
                pull_command,
                ready_timeout_secs: inner.section.ready_timeout_secs,
                backup,
            },
            attempt: self.attempt().map(|attempt| attempt.to_dto()),
        })
    }

    /// The release and asset of `version` for this platform, newer than the running one: for
    /// an install from the source from the fetched manifest only, for an upload from the
    /// uploaded manifest and then the fetched one.
    async fn release_for(
        &self,
        version: &ReleaseVersion,
        lookup: Lookup,
    ) -> Result<(Release, ReleaseAsset), CodedError> {
        let manifests = self.manifests().await?;
        let find = |stored: Option<&StoredManifest>| {
            stored.and_then(|stored| stored.manifest.release(version).cloned())
        };
        let release = match lookup {
            Lookup::Source => find(manifests.fetched.as_ref()),
            Lookup::Upload => {
                find(manifests.uploaded.as_ref()).or_else(|| find(manifests.fetched.as_ref()))
            }
        }
        .ok_or_else(|| {
            let detail = match lookup {
                Lookup::Source if find(manifests.uploaded.as_ref()).is_some() => format!(
                    "the manifest fetched from the release source has no version {version}; \
                     an uploaded manifest serves only uploaded release files"
                ),
                Lookup::Source => {
                    format!("the manifest fetched from the release source has no version {version}")
                }
                Lookup::Upload => format!("the release manifest has no version {version}"),
            };
            CodedError::new("update.version_unknown", 400, detail)
        })?;
        self.inner.require_allowed(&release.version)?;
        if release.version <= self.inner.env.running {
            return Err(CodedError::new(
                "update.not_newer",
                400,
                format!(
                    "{version} is not newer than the running version {}",
                    self.inner.env.running
                ),
            ));
        }
        let asset = release
            .asset(&self.inner.env.platform)
            .cloned()
            .ok_or_else(|| blocked(InstallBlock::NoAsset))?;
        Ok((release, asset))
    }

    async fn require_admin_policy(&self, ctx: &RequestCtx) -> Result<UpdatePolicy, CodedError> {
        let policy = self.inner.policy.policy();
        if policy.install.needs_step_up() {
            self.inner.policy.require_fresh(ctx).await?;
        }
        Ok(policy)
    }

    /// Submits the install job, pinned to this controller (it downloaded or received the
    /// release and switches its own binary), and follows it.
    async fn start_job(
        &self,
        ctx: &RequestCtx,
        version: ReleaseVersion,
        asset: ReleaseAsset,
        fetch: bool,
        plan: BackupPlan,
    ) -> Result<InstallStarted, CodedError> {
        let mut spec = steps::job_spec(
            &version,
            &asset,
            fetch,
            plan == BackupPlan::Run,
            self.inner.section.ready_timeout_secs,
        )?;
        spec.node = Some(self.inner.env.node);
        self.audit_install(ctx, &version, &asset, fetch, plan)
            .await?;
        let job_id = self
            .inner
            .engine
            .submit(spec, ctx)
            .await
            .map_err(|error| CodedError::from_coded(&error))?;
        *self
            .inner
            .job
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(job_id);
        let installing = Attempt {
            state: probation::State::Installing,
            ..Attempt::restarting(
                self.inner.env.running.clone(),
                version.clone(),
                Some(job_id),
                self.inner.section.ready_timeout_secs,
            )
        };
        if let Err(error) = probation::write(&self.inner.layout, &installing) {
            tracing::warn!(%error, "cannot record the install attempt");
        }
        let service = self.clone();
        let target = version.clone();
        tokio::spawn(async move { service.follow(job_id, target).await });
        tracing::info!(%version, job = %job_id, "the install job started");
        Ok(InstallStarted { job_id, version })
    }

    /// Writes `sys.update.install` before the job is submitted: who started which install,
    /// from where (for an install from the source the URL of the file, resolved), the SHA-256
    /// the file must have, and what was decided about the backup before it (`recent` with its
    /// age, `run`, or `skipped`). An install whose record cannot be written does not start.
    async fn audit_install(
        &self,
        ctx: &RequestCtx,
        version: &ReleaseVersion,
        asset: &ReleaseAsset,
        fetch: bool,
        plan: BackupPlan,
    ) -> Result<(), CodedError> {
        let mut details = AuditDetails::default();
        let context = &mut details.context;
        context.insert("version".to_owned(), version.to_string());
        context.insert(
            "from".to_owned(),
            if fetch { "source" } else { "upload" }.to_owned(),
        );
        if fetch {
            context.insert("url".to_owned(), self.inner.source.asset_url(asset)?);
        }
        context.insert("sha256".to_owned(), asset.sha256.clone());
        context.insert("backup".to_owned(), plan.as_str().to_owned());
        if let BackupPlan::Recent { age_seconds } = plan {
            context.insert("backup_age_seconds".to_owned(), age_seconds.to_string());
        }
        let mut batch = WriteBatch::for_request(ctx);
        batch.audit(AuditDraft {
            details,
            source_ip: ctx.source_ip,
            ..AuditDraft::success(AuditAction::from_static(INSTALL_AUDIT), Vec::new())
        });
        self.inner
            .store
            .propose(batch)
            .await
            .map_err(|error| store_error(&error))?;
        if plan == BackupPlan::Skipped {
            tracing::warn!(%version, by = %ctx.principal.subject(), "an install starts without a backup first");
        }
        Ok(())
    }

    /// Waits for the install job; restarts into the new version when it succeeded.
    async fn follow(&self, job: JobId, version: ReleaseVersion) {
        let state = loop {
            match self.inner.engine.job(job).await {
                Ok(found) if found.state.is_terminal() => break Some(found),
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "cannot read the install job");
                    break None;
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        *self
            .inner
            .job
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        match state {
            Some(found) if found.state == JobState::Succeeded => {
                tokio::time::sleep(RESTART_DELAY).await;
                self.inner
                    .restart
                    .request(format!("the update to {version} is installed"));
            }
            Some(found) => {
                let step = found
                    .steps
                    .iter()
                    .find(|step| matches!(step.state, StepState::Failed { .. }))
                    .map(|step| step.kind.to_string());
                tracing::warn!(
                    %version,
                    job = %job,
                    state = ?found.state,
                    step = step.as_deref().unwrap_or("-"),
                    code = found.error.as_ref().map_or("-", |error| &*error.code),
                    detail = found.error.as_ref().map_or("-", |error| error.detail.as_str()),
                    "the install job did not succeed; the running version stays"
                );
                let reason = found.error.map_or_else(
                    || "update.job_failed".to_owned(),
                    |error| error.code.to_string(),
                );
                let attempt = Attempt {
                    state: probation::State::Failed,
                    reason: Some(reason),
                    job_id: Some(job),
                    ..Attempt::restarting(
                        self.inner.env.running.clone(),
                        version,
                        Some(job),
                        self.inner.section.ready_timeout_secs,
                    )
                };
                // A switch that is in force leaves its own record; never overwrite it.
                if self.attempt().is_none_or(|current| {
                    current.state != probation::State::Restarting || !self.switched_to(&current.to)
                }) && let Err(error) = probation::write(&self.inner.layout, &attempt)
                {
                    tracing::warn!(%error, "cannot record the failed install");
                }
            }
            None => {}
        }
    }

    /// What the update service does at every start: follows an install job that a restart
    /// interrupted, then audits the last attempt's outcome ([`Updates::report_outcome`]),
    /// every 5 s until it is done or `stop`: a confirmation that the probation writes late is
    /// audited without a restart.
    pub async fn at_start(&self, stop: watch::Receiver<bool>) {
        self.at_start_every(stop, OUTCOME_RETRY).await;
    }

    async fn at_start_every(&self, mut stop: watch::Receiver<bool>, retry: Duration) {
        self.resume_install().await;
        while !self.report_outcome().await {
            tokio::select! {
                _ = stop.wait_for(|stopped| *stopped) => return,
                () = tokio::time::sleep(retry) => {}
            }
        }
    }

    /// The job engine resumes an install job pinned to this node after a restart, but its
    /// follower lived in the process that ended: without a new one, nothing would restart
    /// into the new version when the job succeeds. Follows the job that this version
    /// started, of a record in state `installing`, or in state `restarting` whose switch did
    /// not move `current` before the process ended.
    async fn resume_install(&self) {
        let Some(attempt) = self.attempt() else {
            return;
        };
        let Some(job) = attempt.job_id else {
            return;
        };
        let unfinished = match attempt.state {
            probation::State::Installing => true,
            probation::State::Restarting => !self.switched_to(&attempt.to),
            _ => false,
        };
        if !unfinished || attempt.from != self.inner.env.running {
            return;
        }
        *self
            .inner
            .job
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(job);
        tracing::info!(version = %attempt.to, %job, "following the install job again after a restart");
        self.follow(job, attempt.to).await;
    }

    /// Whether `current` points at `version`: the switch of an install to it is in force.
    fn switched_to(&self, version: &ReleaseVersion) -> bool {
        self.inner.layout.current().as_ref() == Some(version)
    }

    /// Writes the audit record of the last attempt's outcome once, from the version that
    /// runs after it (the new one when confirmed, the previous one when switched back).
    /// Returns `false` while something is left to do: this version's confirmation is not on
    /// disk yet, the record cannot be read, or the audit record or its mark could not be
    /// written. No newer attempt replaces the record meanwhile: an install is refused while
    /// the outcome is not marked ([`Updates::in_progress`]).
    pub async fn report_outcome(&self) -> bool {
        let layout = &self.inner.layout;
        let running = &self.inner.env.running;
        let mut attempt = match probation::read(layout) {
            Ok(Some(attempt)) => attempt,
            Ok(None) => return true,
            Err(_) => return false,
        };
        if attempt.state == probation::State::Restarting && &attempt.to == running {
            return false;
        }
        let Some(action) = unaudited(&attempt, running) else {
            return true;
        };
        let audited = *self
            .inner
            .audited
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if audited != Some(attempt.at) {
            let mut details = AuditDetails::default();
            details
                .context
                .insert("from".to_owned(), attempt.from.to_string());
            details
                .context
                .insert("to".to_owned(), attempt.to.to_string());
            if let Some(reason) = &attempt.reason {
                details.context.insert("reason".to_owned(), reason.clone());
            }
            if let Some(job) = attempt.job_id {
                details.context.insert("job".to_owned(), job.to_string());
            }
            let mut batch =
                WriteBatch::new(Principal::system(SystemComponent::Jobs), Timestamp::now());
            batch.audit(AuditDraft {
                details,
                ..AuditDraft::success(AuditAction::from_static(action), Vec::new())
            });
            if let Err(error) = self.inner.store.propose(batch).await {
                tracing::warn!(%error, "cannot audit the update outcome");
                return false;
            }
            *self
                .inner
                .audited
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(attempt.at);
        }
        attempt.reported = true;
        if let Err(error) = probation::write(layout, &attempt) {
            tracing::warn!(%error, "cannot mark the update outcome as reported");
            return false;
        }
        if attempt.state == probation::State::Confirmed {
            let removed = layout.prune(self.inner.section.keep_versions);
            if !removed.is_empty() {
                tracing::info!(?removed, "removed old installed versions");
            }
        }
        true
    }

    async fn upload_now(
        &self,
        ctx: &RequestCtx,
        query: UploadQuery,
        mut body: UploadBody,
    ) -> Result<InstallStarted, CodedError> {
        let version = query.version;
        self.require_admin_policy(ctx).await?;
        refuse_in_window(self.inner.store.as_ref()).await?;
        if let Some(block) = self.structural_block() {
            return Err(blocked(block));
        }
        let (_, asset) = self.release_for(&version, Lookup::Upload).await?;
        // Answered before a byte of the file is read.
        let plan = self.backup_plan(query.backup).await?;
        let part = self
            .inner
            .layout
            .prepare_staged(&version)
            .map_err(|error| CodedError::new("update.io", 500, error.to_string()))?;
        let mut writer = StagedWriter::create(&part, asset.size)?;
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|error| {
                let _ = std::fs::remove_file(&part);
                CodedError::new(
                    "update.upload_failed",
                    400,
                    format!("the upload broke off: {error}"),
                )
            })?;
            writer.write(&chunk)?;
        }
        let staged = writer.finish()?;
        if let Err(error) = steps::matches(&staged, &asset) {
            let _ = std::fs::remove_file(&part);
            return Err(error);
        }
        let mut details = AuditDetails::default();
        details
            .context
            .insert("version".to_owned(), version.to_string());
        details
            .context
            .insert("sha256".to_owned(), staged.sha256.clone());
        let mut batch = WriteBatch::for_request(ctx);
        batch.audit(AuditDraft {
            details,
            source_ip: ctx.source_ip,
            ..AuditDraft::success(AuditAction::from_static("sys.update.upload"), Vec::new())
        });
        self.inner
            .store
            .propose(batch)
            .await
            .map_err(|error| store_error(&error))?;
        self.start_job(ctx, version, asset, false, plan).await
    }
}

impl UpdateService for Updates {
    fn status<'a>(
        &'a self,
        _ctx: &'a RequestCtx,
    ) -> BoxFuture<'a, Result<UpdateStatus, CodedError>> {
        Box::pin(self.status_now())
    }

    fn check_now<'a>(
        &'a self,
        _ctx: &'a RequestCtx,
    ) -> BoxFuture<'a, Result<UpdateStatus, CodedError>> {
        Box::pin(async move {
            if let Some(off) = self.check_off() {
                let reason = serde_json::to_value(off)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_default();
                return Err(CodedError::new(
                    "update.check_off",
                    409,
                    "the update check is off on this installation",
                )
                .with_param("reason", reason));
            }
            self.check().await?;
            self.status_now().await
        })
    }

    fn put_manifest<'a>(
        &'a self,
        ctx: &'a RequestCtx,
        manifest: ReleaseManifest,
    ) -> BoxFuture<'a, Result<UpdateStatus, CodedError>> {
        Box::pin(async move {
            // The manifest decides which digest an uploaded file must have, so storing one
            // needs what installing needs: a fresh sign-in where TGL-23 asks for one.
            self.require_admin_policy(ctx).await?;
            self.store_manifest(ctx, manifest, ManifestOrigin::Uploaded)
                .await?;
            self.status_now().await
        })
    }

    fn install<'a>(
        &'a self,
        ctx: &'a RequestCtx,
        request: InstallRequest,
    ) -> BoxFuture<'a, Result<InstallStarted, CodedError>> {
        Box::pin(async move {
            let version = request.version;
            let policy = self.require_admin_policy(ctx).await?;
            refuse_in_window(self.inner.store.as_ref()).await?;
            if let Some(block) = self.structural_block() {
                return Err(blocked(block));
            }
            if !policy.install.allows_download() {
                return Err(blocked(InstallBlock::UploadOnly));
            }
            if self.inner.section.air_gapped {
                return Err(blocked(InstallBlock::AirGapped));
            }
            let (_, asset) = self.release_for(&version, Lookup::Source).await?;
            // The URL is checked against the pinned source before anything starts.
            self.inner.source.asset_url(&asset)?;
            let plan = self.backup_plan(request.backup).await?;
            self.start_job(ctx, version, asset, true, plan).await
        })
    }

    fn upload<'a>(
        &'a self,
        ctx: &'a RequestCtx,
        query: UploadQuery,
        body: UploadBody,
    ) -> BoxFuture<'a, Result<InstallStarted, CodedError>> {
        Box::pin(self.upload_now(ctx, query, body))
    }

    fn whats_new<'a>(&'a self, ctx: &'a RequestCtx) -> BoxFuture<'a, Result<WhatsNew, CodedError>> {
        Box::pin(async move {
            let running = self.inner.env.running.clone();
            let Some(user) = ctx.principal.user() else {
                return Ok(WhatsNew {
                    running,
                    last_seen: None,
                    show: false,
                    releases: Vec::new(),
                });
            };
            let view = self
                .inner
                .store
                .read(ReadConsistency::Local)
                .await
                .map_err(|error| store_error(&error))?;
            let last_seen = view
                .get_typed(&SEEN, &user)
                .map_err(|error| store_error(&error))?
                .map(|(seen, _)| seen.version);
            let mut manifests = Vec::new();
            for table in [&MANIFEST, &UPLOADED_MANIFEST] {
                if let Some((stored, _)) = view
                    .get_typed(table, &())
                    .map_err(|error| store_error(&error))?
                {
                    manifests.push(stored.manifest);
                }
            }
            drop(view);
            let show = last_seen.as_ref().is_some_and(|seen| seen < &running);
            let releases = match (&last_seen, show) {
                (Some(seen), true) => self.notes_between(&manifests, seen, &running),
                _ => Vec::new(),
            };
            Ok(WhatsNew {
                running,
                last_seen,
                show,
                releases,
            })
        })
    }

    fn mark_seen<'a>(&'a self, ctx: &'a RequestCtx) -> BoxFuture<'a, Result<(), CodedError>> {
        Box::pin(async move {
            let Some(user) = ctx.principal.user() else {
                return Ok(());
            };
            let mut batch = WriteBatch::for_request(ctx);
            batch
                .put_typed(
                    &SEEN,
                    &user,
                    &Seen {
                        version: self.inner.env.running.clone(),
                        at: ctx.now,
                    },
                )
                .map_err(|error| store_error(&error))?;
            self.inner
                .store
                .propose(batch)
                .await
                .map(drop)
                .map_err(|error| store_error(&error))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
    };

    use tenko_api::dto::release::{ReleaseAsset, ReleaseManifest};
    use tenko_core::{
        AuthStrength, SessionId,
        migrate::{
            codes::TAKEOVER_RUNNING,
            jobs::{HOLDING, TAKEOVER},
        },
    };
    use tenko_jobs::EngineConfig;
    use tenko_migrate::takeover::start::START_LOCK;
    use tenko_store::MemStore;

    use super::{super::layout::CURRENT, *};

    struct FixedPolicy {
        policy: UpdatePolicy,
        fresh: bool,
        /// TGL-45, which a test may turn while the service runs.
        prereleases: AtomicBool,
    }

    impl FixedPolicy {
        fn new(install: UpdateInstall, fresh: bool) -> Arc<Self> {
            Arc::new(Self {
                policy: UpdatePolicy::new(install),
                fresh,
                prereleases: AtomicBool::new(false),
            })
        }

        fn switch(&self, on: bool) {
            self.prereleases.store(on, Ordering::Relaxed);
        }
    }

    impl Policy for FixedPolicy {
        fn policy(&self) -> UpdatePolicy {
            self.policy
        }

        fn prereleases(&self) -> bool {
            self.prereleases.load(Ordering::Relaxed)
        }

        /// The profile whose TGL-23 value the install mode is.
        fn profile(&self) -> Profile {
            match self.policy.install {
                UpdateInstall::Ui => Profile::Home,
                UpdateInstall::UiStepUp => Profile::Standard,
                UpdateInstall::UploadOnly => Profile::Hardened,
            }
        }

        fn require_fresh<'a>(
            &'a self,
            _ctx: &'a RequestCtx,
        ) -> BoxFuture<'a, Result<(), CodedError>> {
            Box::pin(async move {
                if self.fresh {
                    Ok(())
                } else {
                    Err(CodedError::new(
                        "auth.step_up_required",
                        403,
                        "a fresh sign-in is needed",
                    ))
                }
            })
        }
    }

    fn version(text: &str) -> ReleaseVersion {
        text.parse().expect("version")
    }

    fn environment(running: &str) -> Environment {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let data_dir = std::env::temp_dir().join(format!(
            "tenko-updates-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        // A process id comes back on Windows: a directory left by an earlier test process
        // would hand this test its attempt record.
        let _ = std::fs::remove_dir_all(&data_dir);
        Environment {
            data_dir,
            node: NodeId(1),
            running: version(running),
            platform: "linux-x86_64".to_owned(),
            supervised: true,
            container: false,
            layout: true,
            config_file: None,
        }
    }

    fn service_with(
        store: &Arc<MemStore>,
        env: Environment,
        install: UpdateInstall,
        fresh: bool,
        section: UpdatesSection,
    ) -> Updates {
        build(store, env, section, FixedPolicy::new(install, fresh), false)
    }

    /// A service with the policy `policy`, which the test keeps to turn TGL-45.
    fn build(
        store: &Arc<MemStore>,
        env: Environment,
        section: UpdatesSection,
        policy: Arc<FixedPolicy>,
        cluster: bool,
    ) -> Updates {
        build_on(
            Arc::clone(store) as Arc<dyn Store>,
            env,
            section,
            policy,
            cluster,
        )
    }

    fn build_on(
        store_dyn: Arc<dyn Store>,
        env: Environment,
        section: UpdatesSection,
        policy: Arc<FixedPolicy>,
        cluster: bool,
    ) -> Updates {
        let engine = JobEngine::new(Arc::clone(&store_dyn), EngineConfig::default());
        Updates::new(
            env,
            Parts {
                section,
                store: store_dyn,
                raft: None,
                policy,
                engine,
                restart: Restart::new(),
                cluster: Box::new(move || cluster),
            },
        )
        .expect("service")
    }

    fn section() -> UpdatesSection {
        UpdatesSection {
            source_url: "http://127.0.0.1:9/releases.json".to_owned(),
            ..UpdatesSection::default()
        }
    }

    fn service(store: &Arc<MemStore>, install: UpdateInstall, fresh: bool) -> Updates {
        service_with(store, environment("0.1.0"), install, fresh, section())
    }

    /// A release of `text` with one file for `linux-x86_64`, named and addressed relatively.
    fn release(text: &str, security: bool, notes: &str) -> Release {
        Release {
            version: version(text),
            date: "2026-11-01".to_owned(),
            notes: notes.to_owned(),
            security,
            requires_action: false,
            action: None,
            format: Some(1),
            assets: vec![ReleaseAsset {
                platform: "linux-x86_64".to_owned(),
                name: format!("tenko-{text}-linux-x86_64"),
                url: format!("tenko-{text}-linux-x86_64"),
                sha256: "a".repeat(64),
                size: 1_024,
                signature: None,
            }],
            image: None,
        }
    }

    fn manifest_of(releases: Vec<Release>) -> ReleaseManifest {
        ReleaseManifest {
            schema: 1,
            project: "tenko".to_owned(),
            releases,
        }
    }

    fn manifest() -> ReleaseManifest {
        manifest_of(vec![
            release("0.2.0", true, "### Security\n\n- A fix."),
            release("0.1.0", false, "### Added\n\n- The first release."),
        ])
    }

    fn admin() -> RequestCtx {
        RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: AuthStrength::Password,
            delegation: None,
        })
    }

    /// The backups of a test: an age, a recipient, and whether a backup fails.
    #[derive(Default)]
    struct FakeBackups {
        age: Mutex<Option<u64>>,
        recipient: bool,
        fail: bool,
        /// The versions backed up before, with whether the request carried an
        /// idempotency key.
        runs: Mutex<Vec<(String, bool)>>,
    }

    impl Backups for FakeBackups {
        fn readiness(&self) -> BoxFuture<'_, Result<BackupReadiness, CodedError>> {
            Box::pin(async move {
                Ok(BackupReadiness {
                    age_seconds: *self.age.lock().expect("lock"),
                    recipient: self.recipient,
                })
            })
        }

        fn run_before_update<'a>(
            &'a self,
            ctx: &'a RequestCtx,
            version: &'a ReleaseVersion,
        ) -> BoxFuture<'a, Result<BackupRunView, CodedError>> {
            Box::pin(async move {
                self.runs
                    .lock()
                    .expect("lock")
                    .push((version.to_string(), ctx.idempotency.is_some()));
                if self.fail {
                    return Err(CodedError::new("backup.io", 500, "the disk is full"));
                }
                *self.age.lock().expect("lock") = Some(0);
                Ok(BackupRunView {
                    id: uuid::Uuid::nil(),
                    outcome: tenko_api::dto::backup::BackupOutcome::Succeeded,
                    reason: tenko_api::dto::backup::BackupReason::BeforeUpdate,
                    before_update: Some(version.clone()),
                    node: 1,
                    target_dir: "/var/lib/tenko/backups".to_owned(),
                    file: Some("tenko-backup-20261026T080000Z-n1.tkbk".to_owned()),
                    bytes: Some(1),
                    revision: None,
                    slots: vec!["recipient".to_owned()],
                    started_at: Timestamp::now(),
                    finished_at: Timestamp::now(),
                    by: ctx.principal.subject(),
                    job: None,
                    error: None,
                })
            })
        }
    }

    fn with_backups(updates: &Updates, backups: FakeBackups) -> Arc<FakeBackups> {
        let backups = Arc::new(backups);
        updates.set_backups(Arc::clone(&backups) as Arc<dyn Backups>);
        backups
    }

    fn aged(age: Option<u64>) -> FakeBackups {
        FakeBackups {
            age: Mutex::new(age),
            recipient: true,
            ..FakeBackups::default()
        }
    }

    fn request(text: &str, backup: Option<PreUpdateBackup>) -> InstallRequest {
        InstallRequest {
            version: version(text),
            backup,
        }
    }

    /// The context of the newest `sys.update.install` record and its actor.
    async fn install_audit(store: &Arc<MemStore>) -> Option<(BTreeMap<String, String>, String)> {
        let view = store.read(ReadConsistency::Local).await.expect("view");
        view.scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            100,
            true,
        )
        .expect("audit")
        .into_iter()
        .find(|(_, record, _)| record.draft.action.as_str() == INSTALL_AUDIT)
        .map(|(_, record, _)| (record.draft.details.context, record.principal.subject()))
    }

    fn job_steps(job: &tenko_jobs::Job) -> Vec<String> {
        job.spec
            .steps
            .iter()
            .map(|step| step.kind.as_str().to_owned())
            .collect()
    }

    #[test]
    fn the_compiled_in_changelog_parses() {
        let sections = parse_changelog(CHANGELOG).expect("CHANGELOG.md parses");
        // Right after a release cut the Unreleased section is empty, so it is the running
        // version's section that must list changes.
        let running: ReleaseVersion = env!("CARGO_PKG_VERSION")
            .parse()
            .expect("the crate's version is a release version");
        let own = sections
            .iter()
            .find(|section| section.version.as_ref() == Some(&running))
            .expect("CHANGELOG.md has the running version's section");
        assert!(
            own.entries > 0,
            "the running version's section lists changes"
        );
    }

    /// An attempt record that cannot be read may hide a pending update: both installs are
    /// refused as in progress, until the file is moved aside.
    #[tokio::test]
    async fn an_unreadable_attempt_record_is_an_install_in_progress() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        fetched(&updates, manifest()).await;
        let root = updates.inner.layout.root().to_path_buf();
        std::fs::create_dir_all(&root).expect("root");
        std::fs::write(root.join(probation::ATTEMPT_FILE), b"{ not json").expect("record");
        let status = updates.status_now().await.expect("status");
        assert_eq!(
            (
                status.install.from_source_blocked,
                status.install.upload_blocked
            ),
            (
                Some(InstallBlock::InProgress),
                Some(InstallBlock::InProgress)
            )
        );
        // The repair of docs/upgrades.md: the file moved aside, nothing is pending.
        let record = root.join(probation::ATTEMPT_FILE);
        std::fs::rename(&record, record.with_extension("json.damaged")).expect("move aside");
        let status = updates.status_now().await.expect("status");
        assert_ne!(
            status.install.upload_blocked,
            Some(InstallBlock::InProgress)
        );
        assert!(matches!(
            probation::on_start(&updates.inner.env.data_dir, &version("0.1.0")).expect("start"),
            probation::StartAction::Normal
        ));
    }

    /// A confirmation written by the probation's own retry is audited once, also when the mark
    /// in the record must be written again.
    #[tokio::test]
    async fn a_confirmation_written_late_is_audited_once() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        let (data, layout) = (&updates.inner.env.data_dir, &updates.inner.layout);
        let attempt = probation::Attempt::restarting(version("0.0.9"), version("0.1.0"), None, 180);
        probation::write(layout, &attempt).expect("record");
        let probation::StartAction::Probation(on) =
            probation::on_start(data, &version("0.1.0")).expect("start")
        else {
            panic!("probation");
        };
        let block = layout
            .root()
            .join(format!("{}.part", probation::ATTEMPT_FILE));
        std::fs::create_dir_all(&block).expect("block");
        assert!(on.confirm());
        updates.report_outcome().await;
        assert_eq!(confirm_audits(&store).await, 0, "not on disk yet");
        std::fs::remove_dir_all(&block).expect("unblock");
        assert!(on.write_confirmation(), "written");
        // The mark cannot be written: the retries write no second audit record.
        std::fs::create_dir_all(&block).expect("block");
        for _ in 0..2 {
            assert!(!updates.report_outcome().await, "the mark is not on disk");
        }
        assert_eq!(confirm_audits(&store).await, 1);
        std::fs::remove_dir_all(&block).expect("unblock");
        for _ in 0..2 {
            assert!(updates.report_outcome().await, "done");
        }
        assert_eq!(confirm_audits(&store).await, 1);
        assert!(updates.attempt().expect("record").reported);
    }

    /// The `sys.update.confirm` records in the audit log.
    async fn confirm_audits(store: &Arc<MemStore>) -> usize {
        let view = store.read(ReadConsistency::Local).await.expect("view");
        view.scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            100,
            true,
        )
        .expect("audit")
        .into_iter()
        .filter(|(_, record, _)| record.draft.action.as_str() == "sys.update.confirm")
        .count()
    }

    /// A confirmation that the probation writes late is audited without a restart, before
    /// the next install may replace the record.
    #[tokio::test]
    async fn a_late_confirmation_is_audited_before_the_next_install() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        fetched(&updates, manifest()).await;
        let (data, layout) = (&updates.inner.env.data_dir, &updates.inner.layout);
        let attempt = probation::Attempt::restarting(version("0.0.9"), version("0.1.0"), None, 180);
        probation::write(layout, &attempt).expect("record");
        let probation::StartAction::Probation(on) =
            probation::on_start(data, &version("0.1.0")).expect("start")
        else {
            panic!("probation");
        };
        let block = layout
            .root()
            .join(format!("{}.part", probation::ATTEMPT_FILE));
        std::fs::create_dir_all(&block).expect("block");
        assert!(on.confirm());
        let (stop, stopped) = watch::channel(false);
        let start = tokio::spawn({
            let updates = updates.clone();
            async move {
                updates
                    .at_start_every(stopped, Duration::from_millis(1))
                    .await;
            }
        });
        std::fs::remove_dir_all(&block).expect("unblock");
        assert!(on.write_confirmation(), "written");
        // The next install, before any restart: it may start once nothing is in progress.
        tenko_core::testing::wait_until_async("the install is allowed again", async || {
            updates
                .status_now()
                .await
                .expect("status")
                .install
                .from_source_blocked
                != Some(InstallBlock::InProgress)
        })
        .await;
        let next = probation::Attempt::restarting(version("0.1.0"), version("0.2.0"), None, 180);
        probation::write(layout, &next).expect("the next switch");
        assert_eq!(confirm_audits(&store).await, 1);
        tokio::time::timeout(Duration::from_secs(10), start)
            .await
            .expect("the start's audit ends once it is written")
            .expect("task");
        assert_eq!(
            probation::read(layout).expect("read"),
            Some(next),
            "the next record stays"
        );
        drop(stop);
    }

    #[tokio::test]
    async fn a_stored_manifest_offers_the_newer_release() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        let empty = updates.status_now().await.expect("status");
        assert!(!empty.update_available);
        assert_eq!(
            empty.install.from_source_blocked,
            Some(InstallBlock::NotFetched)
        );
        assert!(empty.manifest.is_none());

        let ctx = admin();
        updates
            .put_manifest(&ctx, manifest())
            .await
            .expect("upload");
        let revision = store.status().revision;
        updates.put_manifest(&ctx, manifest()).await.expect("again");
        assert_eq!(
            store.status().revision,
            revision,
            "the same manifest is not written twice"
        );
        let status = updates.status_now().await.expect("status");
        assert!(status.update_available);
        assert!(status.security);
        assert_eq!(status.latest, Some(version("0.2.0")));
        assert_eq!(
            status.releases.len(),
            1,
            "only releases newer than the running one"
        );
        assert_eq!(
            status.install.from_source_blocked,
            Some(InstallBlock::NotFetched),
            "an uploaded manifest serves uploads only"
        );
        assert!(status.install.upload);
        assert!(!status.install.step_up);
        assert_eq!(
            status.manifest.map(|info| info.origin),
            Some(ManifestOrigin::Uploaded)
        );
        fetched(&updates, manifest()).await;
        let status = updates.status_now().await.expect("status");
        assert!(status.install.from_source, "{:?}", status.install);
        assert_eq!(status.releases.len(), 1, "each version once");
    }

    #[tokio::test]
    async fn a_failed_check_is_a_warning_only_once_a_source_has_answered() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        let ctx = admin();
        assert!(
            !updates.source_has_answered().await,
            "a fresh node has seen no manifest"
        );
        let error = updates
            .check()
            .await
            .expect_err("nothing listens on port 9");
        assert_eq!(error.code, "update.fetch_failed");
        assert!(!updates.source_has_answered().await);
        updates
            .put_manifest(&ctx, manifest())
            .await
            .expect("upload");
        assert!(
            !updates.source_has_answered().await,
            "an uploaded manifest is not an answer of the source"
        );
        updates
            .store_manifest(&ctx, manifest(), ManifestOrigin::Fetched)
            .await
            .expect("fetched");
        assert!(updates.source_has_answered().await);
        let error = updates
            .check()
            .await
            .expect_err("nothing listens on port 9");
        assert_eq!(error.code, "update.fetch_failed");
        assert_eq!(
            updates.check_state().last_error.as_deref(),
            Some("update.fetch_failed"),
            "the code of the failure is kept for the status"
        );
    }

    #[tokio::test]
    async fn installs_from_the_ui_are_refused_on_a_cluster() {
        let store = Arc::new(MemStore::default());
        let updates = build(
            &store,
            environment("0.1.0"),
            section(),
            FixedPolicy::new(UpdateInstall::Ui, true),
            true,
        );
        let ctx = admin();
        updates
            .put_manifest(&ctx, manifest())
            .await
            .expect("upload");
        let status = updates.status_now().await.expect("status");
        assert_eq!(
            status.install.from_source_blocked,
            Some(InstallBlock::Cluster)
        );
        let error = updates
            .install(&ctx, request("0.2.0", None))
            .await
            .expect_err("a cluster");
        assert_eq!(error.code, "update.install_blocked");
        assert_eq!(
            error.params.get("reason").map(String::as_str),
            Some("cluster")
        );
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "every block with its status and its refused install, read top to bottom"
    )]
    async fn the_policy_and_the_deployment_block_installs() {
        let store = Arc::new(MemStore::default());
        let ctx = admin();
        let upload_only = service(&store, UpdateInstall::UploadOnly, true);
        upload_only
            .put_manifest(&ctx, manifest())
            .await
            .expect("upload");
        let status = upload_only.status_now().await.expect("status");
        assert_eq!(
            status.install.from_source_blocked,
            Some(InstallBlock::UploadOnly)
        );
        assert!(status.install.upload);
        assert!(status.install.step_up);
        let error = upload_only
            .install(&ctx, request("0.2.0", None))
            .await
            .expect_err("upload only");
        assert_eq!(error.code, "update.install_blocked");
        assert_eq!(
            error.params.get("reason").map(String::as_str),
            Some("upload_only")
        );

        // The blocks below are about installs from the source, which read the fetched
        // manifest.
        fetched(&upload_only, manifest()).await;
        let stale = service(&store, UpdateInstall::UiStepUp, false);
        let error = stale
            .install(&ctx, request("0.2.0", None))
            .await
            .expect_err("step-up");
        assert_eq!(error.code, "auth.step_up_required");

        let container = service_with(
            &store,
            Environment {
                container: true,
                ..environment("0.1.0")
            },
            UpdateInstall::Ui,
            true,
            section(),
        );
        let status = container.status_now().await.expect("status");
        assert_eq!(
            status.install.from_source_blocked,
            Some(InstallBlock::Container)
        );
        assert_eq!(status.install.upload_blocked, Some(InstallBlock::Container));
        assert_eq!(
            status.install.pull_command.as_deref(),
            Some("docker pull ghcr.io/linkztream/tenko:0.2.0")
        );
        assert_install_blocked(&container, &ctx, "container").await;

        // Each block the status shows also refuses the install, with the reason the install
        // answers: for a platform without a release file the install finds no file for it
        // (`no_asset`), which the status reports as the unsupported platform.
        for (env, block, refused) in [
            (
                Environment {
                    layout: false,
                    ..environment("0.1.0")
                },
                InstallBlock::LayoutMissing,
                "layout_missing",
            ),
            (
                Environment {
                    supervised: false,
                    ..environment("0.1.0")
                },
                InstallBlock::Unsupervised,
                "unsupervised",
            ),
            (
                Environment {
                    platform: "linux-riscv64".to_owned(),
                    ..environment("0.1.0")
                },
                InstallBlock::UnsupportedPlatform,
                "no_asset",
            ),
        ] {
            let updates = service_with(&store, env, UpdateInstall::Ui, true, section());
            let status = updates.status_now().await.expect("status");
            assert_eq!(status.install.from_source_blocked, Some(block));
            assert_install_blocked(&updates, &ctx, refused).await;
        }

        let air_gapped = service_with(
            &store,
            environment("0.1.0"),
            UpdateInstall::Ui,
            true,
            UpdatesSection {
                air_gapped: true,
                ..section()
            },
        );
        let status = air_gapped.status_now().await.expect("status");
        assert_eq!(status.check.off_reason, Some(CheckOff::AirGapped));
        assert_eq!(
            status.install.from_source_blocked,
            Some(InstallBlock::AirGapped)
        );
        let error = air_gapped.check_now(&ctx).await.expect_err("air-gapped");
        assert_eq!(error.code, "update.check_off");
        assert_install_blocked(&air_gapped, &ctx, "air_gapped").await;
        // None of the refused installs started a job.
        let jobs = store
            .read(ReadConsistency::Local)
            .await
            .expect("view")
            .scan_typed(
                &tenko_jobs::tables::JOBS,
                tenko_store::KeyRange::all(),
                100,
                false,
            )
            .expect("jobs")
            .len();
        assert_eq!(jobs, 0, "a refused install started a job");
    }

    /// Asserts that an install of 0.2.0 from the source is refused with `reason`.
    async fn assert_install_blocked(updates: &Updates, ctx: &RequestCtx, reason: &str) {
        let error = updates
            .install(ctx, request("0.2.0", None))
            .await
            .expect_err(reason);
        assert_eq!(error.code, "update.install_blocked", "{reason}: {error:?}");
        assert_eq!(
            error.params.get("reason").map(String::as_str),
            Some(reason),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn an_install_interrupted_by_a_restart_is_followed_again() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        let mut engine = updates.inner.engine.clone();
        updates.register_steps(&mut engine);
        let ctx = admin();
        let asset = manifest().releases[0].assets[0].clone();
        // What the process that ended left: the job and the record, no follower.
        let mut spec = steps::job_spec(&version("0.2.0"), &asset, true, false, 180).expect("spec");
        spec.node = Some(NodeId(1));
        let job = updates.inner.engine.submit(spec, &ctx).await.expect("job");
        probation::write(
            &updates.inner.layout,
            &Attempt {
                state: probation::State::Installing,
                ..Attempt::restarting(version("0.1.0"), version("0.2.0"), Some(job), 180)
            },
        )
        .expect("record");
        // The job ends while this version runs again; its follower records the outcome.
        updates
            .inner
            .engine
            .cancel(job, &ctx)
            .await
            .expect("cancel");
        updates.at_start(watch::channel(false).1).await;
        let attempt = updates.attempt().expect("record");
        assert_eq!(attempt.state, probation::State::Failed);
        assert_eq!(attempt.job_id, Some(job));
        assert!(!updates.in_progress());

        // The switch step wrote its record but the process ended before `current` moved.
        let spec = steps::job_spec(&version("0.2.0"), &asset, true, false, 180).expect("spec");
        let job = updates.inner.engine.submit(spec, &ctx).await.expect("job");
        probation::write(
            &updates.inner.layout,
            &Attempt::restarting(version("0.1.0"), version("0.2.0"), Some(job), 180),
        )
        .expect("record");
        updates
            .inner
            .engine
            .cancel(job, &ctx)
            .await
            .expect("cancel");
        updates.at_start(watch::channel(false).1).await;
        assert_eq!(
            updates.attempt().map(|attempt| attempt.state),
            Some(probation::State::Failed)
        );
        assert!(!updates.in_progress());
    }

    #[tokio::test]
    async fn installs_name_a_known_newer_version_and_start_a_job() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        let mut engine = updates.inner.engine.clone();
        updates.register_steps(&mut engine);
        with_backups(&updates, aged(Some(60)));
        let ctx = admin();
        fetched(&updates, manifest()).await;
        let unknown = updates
            .install(&ctx, request("9.9.9", None))
            .await
            .expect_err("unknown");
        assert_eq!(unknown.code, "update.version_unknown");
        let older = updates
            .install(&ctx, request("0.1.0", None))
            .await
            .expect_err("not newer");
        assert_eq!(older.code, "update.not_newer");
        let started = updates
            .install(&ctx, request("0.2.0", None))
            .await
            .expect("started");
        assert_eq!(started.version, version("0.2.0"));
        // The record names the file the install takes and the digest it must have.
        let (context, _) = install_audit(&store).await.expect("audited");
        assert_eq!(
            context.get("url").map(String::as_str),
            Some("http://127.0.0.1:9/tenko-0.2.0-linux-x86_64")
        );
        assert_eq!(context.get("sha256"), Some(&"a".repeat(64)));
        let job = updates.inner.engine.job(started.job_id).await.expect("job");
        assert_eq!(
            job_steps(&job),
            [steps::FETCH, steps::VERIFY, steps::CHECK, steps::SWITCH]
        );
        assert_eq!(job.spec.node, Some(NodeId(1)), "pinned to this controller");
        let status = updates.status_now().await.expect("status");
        assert_eq!(
            status.install.from_source_blocked,
            Some(InstallBlock::InProgress)
        );
        let again = updates
            .install(&ctx, request("0.2.0", None))
            .await
            .expect_err("one at a time");
        assert_eq!(again.code, "update.install_blocked");
    }

    #[track_caller]
    fn assert_window_open(error: &CodedError, jobs: &[JobId]) {
        assert_eq!(error.code, TAKEOVER_RUNNING, "{error:?}");
        assert_eq!(error.status, 409);
        assert_eq!(
            error.params.get("reason").map(String::as_str),
            Some("update")
        );
        assert_eq!(
            error.params.get("jobs"),
            Some(&crate::modules::job_list(jobs))
        );
        assert!(
            error.detail.contains(crate::modules::WAY_OUT),
            "{}",
            error.detail
        );
    }

    /// While a takeover, revert or restore job is open, the status blocks both paths with
    /// `takeover`, and an install from the source and an upload are refused before the job,
    /// the audit record or a file exists, and before the upload's body is read.
    #[tokio::test]
    async fn an_install_and_an_upload_are_refused_while_a_takeover_job_is_open() {
        for kind in HOLDING {
            let (store, updates, _) = ready(UpdateInstall::Ui, aged(Some(60))).await;
            let store_dyn: Arc<dyn Store> = Arc::clone(&store) as Arc<dyn Store>;
            let status = updates.status_now().await.expect("status");
            assert_eq!(status.install.from_source_blocked, None, "setup: {kind}");
            let job = crate::modules::testing::open_job(&store_dyn, kind).await;
            // The page says so before an install is tried.
            let status = updates.status_now().await.expect("status");
            let takeover = Some(InstallBlock::Takeover);
            assert_eq!(status.install.from_source_blocked, takeover, "{kind}");
            assert_eq!(status.install.upload_blocked, takeover, "{kind}");
            let error = updates
                .install(&admin(), request("0.2.0", None))
                .await
                .expect_err(kind);
            assert_window_open(&error, &[job]);
            let body: UploadBody = futures::stream::once(async {
                Err(std::io::Error::other("the body must not be read"))
            })
            .boxed();
            let query = UploadQuery {
                version: version("0.2.0"),
                backup: None,
            };
            let error = updates.upload(&admin(), query, body).await.expect_err(kind);
            assert_window_open(&error, &[job]);
            assert!(install_audit(&store).await.is_none(), "{kind}");
            let dir = updates.inner.layout.version_dir(&version("0.2.0"));
            assert!(!dir.expect("a name").exists(), "{kind}");
        }
    }

    /// Open jobs that cannot be read (a job row that does not decode, fabricated): the status
    /// answers without a block, and the install refuses with the store's error.
    #[tokio::test]
    async fn the_status_answers_when_the_open_jobs_cannot_be_read() {
        let (store, updates, _) = ready(UpdateInstall::Ui, aged(Some(60))).await;
        let id = JobId::generate();
        let mut batch = WriteBatch::for_request(&admin());
        batch
            .put_typed(&tenko_jobs::tables::BY_STATE, &(JobState::Queued, id), &())
            .expect("index");
        let key = tenko_jobs::tables::JOBS.key(&id).to_vec();
        batch.put(tenko_jobs::tables::JOBS.name().clone(), key, vec![0xff]);
        store.propose(batch).await.expect("written");
        let status = updates.status_now().await.expect("the status answers");
        assert_eq!(status.install.from_source_blocked, None);
        assert_eq!(status.install.upload_blocked, None);
        let error = updates
            .install(&admin(), request("0.2.0", None))
            .await
            .expect_err("refused");
        assert_eq!((error.code.as_ref(), error.status), ("update.store", 503));
        assert!(install_audit(&store).await.is_none());
    }

    /// A service whose layout holds 0.1.0 (current, running) and 0.2.0, with a takeover
    /// job's kind registered on nothing: the switch step's parameters to 0.2.0.
    fn installed_pair(store: &Arc<dyn Store>) -> (Updates, Vec<u8>) {
        let policy = FixedPolicy::new(UpdateInstall::Ui, true);
        let updates = build_on(
            Arc::clone(store),
            environment("0.1.0"),
            section(),
            policy,
            false,
        );
        let layout = &updates.inner.layout;
        let source = updates.inner.env.data_dir.join("binary");
        std::fs::create_dir_all(&updates.inner.env.data_dir).expect("data dir");
        std::fs::write(&source, b"binary").expect("binary");
        for text in ["0.1.0", "0.2.0"] {
            layout
                .install_binary(&version(text), &source)
                .expect("install");
        }
        layout.point(CURRENT, &version("0.1.0")).expect("current");
        let asset = &manifest().releases[0].assets[0];
        let spec = steps::job_spec(&version("0.2.0"), asset, true, false, 180).expect("spec");
        let params = spec.steps[3].params.0.clone();
        (updates, params)
    }

    async fn switch_step(updates: &Updates, params: &[u8], store: &Arc<dyn Store>) -> String {
        let cx = tenko_jobs::StepContext {
            job: JobId::generate(),
            step: 3,
            attempt: 1,
            request: admin(),
            store: Arc::clone(store),
            deadline: None,
        };
        let handler = steps::handler(steps::SWITCH, &updates.inner);
        match handler.execute(params, &cx).await {
            Ok(_) => "switched".to_owned(),
            Err(tenko_jobs::StepError::Coded(error)) => {
                serde_json::to_string(&(error.code.to_string(), error.params)).expect("json")
            }
            Err(other) => format!("{other:?}"),
        }
    }

    /// The start first: it holds the start lock while it submits; the switch waits for it,
    /// sees its job and refuses, and `current` stays.
    #[tokio::test]
    async fn the_switch_waits_for_a_takeover_start_and_refuses_its_job() {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let (updates, params) = installed_pair(&store);
        let updates = Arc::new(updates);
        let start = START_LOCK.lock().await;
        let switch = tokio::spawn({
            let (updates, store) = (Arc::clone(&updates), Arc::clone(&store));
            async move { switch_step(&updates, &params, &store).await }
        });
        // One thread: the switch runs until it waits for the lock.
        tokio::task::yield_now().await;
        assert!(!switch.is_finished(), "the switch waits for the start");
        let job = crate::modules::testing::open_job(&store, TAKEOVER).await;
        drop(start);
        let outcome = switch.await.expect("joined");
        let params = BTreeMap::from([
            ("jobs".to_owned(), crate::modules::job_list(&[job])),
            ("reason".to_owned(), "update".to_owned()),
        ]);
        let wanted = serde_json::to_string(&(TAKEOVER_RUNNING, params)).expect("json");
        assert_eq!(outcome, wanted);
        assert_eq!(updates.inner.layout.current(), Some(version("0.1.0")));
        assert!(updates.attempt().is_none(), "no attempt is recorded");
    }

    /// The switch first: it holds the start lock from its read of the open jobs until its
    /// record says `restarting`; a start that waits for the lock then is refused until the
    /// restart, and `current` names the new version.
    #[tokio::test]
    async fn a_takeover_start_during_the_switch_waits_and_is_refused_after_it() {
        let (held, at_read, release) = crate::modules::testing::Held::new(true);
        let store: Arc<dyn Store> = held;
        let (updates, params) = installed_pair(&store);
        let updates = Arc::new(updates);
        let switch = tokio::spawn({
            let (updates, store) = (Arc::clone(&updates), Arc::clone(&store));
            async move { switch_step(&updates, &params, &store).await }
        });
        tokio::time::timeout(Duration::from_secs(10), at_read)
            .await
            .expect("the switch reads the open jobs under the lock")
            .expect("reached");
        // test-lint: allow is-err try_lock's only error is that the lock is held, which carries nothing
        assert!(START_LOCK.try_lock().is_err(), "the switch holds the lock");
        release.send(()).expect("released");
        assert_eq!(switch.await.expect("joined"), "switched");
        assert_eq!(updates.inner.layout.current(), Some(version("0.2.0")));
        let _start = START_LOCK.try_lock().expect("the switch let the lock go");
        let data_dir = &updates.inner.env.data_dir;
        let error = probation::refuse_takeover_start(data_dir, &version("0.1.0"), None)
            .expect_err("refused");
        assert_eq!(error.code, TAKEOVER_RUNNING);
        assert_eq!(error.status, 409);
        assert_eq!(
            error.params.get("reason").map(String::as_str),
            Some("update")
        );
        assert!(error.detail.contains("0.2.0"), "{}", error.detail);
    }

    /// A service on its own store with the manifest stored and `backups` set.
    async fn ready(
        install: UpdateInstall,
        backups: FakeBackups,
    ) -> (Arc<MemStore>, Updates, Arc<FakeBackups>) {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, install, true);
        let mut engine = updates.inner.engine.clone();
        updates.register_steps(&mut engine);
        let backups = with_backups(&updates, backups);
        fetched(&updates, manifest()).await;
        (store, updates, backups)
    }

    /// Stores `manifest` as the release source's answer.
    async fn fetched(updates: &Updates, manifest: ReleaseManifest) {
        updates
            .store_manifest(
                &RequestCtx::system(SystemComponent::Api),
                manifest,
                ManifestOrigin::Fetched,
            )
            .await
            .expect("fetched");
    }

    #[tokio::test]
    async fn an_uploaded_manifest_serves_uploads_only_and_needs_a_fresh_sign_in() {
        let store = Arc::new(MemStore::default());
        let ctx = admin();
        // A session that may not install may not upload a manifest either.
        let stale = service(&store, UpdateInstall::UiStepUp, false);
        let error = stale
            .put_manifest(&ctx, manifest())
            .await
            .expect_err("step-up");
        assert_eq!(error.code, "auth.step_up_required");
        assert!(stale.status_now().await.expect("status").manifest.is_none());

        let updates = service(&store, UpdateInstall::UiStepUp, true);
        updates
            .put_manifest(&ctx, manifest())
            .await
            .expect("upload");
        let status = updates.status_now().await.expect("status");
        assert_eq!(
            status.install.from_source_blocked,
            Some(InstallBlock::NotFetched)
        );
        assert!(status.install.upload);
        assert_eq!(
            status.releases.len(),
            1,
            "the upload panel offers its releases"
        );
        // An install from the source never takes the uploaded manifest's URL or digest.
        let error = updates
            .install(&ctx, request("0.2.0", Some(PreUpdateBackup::Skip)))
            .await
            .expect_err("nothing fetched");
        assert_eq!(error.code, "update.version_unknown");
        assert!(
            error.detail.contains("serves only uploaded release files"),
            "{}",
            error.detail
        );
        assert!(install_audit(&store).await.is_none(), "nothing started");
        let (_, asset) = updates
            .release_for(&version("0.2.0"), Lookup::Upload)
            .await
            .expect("an upload finds it");
        assert_eq!(asset.sha256, "a".repeat(64));

        // The fetched manifest decides installs from the source, the uploaded one uploads.
        let mut source = manifest();
        source.releases[0].assets[0].sha256 = "b".repeat(64);
        fetched(&updates, source).await;
        let service = &updates;
        let digest = |lookup| async move {
            service
                .release_for(&version("0.2.0"), lookup)
                .await
                .expect("found")
                .1
                .sha256
        };
        assert_eq!(digest(Lookup::Source).await, "b".repeat(64));
        assert_eq!(digest(Lookup::Upload).await, "a".repeat(64));
        // A later upload never touches the fetched manifest.
        let mut other = manifest();
        other.releases[0].assets[0].sha256 = "c".repeat(64);
        updates
            .put_manifest(&admin(), other)
            .await
            .expect("upload again");
        assert_eq!(digest(Lookup::Source).await, "b".repeat(64));
        assert_eq!(digest(Lookup::Upload).await, "c".repeat(64));
        let status = updates.status_now().await.expect("status");
        assert!(status.install.from_source, "{:?}", status.install);
        assert_eq!(
            status.manifest.map(|info| info.origin),
            Some(ManifestOrigin::Uploaded),
            "the status describes the manifest stored last"
        );
    }

    #[tokio::test]
    async fn an_uploaded_manifest_of_an_earlier_version_decides_nothing() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        let mut batch = WriteBatch::for_request(&admin());
        batch
            .put_typed(
                &MANIFEST,
                &(),
                &StoredManifest {
                    manifest: manifest(),
                    origin: ManifestOrigin::Uploaded,
                    at: Timestamp::now(),
                },
            )
            .expect("encode");
        store.propose(batch).await.expect("stored");
        let status = updates.status_now().await.expect("status");
        assert_eq!(
            status.install.from_source_blocked,
            Some(InstallBlock::NotFetched)
        );
        assert!(
            updates
                .release_for(&version("0.2.0"), Lookup::Source)
                .await
                .is_err()
        );
        assert!(
            updates
                .release_for(&version("0.2.0"), Lookup::Upload)
                .await
                .is_err(),
            "accepted without a fresh sign-in, it does not serve uploads either"
        );
        let status = updates.status_now().await.expect("status");
        assert_eq!(status.releases, Vec::<Release>::new());
        // An upload replaces it and removes the old row.
        updates
            .put_manifest(&admin(), manifest())
            .await
            .expect("upload");
        assert!(updates.stored_manifest().await.expect("read").is_none());
        assert!(
            updates
                .release_for(&version("0.2.0"), Lookup::Upload)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_release_file_outside_the_prefix_is_refused_before_the_install_starts() {
        let store = Arc::new(MemStore::default());
        let updates = service(&store, UpdateInstall::Ui, true);
        with_backups(&updates, aged(Some(60)));
        let mut elsewhere = manifest();
        elsewhere.releases[0].assets[0].url =
            "http://127.0.0.1:10/tenko-0.2.0-linux-x86_64".to_owned();
        fetched(&updates, elsewhere).await;
        let error = updates
            .install(&admin(), request("0.2.0", None))
            .await
            .expect_err("outside the prefix");
        assert_eq!(error.code, "update.source_mismatch");
        assert!(install_audit(&store).await.is_none(), "nothing started");
    }

    #[tokio::test]
    async fn an_install_without_an_answer_needs_a_backup_younger_than_an_hour() {
        for age in [None, Some(BACKUP_MAX_AGE_SECS), Some(4 * 3_600)] {
            let (store, updates, _) = ready(UpdateInstall::Ui, aged(age)).await;
            let status = updates.status_now().await.expect("status");
            assert_eq!(status.install.backup.age_seconds, age);
            assert_eq!(status.install.backup.max_age_seconds, 3_600);
            assert!(status.install.backup.skip_allowed);
            assert!(!status.install.backup.recent());
            let error = updates
                .install(&admin(), request("0.2.0", None))
                .await
                .expect_err("a backup is due");
            assert_eq!(error.code, "update.backup_required");
            assert_eq!(error.status, 409);
            assert_eq!(
                error.params.get("max_age_seconds").map(String::as_str),
                Some("3600")
            );
            assert_eq!(
                error.params.get("age_seconds").cloned(),
                age.map(|age| age.to_string())
            );
            assert!(!error.params.contains_key("skip_allowed"));
            assert!(install_audit(&store).await.is_none(), "nothing started");
        }

        let (store, updates, backups) = ready(UpdateInstall::Ui, aged(Some(720))).await;
        let ctx = admin();
        let started = updates
            .install(&ctx, request("0.2.0", None))
            .await
            .expect("a backup of 12 minutes is recent");
        let job = updates.inner.engine.job(started.job_id).await.expect("job");
        assert_eq!(job_steps(&job)[0], steps::FETCH, "no backup step");
        assert!(backups.runs.lock().expect("lock").is_empty());
        let (context, by) = install_audit(&store).await.expect("audited");
        assert_eq!(context.get("backup").map(String::as_str), Some("recent"));
        assert_eq!(
            context.get("backup_age_seconds").map(String::as_str),
            Some("720")
        );
        assert_eq!(context.get("from").map(String::as_str), Some("source"));
        assert_eq!(by, ctx.principal.subject());
    }

    #[tokio::test]
    async fn the_refusal_for_a_missing_backup_names_a_held_clock() {
        let (_, updates, _) = ready(UpdateInstall::Ui, aged(None)).await;
        let _held = tenko_core::clock::testing::hold(tenko_core::clock::Held {
            reason: tenko_core::clock::Reason::Jump,
            jump_ms: -3_600_000,
            since: tenko_core::Timestamp::UNIX_EPOCH,
            release: tenko_core::clock::Release::Person,
            until: None,
        });
        let error = updates
            .install(&admin(), request("0.2.0", None))
            .await
            .expect_err("a backup is due");
        assert_eq!(error.code, "update.backup_required");
        assert!(
            error.detail.contains("the clock is held"),
            "{}",
            error.detail
        );
    }

    #[tokio::test]
    async fn run_makes_the_backup_the_first_step_of_the_job() {
        let (_, updates, _) = ready(
            UpdateInstall::Ui,
            FakeBackups {
                recipient: false,
                ..FakeBackups::default()
            },
        )
        .await;
        let error = updates
            .install(&admin(), request("0.2.0", Some(PreUpdateBackup::Run)))
            .await
            .expect_err("no recipient");
        assert_eq!(error.code, "backup.key.missing");
        assert_eq!(error.status, 422);
        assert!(
            !updates
                .status_now()
                .await
                .expect("status")
                .install
                .backup
                .recipient
        );

        let (store, updates, _) = ready(UpdateInstall::Ui, aged(None)).await;
        let started = updates
            .install(&admin(), request("0.2.0", Some(PreUpdateBackup::Run)))
            .await
            .expect("started");
        let job = updates.inner.engine.job(started.job_id).await.expect("job");
        assert_eq!(
            job_steps(&job),
            [
                steps::BACKUP,
                steps::FETCH,
                steps::VERIFY,
                steps::CHECK,
                steps::SWITCH
            ]
        );
        let (context, _) = install_audit(&store).await.expect("audited");
        assert_eq!(context.get("backup").map(String::as_str), Some("run"));

        // Without a backup service nothing can be backed up.
        let store = Arc::new(MemStore::default());
        let bare = service(&store, UpdateInstall::Ui, true);
        fetched(&bare, manifest()).await;
        assert_eq!(
            bare.status_now()
                .await
                .expect("status")
                .install
                .backup
                .age_seconds,
            None
        );
        let error = bare
            .install(&admin(), request("0.2.0", Some(PreUpdateBackup::Run)))
            .await
            .expect_err("no backup service");
        assert_eq!(error.code, "update.backup_unavailable");
    }

    #[tokio::test]
    async fn skip_is_audited_with_its_actor_and_refused_under_hardened() {
        let (store, updates, backups) = ready(UpdateInstall::Ui, aged(None)).await;
        let ctx = admin();
        let started = updates
            .install(&ctx, request("0.2.0", Some(PreUpdateBackup::Skip)))
            .await
            .expect("started without a backup");
        let job = updates.inner.engine.job(started.job_id).await.expect("job");
        assert_eq!(job_steps(&job)[0], steps::FETCH);
        assert!(backups.runs.lock().expect("lock").is_empty());
        let (context, by) = install_audit(&store).await.expect("audited");
        assert_eq!(context.get("backup").map(String::as_str), Some("skipped"));
        assert_eq!(context.get("version").map(String::as_str), Some("0.2.0"));
        assert_eq!(by, ctx.principal.subject());

        // Hardened (upload only): the answer is checked before the body is read.
        let (store, hardened, _) = ready(UpdateInstall::UploadOnly, aged(Some(60))).await;
        assert!(
            !hardened
                .status_now()
                .await
                .expect("status")
                .install
                .backup
                .skip_allowed
        );
        let body: UploadBody = futures::stream::once(async {
            Err(std::io::Error::other("the body must not be read"))
        })
        .boxed();
        let error = hardened
            .upload(
                &admin(),
                UploadQuery {
                    version: version("0.2.0"),
                    backup: Some(PreUpdateBackup::Skip),
                },
                body,
            )
            .await
            .expect_err("Hardened refuses skip");
        assert_eq!(error.code, "update.backup_required");
        assert_eq!(
            error.params.get("skip_allowed").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            error.params.get("age_seconds").map(String::as_str),
            Some("60")
        );
        assert!(install_audit(&store).await.is_none());
        assert!(skip_allowed(Profile::Home));
        assert!(skip_allowed(Profile::Standard));
        assert!(skip_allowed(Profile::Lab));
        assert!(!skip_allowed(Profile::Hardened));
    }

    #[tokio::test]
    async fn the_backup_step_passes_when_the_backup_is_recorded_and_fails_with_its_error() {
        for fail in [false, true] {
            let store = Arc::new(MemStore::default());
            let updates = service(&store, UpdateInstall::Ui, true);
            let backups = with_backups(&updates, FakeBackups { fail, ..aged(None) });
            let handler = steps::handler(steps::BACKUP, &updates.inner);
            let spec = steps::job_spec(
                &version("0.2.0"),
                &manifest().releases[0].assets[0],
                true,
                true,
                180,
            )
            .expect("spec");
            let mut request = admin();
            request.idempotency =
                Some(tenko_core::IdempotencyKey::new("install-0.2.0").expect("key"));
            let cx = tenko_jobs::StepContext {
                job: JobId::generate(),
                step: 0,
                attempt: 1,
                request,
                store: Arc::clone(&store) as Arc<dyn Store>,
                deadline: None,
            };
            let outcome = handler.execute(&spec.steps[0].params.0, &cx).await;
            assert_eq!(
                *backups.runs.lock().expect("lock"),
                [("0.2.0".to_owned(), false)],
                "one backup for the version, without the install's idempotency key"
            );
            if fail {
                match outcome {
                    Err(tenko_jobs::StepError::Coded(error)) => {
                        assert_eq!(error.code, "backup.io");
                    }
                    other => panic!("the step fails with the backup's error: {other:?}"),
                }
            } else {
                assert!(outcome.is_ok(), "{outcome:?}");
                assert_eq!(*backups.age.lock().expect("lock"), Some(0));
            }
        }
    }

    #[tokio::test]
    async fn whats_new_shows_the_notes_once_per_user_after_an_upgrade() {
        let store = Arc::new(MemStore::default());
        let ctx = admin();
        let before = service(&store, UpdateInstall::Ui, true);
        before.put_manifest(&ctx, manifest()).await.expect("upload");
        let first = before.whats_new(&ctx).await.expect("what is new");
        assert_eq!(first.last_seen, None);
        assert!(!first.show, "a user who saw nothing yet starts from here");
        before.mark_seen(&ctx).await.expect("seen");
        assert!(!before.whats_new(&ctx).await.expect("again").show);

        // The same store after an upgrade to 0.2.0.
        let after = service_with(
            &store,
            environment("0.2.0"),
            UpdateInstall::Ui,
            true,
            section(),
        );
        let shown = after.whats_new(&ctx).await.expect("what is new");
        assert!(shown.show);
        assert_eq!(shown.last_seen, Some(version("0.1.0")));
        let versions: Vec<String> = shown
            .releases
            .iter()
            .map(|release| release.version.to_string())
            .collect();
        assert_eq!(versions, ["0.2.0"]);
        after.mark_seen(&ctx).await.expect("seen");
        assert!(!after.whats_new(&ctx).await.expect("once").show);
        // Another user has their own record.
        assert_eq!(
            after.whats_new(&admin()).await.expect("other").last_seen,
            None
        );
    }

    /// OPS-30: a pre-release is offered and installed only when the switch is on and
    /// `tenko.toml` does not forbid it; an install and an upload of a known pre-release are
    /// refused otherwise, before a byte of the file is read.
    #[tokio::test]
    async fn pre_releases_need_the_switch_and_the_file() {
        let candidate = || {
            let mut releases = manifest().releases;
            releases.insert(
                0,
                release("0.3.0-rc.1", false, "### Added\n\n- A candidate."),
            );
            manifest_of(releases)
        };
        let ctx = admin();
        for (allowed, on) in [(true, false), (false, true), (true, true)] {
            let store = Arc::new(MemStore::default());
            let policy = FixedPolicy::new(UpdateInstall::Ui, true);
            policy.switch(on);
            let updates = build(
                &store,
                environment("0.1.0"),
                UpdatesSection {
                    prereleases: allowed,
                    ..section()
                },
                Arc::clone(&policy),
                false,
            );
            fetched(&updates, candidate()).await;
            let status = updates.status_now().await.expect("status");
            assert_eq!(status.check.prereleases, on);
            assert_eq!(status.check.prereleases_allowed, allowed);
            assert_eq!(
                status.check.prerelease_notice, None,
                "a final release needs none"
            );
            let offered = status.releases.iter().any(|r| r.version.is_prerelease());
            assert_eq!(offered, allowed && on, "allowed {allowed}, on {on}");
            if allowed && on {
                assert_eq!(status.latest, Some(version("0.3.0-rc.1")));
                continue;
            }
            assert_eq!(status.latest, Some(version("0.2.0")));
            let error = updates
                .install(&ctx, request("0.3.0-rc.1", None))
                .await
                .expect_err("a pre-release with the switch or the file off");
            assert_eq!(
                (error.code.as_ref(), error.status),
                ("update.prerelease_off", 409)
            );
            let body: UploadBody = futures::stream::once(async {
                Err(std::io::Error::other("the body must not be read"))
            })
            .boxed();
            let query = UploadQuery {
                version: version("0.3.0-rc.1"),
                backup: None,
            };
            let error = updates
                .upload(&ctx, query, body)
                .await
                .expect_err("an upload of a pre-release");
            assert_eq!(error.code, "update.prerelease_off");
        }
    }

    /// OPS-30: a node that runs a pre-release while pre-releases are off is told why it is
    /// offered nothing, and what to turn on; the switch stays as it was.
    #[tokio::test]
    async fn a_pre_release_with_pre_releases_off_names_what_to_turn_on() {
        for (allowed, on, turn_on) in [
            (true, false, Some("switch")),
            (false, true, Some("config")),
            (false, false, Some("both")),
            (true, true, None),
        ] {
            let store = Arc::new(MemStore::default());
            let policy = FixedPolicy::new(UpdateInstall::Ui, true);
            policy.switch(on);
            let updates = build(
                &store,
                environment("0.0.12-rc.7"),
                UpdatesSection {
                    prereleases: allowed,
                    ..section()
                },
                Arc::clone(&policy),
                false,
            );
            fetched(
                &updates,
                manifest_of(vec![release("0.0.11", false, "- Final.")]),
            )
            .await;
            let status = updates.status_now().await.expect("status");
            assert!(!status.update_available);
            assert_eq!(status.check.prereleases, on, "the switch is left alone");
            let notice = status.check.prerelease_notice;
            assert_eq!(
                notice.as_ref().map(|n| n.code.as_str()),
                turn_on.map(|_| PRERELEASES_OFF)
            );
            assert_eq!(
                notice
                    .as_ref()
                    .and_then(|n| n.params.get("turn_on"))
                    .map(String::as_str),
                turn_on
            );
        }
    }

    /// OPS-30: the search for a release candidate inside the pinned release location. With
    /// the switch on it asks the next patch, minor and major version for `-rc.N`, crosses one
    /// missing number, and stores the final releases plus the newest candidate found; with it
    /// off, or once the final release is out, nothing but the manifest is asked or stored.
    #[tokio::test]
    async fn the_check_finds_the_next_release_candidate_inside_the_prefix() {
        use super::super::source::tests::serve;
        let final_release = |text: &str| {
            serde_json::to_string(&manifest_of(vec![release(text, false, "- Final.")]))
                .expect("json")
        };
        let candidate = |text: &str, url: &str| {
            let mut found = release(text, false, "- Candidate.");
            found.assets[0].url = url.to_owned();
            serde_json::to_string(&manifest_of(vec![found])).expect("json")
        };
        let latest = "/o/tenko/releases/latest/download/releases.json";
        let at = |tag: &str| format!("/o/tenko/releases/download/v{tag}/releases.json");
        let (rc1, rc3) = (
            candidate("0.0.13-rc.1", "tenko-0.0.13-rc.1-linux-x86_64"),
            candidate("0.0.13-rc.3", "tenko-0.0.13-rc.3-linux-x86_64"),
        );
        // A later candidate whose file lies outside the prefix is found but not offered.
        let outside = candidate("0.1.0-rc.1", "/elsewhere/tenko-0.1.0-rc.1-linux-x86_64");
        let (stable_12, stable_13) = (final_release("0.0.12"), final_release("0.0.13"));
        let routes = |stable: &str| {
            vec![
                (latest.to_owned(), Ok(stable.to_owned())),
                (at("0.0.13-rc.1"), Ok(rc1.clone())),
                (at("0.0.13-rc.3"), Ok(rc3.clone())),
                (at("0.1.0-rc.1"), Ok(outside.clone())),
            ]
        };
        for (stable, on, wanted, asked) in [
            (
                &stable_12,
                true,
                vec!["0.0.13-rc.3", "0.0.12"],
                1 + 5 + 3 + 2,
            ),
            (&stable_12, false, vec!["0.0.12"], 1),
            (&stable_13, true, vec!["0.0.13"], 1 + 2 + 3 + 2),
        ] {
            let (port, task, requests) = serve(routes(stable)).await;
            let store = Arc::new(MemStore::default());
            let policy = FixedPolicy::new(UpdateInstall::Ui, true);
            policy.switch(on);
            let updates = build(
                &store,
                environment("0.0.12"),
                UpdatesSection {
                    source_url: format!("http://127.0.0.1:{port}{latest}"),
                    ..section()
                },
                policy,
                false,
            );
            updates.check().await.expect("check");
            let stored = updates
                .manifests()
                .await
                .expect("read")
                .fetched
                .expect("stored");
            let versions: Vec<String> = stored
                .manifest
                .releases
                .iter()
                .map(|r| r.version.to_string())
                .collect();
            assert_eq!(versions, wanted, "on {on}, {stable}");
            assert_eq!(
                requests.lock().expect("lock").len(),
                asked,
                "on {on}, {stable}"
            );
            if on && wanted.len() == 2 {
                // The candidate's file is installed from its own release, not from the
                // final one's.
                let asset = &stored.manifest.releases[0].assets[0];
                assert_eq!(
                    updates.inner.source.asset_url(asset).expect("inside"),
                    format!("http://127.0.0.1:{port}{}", at("0.0.13-rc.3"))
                        .replace("releases.json", "tenko-0.0.13-rc.3-linux-x86_64")
                );
                let status = updates.status_now().await.expect("status");
                assert_eq!(status.latest, Some(version("0.0.13-rc.3")));
            }
            task.abort();
        }
    }

    /// OPS-30: a probe answered with neither a manifest nor "not found" (here a redirect out
    /// of the prefix) fails the check and keeps its code, but the final releases are stored.
    #[tokio::test]
    async fn a_refused_probe_fails_the_check_and_keeps_the_final_releases() {
        use super::super::source::tests::serve;
        let latest = "/o/tenko/releases/latest/download/releases.json";
        let stable =
            serde_json::to_string(&manifest_of(vec![release("0.0.12", false, "- Final.")]))
                .expect("json");
        let (port, task, _) = serve(vec![
            (latest.to_owned(), Ok(stable)),
            (
                "/o/tenko/releases/download/v0.0.13-rc.1/releases.json".to_owned(),
                Err("/elsewhere/x".to_owned()),
            ),
        ])
        .await;
        let store = Arc::new(MemStore::default());
        let policy = FixedPolicy::new(UpdateInstall::Ui, true);
        policy.switch(true);
        let failing = build(
            &store,
            environment("0.0.12"),
            UpdatesSection {
                source_url: format!("http://127.0.0.1:{port}{latest}"),
                ..section()
            },
            policy,
            false,
        );
        let error = failing.check().await.expect_err("a refused redirect");
        assert_eq!(error.code, "update.fetch_failed");
        let stored = failing
            .manifests()
            .await
            .expect("read")
            .fetched
            .expect("stored");
        assert_eq!(stored.manifest.releases.len(), 1, "the final release only");
        assert_eq!(
            failing.check_state().last_error.as_deref(),
            Some("update.fetch_failed")
        );
        task.abort();
    }

    /// OPS-30: the steps that act on the file check the rule again, since it can change while
    /// a job runs (the switch turned off, or `tenko.toml` changed and the service restarted
    /// into the resumed job).
    #[tokio::test]
    async fn the_steps_refuse_a_pre_release_the_rule_no_longer_allows() {
        let store = Arc::new(MemStore::default());
        let policy = FixedPolicy::new(UpdateInstall::Ui, true);
        policy.switch(true);
        let updates = build(
            &store,
            environment("0.1.0"),
            section(),
            Arc::clone(&policy),
            false,
        );
        let candidate = release("0.3.0-rc.1", false, "- Candidate.");
        let spec = steps::job_spec(&candidate.version, &candidate.assets[0], true, false, 180)
            .expect("spec");
        let cx = tenko_jobs::StepContext {
            job: JobId::generate(),
            step: 0,
            attempt: 1,
            request: admin(),
            store: Arc::clone(&store) as Arc<dyn Store>,
            deadline: None,
        };
        let run = |kind: &'static str, index: usize| {
            let handler = steps::handler(kind, &updates.inner);
            let params = spec.steps[index].params.0.clone();
            let cx = &cx;
            async move {
                match handler.execute(&params, cx).await {
                    Err(tenko_jobs::StepError::Coded(error)) => error.code.to_string(),
                    other => format!("{other:?}"),
                }
            }
        };
        // Allowed: the switch gets past the rule and finds nothing installed.
        assert_eq!(run(steps::SWITCH, 3).await, "update.io");
        policy.switch(false);
        for (kind, index) in [(steps::VERIFY, 1), (steps::CHECK, 2), (steps::SWITCH, 3)] {
            assert_eq!(run(kind, index).await, "update.prerelease_off", "{kind}");
        }
    }

    /// OPS-30: a source that answers every candidate with a manifest that does not name it
    /// never ends a row early, so [`MAX_RC`] alone bounds the search: the manifest, the
    /// base's own row after its `-rc.1`, and three full rows.
    #[tokio::test]
    async fn the_search_asks_at_most_max_rc_in_each_row() {
        use super::super::source::tests::serve;
        let latest = "/o/tenko/releases/latest/download/releases.json";
        let other = serde_json::to_string(&manifest_of(vec![release("0.0.12", false, "- Final.")]))
            .expect("json");
        let mut routes = vec![(latest.to_owned(), Ok(other.clone()))];
        for core in ["0.0.13", "0.0.14", "0.1.0", "1.0.0"] {
            for n in 1..=MAX_RC + 5 {
                let path = format!("/o/tenko/releases/download/v{core}-rc.{n}/releases.json");
                routes.push((path, Ok(other.clone())));
            }
        }
        let (port, task, requests) = serve(routes).await;
        let policy = FixedPolicy::new(UpdateInstall::Ui, true);
        policy.switch(true);
        let updates = build(
            &Arc::new(MemStore::default()),
            environment("0.0.13-rc.1"),
            UpdatesSection {
                source_url: format!("http://127.0.0.1:{port}{latest}"),
                ..section()
            },
            policy,
            false,
        );
        updates.check().await.expect("check");
        let max_rc = usize::try_from(MAX_RC).expect("a small number");
        assert_eq!(
            requests.lock().expect("lock").len(),
            1 + (max_rc - 1) + 3 * max_rc
        );
        task.abort();
    }

    /// Two checks asked for at once make one request to the source: the second returns while
    /// the first runs.
    #[tokio::test]
    async fn one_check_runs_at_a_time() {
        use super::super::source::tests::serve;
        let body = serde_json::to_string(&manifest()).expect("json");
        let (port, task, requests) = serve(vec![("/releases.json", Ok(body))]).await;
        let updates = service_with(
            &Arc::new(MemStore::default()),
            environment("0.1.0"),
            UpdateInstall::Ui,
            true,
            UpdatesSection {
                source_url: format!("http://127.0.0.1:{port}/releases.json"),
                ..section()
            },
        );
        let (first, second) = tokio::join!(updates.check(), updates.check());
        first.expect("the first check");
        second.expect("the second check");
        assert_eq!(requests.lock().expect("lock").len(), 1);
        task.abort();
    }
}
