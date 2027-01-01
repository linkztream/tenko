//! `tenko kek rotate`: rotates the key-encryption key of a stopped single controller
//! (IAM-15).
//!
//! The rotation runs with the server stopped, because the store's files are locked by the
//! process that has them open. It creates the next KEK generation of the configured
//! provider, makes it active (with a new KEK epoch in the installation's KEK state),
//! re-wraps every envelope under it, and then deletes the generations no envelope uses any
//! more. It is crash-safe: until it ends, every earlier generation stays on disk, and
//! running it again finishes an interrupted rotation.
//!
//! The `file` and systemd credential providers keep the new generation in the generation
//! directory (`<data_dir>/kek`), wrapped under their root key; the root key itself stays
//! in the configuration and is never removed by this command.
//!
//! A member of a cluster of controllers rotates online instead (`POST /system/kek/rotate`,
//! which distributes the new generation to every controller first); this command refuses
//! to run there.
//!
//! The command runs as the account that owns the data directory; `main` refuses it as root
//! over another account's files before it starts ([`crate::exec`], ADR 0023 I2).

use std::{fmt::Write as _, io::Write, path::Path, sync::Arc, time::Duration};

use clap::{Args, Subcommand};
use tenko_core::{Coded as _, RequestCtx, principal::SystemComponent};
use tenko_store::raft::RaftStore;
use tenko_vault::{KekConfig, KekInit, KekOptions, StoreVault, VaultError, kek::KekDir};

use crate::{client::Failure, config, exit, logging, serve};

/// Subcommands of `tenko kek`.
#[derive(Debug, Clone, Subcommand)]
pub enum KekCommand {
    /// Create the next key-encryption key, re-wrap every secret under it and remove the
    /// keys no secret uses any more. Stop `tenko serve` first.
    Rotate(RotateArgs),
}

/// Arguments of `tenko kek rotate`.
#[derive(Debug, Clone, Args)]
pub struct RotateArgs {
    /// The configuration file of the node.
    #[arg(long, value_name = "FILE", env = "TENKO_CONFIG")]
    pub config: Option<std::path::PathBuf>,

    /// The data directory; overrides `data_dir` of the file.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<std::path::PathBuf>,

    /// Keep the retired key generations on disk instead of deleting them.
    #[arg(long)]
    pub keep_retired: bool,
}

/// Refuses, before it asks for a passphrase or a token, an offline command that did not get the
/// key settings of the service: where the installer's sealed key lies beside the configuration
/// `file`, the unit alone names it, and the default provider would take another key; and where
/// the credential that the settings name is missing. A command that `writes` a key generation is
/// refused also where that would be a plain file, here and, through the option set in
/// `resolved`, when it writes. `[kek] allow_plain` is how a person asks for one.
pub(crate) fn check_settings(
    resolved: &mut config::Resolved,
    file: Option<&Path>,
    writes: bool,
) -> Result<(), Failure> {
    resolved.kek_options.refuse_plain = writes && !resolved.kek_options.allow_plain;
    let sealed = file.map(|file| file.with_file_name("kek.cred"));
    let guessed = resolved.config.kek.provider == config::KekProviderName::Platform
        && matches!(resolved.kek, KekConfig::SystemdCreds { .. })
        && !resolved.kek_options.allow_plain;
    let checked = match sealed.filter(|key| guessed && key.exists()) {
        Some(key) => Err(VaultError::KekUnavailable {
            reason: format!(
                "the service has its key from {}, which only the service manager opens, and this \
                 command was started without it. docs/backup.md, section 6, says how to start it; \
                 if the service does not use that file, name its provider in [kek] of tenko.toml",
                key.display()
            ),
        }),
        None => resolved.kek.check(&resolved.kek_options),
    };
    checked.map_err(|error| Failure::new(exit::START, format!("[{}] {error}", error.code())))
}

/// The exit status of a failure with `code`: for a refusal of [`check_settings`] that comes
/// later the same one, else `other`.
pub(crate) fn status(code: &str, other: u8) -> u8 {
    match code {
        "vault.kek.unavailable" | "vault.kek.plain_refused" => exit::START,
        _ => other,
    }
}

/// Runs `tenko kek rotate`.
pub fn rotate(args: &RotateArgs, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let sources = config::Sources {
        file: args.config.clone(),
        data_dir: args.data_dir.clone(),
        roles: None,
    };
    let mut resolved =
        match config::load(&sources, std::env::vars()).and_then(|loaded| loaded.config.resolve()) {
            Ok(resolved) => resolved,
            Err(error) => {
                let _ = writeln!(err, "tenko kek rotate: {error}");
                return exit::CONFIG;
            }
        };
    if resolved.layout().is_fresh() {
        let _ = writeln!(
            err,
            "tenko kek rotate: {} holds no store yet; start the server once first",
            resolved.data_dir.display()
        );
        return exit::USAGE;
    }
    if let Err(failure) = check_settings(&mut resolved, args.config.as_deref(), true) {
        let _ = writeln!(err, "tenko kek rotate: {}", failure.message);
        return failure.status;
    }
    if let Err(error) = logging::init_server(&resolved.config.log, None, logging::Sink::Console) {
        let _ = writeln!(err, "tenko kek rotate: {error}");
        return exit::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = writeln!(err, "tenko kek rotate: runtime: {error}");
            return exit::FAILURE;
        }
    };
    let result = runtime.block_on(run(&resolved, args.keep_retired));
    runtime.shutdown_timeout(Duration::from_secs(5));
    match result {
        Ok(report) => {
            let _ = write!(out, "{report}");
            exit::OK
        }
        Err((status, message)) => {
            let _ = writeln!(err, "tenko kek rotate: {message}");
            status
        }
    }
}

/// The policy of the key generations as the configuration resolved it: `[kek] allow_plain`
/// and the generation directory of the `file` provider (`[kek] dir`, by default the data
/// directory.s `kek/`).
fn options(resolved: &config::Resolved) -> KekOptions {
    resolved.kek_options.clone()
}

async fn run(resolved: &config::Resolved, keep_retired: bool) -> Result<String, (u8, String)> {
    crate::cluster::recover::check_offline_write(resolved)?;
    let kek = resolved.kek.clone();
    let options = options(resolved);
    let ring = tokio::task::spawn_blocking(move || kek.load_with(KekInit::Require, &options))
        .await
        .map_err(|error| (exit::FAILURE, error.to_string()))?
        .map_err(|error| (exit::START, format!("loading the keys: {error}")))?;
    let store = RaftStore::open(serve::store_config(resolved))
        .await
        .map_err(|error| {
            (
                exit::START,
                format!(
                    "opening the store (is `tenko serve` still running? stop it first): {error}"
                ),
            )
        })?;
    let members = {
        let metrics = store.raft().metrics();
        let metrics = metrics.borrow();
        let membership = metrics.membership_config.membership();
        membership.voter_ids().count() + membership.learner_ids().count()
    };
    let result = if members > 1 {
        Err((
            exit::USAGE,
            format!(
                "this controller is a member of a cluster of {members} controllers; rotate \
                 online with POST /system/kek/rotate (or the web UI), which hands the new key \
                 to every controller first. `tenko kek rotate` is for a stopped single \
                 controller"
            ),
        ))
    } else {
        rotate_open(resolved, &store, ring, keep_retired).await
    };
    if let Err(error) = store.shutdown().await {
        tracing::error!(%error, "store shutdown failed");
    }
    result
}

async fn rotate_open(
    resolved: &config::Resolved,
    store: &RaftStore,
    ring: tenko_vault::KekRing,
    keep_retired: bool,
) -> Result<String, (u8, String)> {
    let vault = StoreVault::open(Arc::new(store.clone()), ring)
        .await
        .map_err(|error| (exit::START, format!("opening the vault: {error}")))?;
    let kek = resolved.kek.clone();
    let policy = options(resolved);
    let next = tokio::task::spawn_blocking(move || kek.create_next_with(&policy))
        .await
        .map_err(|error| (exit::FAILURE, error.to_string()))?
        .map_err(|error| {
            let code = error.code();
            (
                status(code, exit::USAGE),
                format!("creating the next key: [{code}] {error}"),
            )
        })?;
    let protection = next.protection();
    let ctx = RequestCtx::system(SystemComponent::Vault);
    let rotation = vault.rotate_kek(&ctx, next).await.map_err(|error| {
        (
            exit::FAILURE,
            format!("rotation stopped (run it again): {error}"),
        )
    })?;
    let mut report = format!(
        "rotated to {}: {} secret(s) re-wrapped\n",
        rotation.active, rotation.rewrapped
    );
    for id in &rotation.retired {
        if keep_retired {
            let _ = writeln!(report, "kept retired key {id}");
            continue;
        }
        match resolved.kek.remove_retired_with(id, &options(resolved)) {
            Ok(()) => {
                let _ = writeln!(report, "removed retired key {id}");
            }
            // The root key of the `file` or systemd credential provider stays in the
            // configuration.
            Err(VaultError::Unsupported { what }) => {
                let _ = writeln!(report, "kept retired key {id} ({what})");
            }
            Err(error) => {
                let _ = writeln!(report, "could not remove retired key {id}: {error}");
            }
        }
    }
    match resolved.kek.plain_files(&options(resolved), protection) {
        Ok(files) => {
            let dir = options(resolved).file_dir.unwrap_or_default();
            for file in files {
                let root = if KekDir::holds_root(&dir.join(&file)) {
                    ", and it is a root key"
                } else {
                    ""
                };
                let _ = writeln!(
                    report,
                    "{file} in the key directory still holds a key in clear{root}. No secret \
                     needs the file now: have the service account delete it. When somebody may \
                     have a copy, docs/secrets.md, section 8, says what to replace"
                );
            }
        }
        Err(error) => {
            let _ = writeln!(report, "could not look for keys in clear: {error}");
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tenko_core::{secret::SecretClass, testing::TempDir};
    use tenko_store::{ReadConsistency, Store, WriteBatch};
    use tenko_vault::{SecretBytes, SecretPurpose, SecretSpec, Vault, VaultStart, tables};

    use super::*;

    fn resolved(root: &Path) -> config::Resolved {
        std::fs::create_dir_all(root.join("secrets")).expect("dirs");
        let key = root.join("secrets").join("kek.key");
        std::fs::write(
            &key,
            format!(
                "{}
",
                "3c".repeat(32)
            ),
        )
        .expect("key file");
        let file = root.join("tenko.toml");
        std::fs::write(
            &file,
            format!(
                "data_dir = '{}'
[kek]
provider = \"file\"
path = '{}'
",
                root.join("data").display(),
                key.display()
            ),
        )
        .expect("config");
        let sources = config::Sources {
            file: Some(file),
            data_dir: None,
            roles: None,
        };
        config::load(&sources, std::iter::empty())
            .and_then(|loaded| loaded.config.resolve())
            .expect("configuration")
    }

    /// The heart: where the installer's sealed key lies beside the configuration, a command that
    /// guesses the provider is refused, whether it writes keys or only reads them, and the text
    /// names a section, not a command to paste and not the setting that asks for a plain key.
    #[test]
    fn a_command_without_the_sealed_key_of_the_service_is_refused() {
        let scratch = TempDir::new("kek-settings");
        let file = scratch.join("tenko.toml");
        let mut resolved = resolved(scratch.path());
        resolved.config.kek = config::KekSection::default();
        resolved.kek = KekConfig::SystemdCreds {
            dir: scratch.join("data").join("kek"),
            with_key: tenko_vault::kek::CredsKey::Auto,
            tool: Some(scratch.join("no-such-tool")),
        };
        check_settings(&mut resolved, Some(&file), false)
            .expect("no sealed key, and it only reads");

        std::fs::write(scratch.join("kek.cred"), "sealed").expect("the sealed key");
        for writes in [false, true] {
            let refused = check_settings(&mut resolved, Some(&file), writes).expect_err("refused");
            assert_eq!(refused.status, exit::START);
            let text = refused.message;
            assert!(text.starts_with("[vault.kek.unavailable] "), "{text}");
            assert!(text.contains("kek.cred"), "{text}");
            assert!(text.contains("docs/backup.md, section 6"), "{text}");
            for never in ["allow_plain", "systemd-run", "runuser"] {
                assert!(!text.to_lowercase().contains(never), "{never}: {text}");
            }
        }

        // The ways through: a provider that a person named, and a plain key asked for.
        let mut named = resolved.clone();
        named.config.kek.provider = config::KekProviderName::SystemdCreds;
        check_settings(&mut named, Some(&file), false).expect("a named provider");
        resolved.kek_options.allow_plain = true;
        check_settings(&mut resolved, Some(&file), true).expect("asked for");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_file_provider_rotates_into_the_generation_directory() {
        let scratch = TempDir::new("kek-rotate");
        let resolved = resolved(scratch.path());
        let policy = options(&resolved);
        let ring = resolved
            .kek
            .load_with(KekInit::Require, &policy)
            .expect("key file");
        let root = ring.active().id().to_owned();
        assert!(root.starts_with("file-"));

        // A first start: the store, the vault and one secret.
        let store = RaftStore::open(serve::store_config(&resolved))
            .await
            .expect("store");
        let vault = StoreVault::start(
            Arc::new(store.clone()),
            ring,
            &VaultStart {
                node: tenko_core::NodeId(1),
                provider: "file".to_owned(),
            },
        )
        .await
        .expect("vault");
        let ctx = RequestCtx::system(SystemComponent::Vault);
        let mut batch = WriteBatch::for_request(&ctx);
        let secret = vault
            .stage_put(
                &mut batch,
                &ctx,
                SecretClass::System,
                SecretSpec::new(SecretPurpose::from_static("auth.totp")),
                &SecretBytes::from(b"example-seed".to_vec()),
            )
            .expect("staged");
        store.propose(batch).await.expect("stored");
        drop(vault);
        store.shutdown().await.expect("shutdown");
        drop(store);
        // The store's background tasks let go of the database files shortly after.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        // The rotation of a stopped single controller.
        let report = run(&resolved, false).await.expect("rotated");
        assert!(report.contains("rotated to wrap-1-"), "{report}");
        assert!(report.contains("1 secret(s) re-wrapped"), "{report}");
        assert!(
            report.contains(&format!("kept retired key {root}")),
            "{report}"
        );
        assert!(resolved.layout().kek().join("kek-000001.wrap").exists());

        // The next start: the new generation is active and opens the secret.
        let ring = resolved
            .kek
            .load_with(KekInit::Require, &policy)
            .expect("ring");
        assert!(ring.active().id().starts_with("wrap-1-"));
        let store = RaftStore::open(serve::store_config(&resolved))
            .await
            .expect("store");
        let vault = StoreVault::open(Arc::new(store.clone()), ring.clone())
            .await
            .expect("vault");
        assert_eq!(
            vault
                .get_system(&ctx, secret)
                .await
                .expect("secret")
                .expose(),
            b"example-seed"
        );
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let envelope = tenko_core::secret::VaultEnvelope::from_bytes(
            &view
                .get(
                    &tables::SECRETS,
                    &tenko_core::codec::encode_key(&secret.secret),
                )
                .expect("read")
                .expect("row")
                .value,
        )
        .expect("envelope");
        assert_eq!(envelope.key_id, ring.active().id());
        drop(vault);
        store.shutdown().await.expect("shutdown");
    }
}
