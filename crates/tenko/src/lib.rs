//! The `tenko` binary: one executable that runs the server roles (`tenko serve`) and acts
//! as the command-line client of the public API (`tenko login`, `prefix`, `import`,
//! `export`, `audit verify`), as decided in ADR 0004.
//!
//! | Module | Contents |
//! |---|---|
//! | [`config`] | `tenko.toml`: the bootstrap settings, environment overrides, validation |
//! | [`serve`] | `tenko serve`: the start order of the controller role, readiness, shutdown |
//! | [`platform`] | systemd `sd_notify` and the Windows service |
//! | [`client`] | the client commands over the public API |
//! | [`local_node`] | what a client command reads from the configuration of the node it runs on |
//! | [`kek`] | `tenko kek rotate`: key-encryption key rotation with the server stopped |
//! | [`cluster`] | `tenko cluster` and the cluster start step of `tenko serve` (controller cluster, Slice 3) |
//! | [`backup`] | `tenko backup`: create, verify and restore backups (Slice 3) |
//! | [`modules`] | the module switch of OPS-25 |
//! | [`prepared`] | what the installer prepared the machine for, per role (`prepared-roles` beside `tenko.toml`) |
//! | [`local_role`] | the local stop of the `dns` and `dhcp` roles (`local-stop` beside `tenko.toml`) |
//! | [`node`] | `tenko node`: enroll, status, renew, enrollment tokens; the cluster step of `tenko serve` and the data-plane node process |
//! | [`user`] | `tenko user unlock`: lifts the sign-in locks of an account with the server stopped |
//! | [`upgrade`] | `tenko upgrade`, the data-directory format and its migrations, in-app updates (OPS-23, OPS-24) |
//! | [`plugin`] | `tenko plugin`: list, run a bundled plugin, conformance test; the connector service of `tenko serve` |
//! | [`logging`] | `tracing` to standard error or a file, as text or JSON |
//! | [`telemetry`] | traces over OpenTelemetry, exported to an OTLP collector when configured |
//! | [`exec`] | the privilege check of ADR 0023 before an offline command (`exec.unsafe_owner`) |
//! | [`exit`] | the exit statuses |

#![forbid(unsafe_code)]

use std::io::Write;

use clap::{Args, Parser, Subcommand};

pub mod backup;
pub mod client;
pub mod cluster;
pub mod config;
// WP6.7: `tenko config init`, used by the Windows MSI.
pub mod config_init;
pub mod exec;
pub mod exit;
pub mod kek;
pub mod local_node;
pub mod local_role;
pub mod logging;
pub mod modules;
pub mod node;
// node-roles: the role switch of a node.
pub mod node_roles;
pub mod platform;
pub mod plugin;
// What the installer prepared the machine for.
pub mod prepared;
pub mod serve;
pub mod telemetry;
pub mod upgrade;
pub mod user;

/// Name of this crate as declared in its manifest.
pub const CRATE_NAME: &str = "tenko";

/// Returns the version of this crate as declared in its manifest.
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

// WP10.0: the shipped anchors in --version.
/// The text of `tenko --version`: the crate version, then the shipped root trust anchors and
/// root hints (`tenko_dns::recursion::shipped::summary`).
fn long_version() -> &'static str {
    static TEXT: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "{} ({})",
            env!("CARGO_PKG_VERSION"),
            tenko_dns::recursion::shipped::summary()
        )
    });
    &TEXT
}
// WP10.0: end.

/// Tenko DDI: DNS, DHCP and IPAM in one binary, server and command-line client alike.
#[derive(Debug, Parser)]
#[command(
    name = "tenko",
    bin_name = "tenko",
    version,
    long_version = long_version(), // WP10.0
    arg_required_else_help = true
)]
pub struct Cli {
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands of the `tenko` binary.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the server roles of this node in the foreground.
    Serve(serve::ServeArgs),

    /// Check the configuration.
    Config {
        /// The `config` subcommand to run.
        #[command(subcommand)]
        action: ConfigCommand,
    },

    /// Account maintenance (run with the server stopped, as the service account).
    User {
        /// The `user` subcommand to run.
        #[command(subcommand)]
        action: user::UserCommand,
    },

    /// Key-encryption key maintenance (run with the server stopped).
    Kek {
        /// The `kek` subcommand to run.
        #[command(subcommand)]
        action: kek::KekCommand,
    },

    /// Data-directory format checks and upgrades (run `check` before switching binaries).
    Upgrade {
        /// The `upgrade` subcommand to run.
        #[command(subcommand)]
        action: upgrade::UpgradeCommand,
    },

    /// Manage the Windows service (Windows only).
    Service {
        /// The `service` subcommand to run.
        #[command(subcommand)]
        action: platform::ServiceCommand,
    },

    /// Inspect node roles.
    Roles {
        /// The `roles` subcommand to run.
        #[command(subcommand)]
        action: RolesCommand,
    },

    /// Complete first-run setup without a browser: profile, first administrator, host name.
    Setup(client::login::SetupArgs),

    /// Sign in to a controller and store an API token for the other commands.
    Login(client::login::LoginArgs),

    /// Revoke the stored API token and forget it.
    Logout(client::login::LogoutArgs),

    /// List, show and create prefixes.
    Prefix {
        /// The `prefix` subcommand to run.
        #[command(subcommand)]
        action: client::prefix::PrefixCommand,
    },

    // WP8.2
    /// IPAM views and actions: the reconciliation of intent, leases, DNS records and scans,
    /// and reserving an address in DHCP.
    Ipam {
        /// The `ipam` subcommand to run.
        #[command(subcommand)]
        action: client::ipam::IpamCommand,
    },

    /// Import a spreadsheet or CSV file: upload, mapping, preview, apply.
    Import(client::import::ImportArgs),

    /// Export prefixes, addresses or hosts as CSV.
    Export(client::export::ExportArgs),

    /// DNS zones, records, zone files, access lists and TSIG keys.
    Dns {
        /// The `dns` subcommand to run.
        #[command(subcommand)]
        action: client::dns::DnsCommand,
    },

    // WP7.0
    /// DHCP settings, scopes, pools, options, classes, policies, filters, reservations,
    /// leases and the Kea export.
    Dhcp {
        /// The `dhcp` subcommand to run.
        #[command(subcommand)]
        action: client::dhcp::DhcpCommand,
    },

    // WP14.0
    /// Migration: mirrored sources and the takeover of their scopes.
    Migrate {
        /// The `migrate` subcommand to run.
        #[command(subcommand)]
        action: client::migrate::MigrateCommand,
    },

    /// Audit log commands.
    Audit {
        /// The `audit` subcommand to run.
        #[command(subcommand)]
        action: client::audit::AuditCommand,
    },

    // WP13.0
    /// Sign-in providers: `OpenID Connect`, LDAP and Kerberos through the browser.
    Auth {
        /// The `auth` subcommand to run.
        #[command(subcommand)]
        action: client::auth::AuthCommand,
    },

    // WP13.0
    /// Directory mappings: directory groups onto roles and scopes.
    Access {
        /// The `access` subcommand to run.
        #[command(subcommand)]
        action: client::access::AccessCommand,
    },

    /// Download the root certificate of the internal CA, to install on admin clients.
    CaRoot(client::ca_root::CaRootArgs),

    /// Ask a node whether it is ready (container health checks); no sign-in needed.
    Health(client::health::HealthArgs),

    // Bug-report diagnostics.
    /// The system of a node: the diagnostics of a bug report.
    System {
        /// The `system` subcommand to run.
        #[command(subcommand)]
        action: client::system::SystemCommand,
    },

    /// Breached-password corpus commands.
    Hibp {
        /// The `hibp` subcommand to run.
        #[command(subcommand)]
        action: client::hibp::HibpCommand,
    },

    /// Connector plugins: list them, run a bundled one, test any plugin.
    Plugin {
        /// The `plugin` subcommand to run.
        #[command(subcommand)]
        action: plugin::PluginCommand,
    },

    /// Data-plane nodes: enroll with a controller, show the state, renew the certificate.
    Node {
        /// The `node` subcommand to run.
        #[command(subcommand)]
        action: node::NodeCommand,
    },

    /// The controller cluster: status, members, join, promote, remove, step-down.
    Cluster {
        /// The `cluster` subcommand to run.
        #[command(subcommand)]
        action: cluster::ClusterCommand,
    },

    /// Backups: create, verify and restore.
    Backup {
        /// The `backup` subcommand to run.
        #[command(subcommand)]
        action: backup::BackupCommand,
    },

    /// Print the OpenAPI document of the API (CI compares it with `docs/api/openapi.json`).
    #[command(hide = true)]
    Openapi,
}

/// Subcommands of `tenko roles`.
#[derive(Debug, Subcommand)]
pub enum RolesCommand {
    /// List the roles a Tenko node can run.
    List,
}

/// Subcommands of `tenko config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Validate the configuration and print the effective settings (no secrets).
    Check(ConfigCheckArgs),
    // WP6.7: `tenko config init`.
    /// Write a short configuration file from flags (installers use it).
    Init(config_init::InitArgs),
}

/// Arguments of `tenko config check`.
#[derive(Debug, Clone, Args)]
pub struct ConfigCheckArgs {
    /// The configuration file.
    #[arg(long, value_name = "FILE", env = "TENKO_CONFIG")]
    pub config: Option<std::path::PathBuf>,

    /// The data directory; overrides `data_dir` of the file.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<std::path::PathBuf>,

    /// The roles; overrides `roles` of the file.
    #[arg(long, value_name = "ROLES")]
    pub roles: Option<String>,
}

impl Command {
    /// Returns the command as typed on the command line, such as `import` or `audit verify`.
    pub fn name(&self) -> &'static str {
        match self {
            Command::Serve(_) => "serve",
            Command::Config {
                action: ConfigCommand::Check(_),
            } => "config check",
            // WP6.7: `tenko config init`.
            Command::Config {
                action: ConfigCommand::Init(_),
            } => "config init",
            Command::Kek {
                action: kek::KekCommand::Rotate(_),
            } => "kek rotate",
            Command::Upgrade { action } => action.name(),
            Command::User { action } => action.name(),
            Command::Service { action } => action.name(),
            Command::Roles {
                action: RolesCommand::List,
            } => "roles list",
            Command::Setup(args) => match &args.action {
                Some(action) => action.name(),
                None => "setup",
            },
            Command::Login(_) => "login",
            Command::Logout(_) => "logout",
            Command::Prefix { action } => action.name(),
            Command::Ipam { action } => action.name(), // WP8.2
            Command::CaRoot(_) => "ca-root",
            Command::Health(_) => "health",
            Command::Import(_) => "import",
            Command::Export(_) => "export",
            Command::Dns { action } => action.name(),
            Command::Dhcp { action } => action.name(), // WP7.0
            Command::Migrate { action } => action.name(), // WP14.0
            Command::Auth { action } => action.name(), // WP13.0
            Command::Access { action } => action.name(), // WP13.0
            Command::Audit {
                action: client::audit::AuditCommand::Verify(_),
            } => "audit verify",
            Command::Audit {
                action: client::audit::AuditCommand::Export(_),
            } => "audit export",
            Command::Cluster { action } => action.name(),
            Command::Backup { action } => action.name(),
            Command::Hibp {
                action: client::hibp::HibpCommand::Build(_),
            } => "hibp build",
            Command::Plugin { action } => action.name(),
            Command::Node { action } => action.name(),
            Command::Openapi => "openapi",
            Command::System { action } => action.name(), // Bug-report diagnostics.
        }
    }
}

/// Runs a client command with the client's logging: warnings to standard error.
fn client_run(
    name: &str,
    json: bool,
    out: &mut impl Write,
    err: &mut impl Write,
    future: impl std::future::Future<Output = Result<client::Output, client::Failure>>,
) -> u8 {
    logging::init_client();
    client::block_on(name, json, out, err, future)
}

/// Runs a parsed command, writing regular output to `out` and diagnostics to `err`, and
/// returns the exit status of [`exit`].
///
/// `tenko serve` and `tenko service run` install their own logging from the
/// configuration; every other command logs warnings to standard error.
#[allow(clippy::too_many_lines, reason = "one arm per command of the binary")]
pub fn execute(cli: &Cli, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let name = cli.command.name();
    match &cli.command {
        Command::Serve(args) => serve::command(args, err),
        Command::Config {
            action: ConfigCommand::Check(args),
        } => config_check(args, out, err),
        // WP6.7: `tenko config init`.
        Command::Config {
            action: ConfigCommand::Init(args),
        } => config_init::command(args, out, err),
        Command::Kek {
            action: kek::KekCommand::Rotate(args),
        } => kek::rotate(args, out, err),
        Command::Upgrade { action } => upgrade::command(action, out, err),
        Command::User { action } => user::command(action, out, err),
        Command::Service { action } => platform::command(action, out, err),
        Command::Roles {
            action: RolesCommand::List,
        } => {
            let _ = write!(out, "{}", client::render_roles());
            exit::OK
        }
        Command::Plugin { action } => plugin::command(action, out, err),
        Command::Node { action } => node::command(action, out, err),
        Command::Cluster { action } => cluster::run(action, out, err),
        Command::Backup { action } => backup::command(action, out, err),
        Command::Openapi => {
            let _ = write!(out, "{}", tenko_api::openapi_json());
            exit::OK
        }
        Command::Hibp {
            action: client::hibp::HibpCommand::Build(args),
        } => match client::hibp::build(args) {
            Ok(output) => {
                let _ = out.write_all(output.stdout.as_bytes());
                let _ = err.write_all(output.stderr.as_bytes());
                output.status
            }
            Err(failure) => failure.report(name, false, out, err),
        },
        Command::Setup(args) => match &args.action {
            Some(client::login::SetupCommand::Token(token)) => {
                client::login::token(token, out, err)
            }
            None => {
                logging::init_client();
                client::block_on(name, args.client.json, out, err, client::login::setup(args))
            }
        },
        Command::Login(args) => {
            logging::init_client();
            client::block_on(name, args.client.json, out, err, client::login::login(args))
        }
        Command::Logout(args) => {
            logging::init_client();
            client::block_on(
                name,
                args.client.json,
                out,
                err,
                client::login::logout(args),
            )
        }
        Command::Prefix { action } => client_run(
            name,
            action.client().json,
            out,
            err,
            client::prefix::run(action),
        ),
        // WP8.2
        Command::Ipam { action } => client_run(
            name,
            action.client().json,
            out,
            err,
            client::ipam::run(action),
        ),
        Command::Dns {
            action: client::dns::DnsCommand::Local(verb),
        } => local_role::command(tenko_core::Role::Dns, *verb, name, out, err),
        Command::Dhcp {
            action: client::dhcp::DhcpCommand::Local(verb),
        } => local_role::command(tenko_core::Role::Dhcp, *verb, name, out, err),
        Command::Dns { action } => client_run(
            name,
            action.client().json,
            out,
            err,
            client::dns::run(action),
        ),
        // WP7.0
        Command::Dhcp { action } => client_run(
            name,
            action.client().json,
            out,
            err,
            client::dhcp::run(action),
        ),
        // WP14.0
        Command::Migrate { action } => client_run(
            name,
            action.client().json,
            out,
            err,
            client::migrate::run(action),
        ),
        // WP13.0
        Command::Auth { action } => client_run(
            name,
            action.client().json,
            out,
            err,
            client::auth::run(action),
        ),
        Command::Access { action } => client_run(
            name,
            action.client().json,
            out,
            err,
            client::access::run(action),
        ),
        Command::CaRoot(args) => {
            logging::init_client();
            client::block_on(name, args.client.json, out, err, client::ca_root::run(args))
        }
        Command::Health(args) => {
            logging::init_client();
            client::block_on(name, args.client.json, out, err, client::health::run(args))
        }
        Command::System { action } => system(action, name, out, err), // Bug-report diagnostics.
        Command::Import(args) => {
            logging::init_client();
            client::block_on(name, args.client.json, out, err, client::import::run(args))
        }
        Command::Export(args) => {
            logging::init_client();
            client::block_on(name, args.client.json, out, err, client::export::run(args))
        }
        Command::Audit { action } => audit(action, name, out, err),
    }
}

// Bug-report diagnostics.
/// `tenko system diagnostics`: the redacted diagnostics of a bug report.
fn system(
    action: &client::system::SystemCommand,
    name: &str,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    logging::init_client();
    let json = action.client().json;
    client::block_on(name, json, out, err, client::system::run(action))
}
// End of the bug-report diagnostics block.

/// `tenko audit verify|export`. `verify --file` checks a file on this machine and needs no
/// server, so it does not set up the client logging.
fn audit(
    action: &client::audit::AuditCommand,
    name: &str,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    use client::audit::{AuditCommand, export, verify, verify_file};
    match action {
        AuditCommand::Verify(args) => {
            if let Some(file) = &args.file {
                let json = args.client.json;
                client::block_on(name, json, out, err, async {
                    verify_file(file, args.from, json)
                })
            } else {
                logging::init_client();
                client::block_on(name, args.client.json, out, err, verify(args))
            }
        }
        AuditCommand::Export(args) => {
            logging::init_client();
            client::block_on(name, args.client.json, out, err, export(args))
        }
    }
}

/// `tenko config check`: validates and prints the effective configuration as TOML, with the
/// derived settings as comments. Exit status 3 when it is invalid.
fn config_check(args: &ConfigCheckArgs, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let sources = config::Sources {
        file: args.config.clone(),
        data_dir: args.data_dir.clone(),
        roles: args.roles.clone(),
    };
    let loaded = match config::load(&sources, std::env::vars()) {
        Ok(loaded) => loaded,
        Err(error) => {
            let _ = writeln!(err, "tenko config check: {error}");
            return exit::CONFIG;
        }
    };
    let resolved = match loaded.config.resolve() {
        Ok(resolved) => resolved,
        Err(error) => {
            let _ = writeln!(err, "tenko config check: {error}");
            return exit::CONFIG;
        }
    };
    let mut config = resolved.config.clone();
    config.data_dir = Some(resolved.data_dir.clone());
    let text = match config.to_toml() {
        Ok(text) => text,
        Err(error) => {
            let _ = writeln!(
                err,
                "tenko config check: cannot print the configuration: {error}"
            );
            return exit::FAILURE;
        }
    };
    let file = loaded
        .file
        .as_ref()
        .map_or_else(|| "(none)".to_owned(), |path| path.display().to_string());
    let env = if loaded.env_overrides.is_empty() {
        "(none)".to_owned()
    } else {
        loaded.env_overrides.join(", ")
    };
    let layout = resolved.layout();
    let _ = writeln!(out, "# tenko config check: the configuration is valid");
    let _ = writeln!(out, "# file: {file}");
    let _ = writeln!(out, "# environment overrides: {env}");
    let _ = writeln!(out, "# roles: {}", resolved.roles);
    let _ = writeln!(out, "# store: {}", layout.store().display());
    let _ = writeln!(out, "# key-encryption keys: {}", resolved.kek.describe());
    let _ = writeln!(out, "# TLS: {}", describe_tls(&resolved.tls));
    let _ = writeln!(out);
    let _ = write!(out, "{text}");
    // Roles Phase 1 does not implement are a note here, not an error.
    let _ = serve::check_roles(resolved.roles, err);
    exit::OK
}

fn describe_tls(tls: &config::TlsSpec) -> String {
    match tls {
        config::TlsSpec::InternalCa { host_name, .. } => {
            format!("internal CA, certificate for {host_name} until setup names the host")
        }
        config::TlsSpec::Imported {
            cert_path,
            key_path,
        } => format!(
            "imported certificate {} with key {}",
            cert_path.display(),
            key_path.display()
        ),
        config::TlsSpec::ReverseProxy { public_host, .. } => {
            format!("reverse proxy for {public_host}")
        }
        config::TlsSpec::Plain => "plain HTTP (Lab)".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, error::ErrorKind};
    use tenko_core::Role;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("tenko").chain(args.iter().copied()))
    }

    fn run(args: &[&str]) -> (u8, String, String) {
        let cli = parse(args).expect("valid arguments");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = execute(&cli, &mut out, &mut err);
        (
            status,
            String::from_utf8(out).expect("UTF-8 output"),
            String::from_utf8(err).expect("UTF-8 output"),
        )
    }

    #[test]
    fn metadata_matches_manifest() {
        assert_eq!(CRATE_NAME, env!("CARGO_PKG_NAME"));
        assert!(version().starts_with(|c: char| c.is_ascii_digit()));
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn version_flag_is_supported() {
        let err = parse(&["--version"]).expect_err("--version exits early");
        assert_eq!(err.kind(), ErrorKind::DisplayVersion);
        assert!(err.to_string().starts_with("tenko "), "output: {err}");
    }

    // WP10.0: the shipped anchors in --version.
    #[test]
    fn long_version_names_the_shipped_anchors_and_hints() {
        use tenko_dns::recursion::shipped::{ROOT_ANCHORS, ROOT_HINTS_DATE};

        let text = long_version();
        assert!(text.starts_with(env!("CARGO_PKG_VERSION")), "text: {text}");
        for anchor in ROOT_ANCHORS.iter().filter(|a| a.valid_until.is_none()) {
            assert!(text.contains(&anchor.key_tag.to_string()), "text: {text}");
        }
        assert!(text.contains(ROOT_HINTS_DATE), "text: {text}");
        let err = parse(&["--version"]).expect_err("--version exits early");
        assert!(err.to_string().contains(text), "output: {err}");
    }
    // WP10.0: end.

    #[test]
    fn bare_invocation_shows_help() {
        let err = parse(&[]).expect_err("a command is required");
        assert_eq!(
            err.kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn roles_list_prints_every_role() {
        let (status, output, _) = run(&["roles", "list"]);
        assert_eq!(status, 0);
        assert_eq!(output.lines().count(), Role::ALL.len());
        for role in Role::ALL {
            assert!(output.contains(role.as_str()), "missing role {role}");
        }
    }

    #[test]
    fn openapi_prints_the_generated_document() {
        let (status, output, _) = run(&["openapi"]);
        assert_eq!(status, 0);
        assert_eq!(output, tenko_api::openapi_json());
    }

    #[test]
    fn serve_without_the_controller_exits_with_status_2() {
        let dir = std::env::temp_dir().join("tenko-lib-test-serve");
        let dir = dir.to_str().expect("UTF-8 temp path");
        let (status, _, err) = run(&["serve", "--roles", "dns", "--data-dir", dir]);
        assert_eq!(status, exit::USAGE);
        assert!(
            err.contains("dns: not implemented without the controller role"),
            "{err}"
        );
        assert!(!std::path::Path::new(dir).exists());
    }

    #[test]
    fn serve_with_a_bad_configuration_exits_with_status_3() {
        let (status, _, err) = run(&["serve", "--config", "does/not/exist/tenko.toml"]);
        assert_eq!(status, exit::CONFIG);
        assert!(err.contains("config.read"), "{err}");
    }

    #[test]
    fn config_check_prints_the_effective_configuration() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let data = dir.path().join("data");
        let (status, output, err) = run(&[
            "config",
            "check",
            "--data-dir",
            data.to_str().expect("UTF-8"),
        ]);
        assert_eq!(status, exit::OK, "{err}");
        assert!(output.starts_with("# tenko config check: the configuration is valid"));
        let parsed: config::Config = toml::from_str(&output).expect("the output is TOML");
        assert_eq!(parsed.data_dir.as_deref(), Some(data.as_path()));
        assert_eq!(parsed.roles, "controller");
    }

    #[test]
    fn config_check_rejects_bad_files() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("tenko.toml");
        std::fs::write(
            &path,
            "data_dir = \"/d\"\n[tls]\nmode = \"carrier_pigeon\"\n",
        )
        .expect("write");
        let (status, output, err) =
            run(&["config", "check", "--config", path.to_str().expect("UTF-8")]);
        assert_eq!(status, exit::CONFIG);
        assert_eq!(output, "");
        assert!(err.contains("config.parse"), "{err}");
    }

    #[test]
    fn command_names_match_the_command_line() {
        let cases: [(&[&str], &str); 45] = [
            (&["audit", "export"], "audit export"),
            (&["audit", "export", "--from", "7"], "audit export"),
            (
                &["audit", "export", "--format", "cef", "-o", "f", "--force"],
                "audit export",
            ),
            (&["audit", "verify", "--file", "f.jsonl"], "audit verify"),
            (&["cluster", "status"], "cluster status"),
            (&["cluster", "members"], "cluster members"),
            (
                &["cluster", "join", "--controller", "x", "--address", "h:1"],
                "cluster join",
            ),
            (&["cluster", "promote", "1002"], "cluster promote"),
            (&["cluster", "remove", "1002"], "cluster remove"),
            (&["cluster", "step-down"], "cluster step-down"),
            (&["cluster", "verify"], "cluster verify"),
            (&["cluster", "upgrade-check"], "cluster upgrade-check"),
            (&["backup", "keygen", "--out", "k"], "backup keygen"),
            (&["backup", "create"], "backup create"),
            (&["backup", "verify", "file.tkbk"], "backup verify"),
            (&["backup", "restore", "file.tkbk"], "backup restore"),
            (&["kek", "rotate"], "kek rotate"),
            (&["plugin", "list"], "plugin list"),
            (&["upgrade", "check"], "upgrade check"),
            (&["health"], "health"),
            (&["ca-root"], "ca-root"),
            (&["openapi"], "openapi"),
            (&["serve", "--data-dir", "d"], "serve"),
            (&["config", "check"], "config check"),
            // WP6.7: `tenko config init`.
            (
                &["config", "init", "--out", "t.toml", "--data-dir", "d"],
                "config init",
            ),
            (&["roles", "list"], "roles list"),
            (&["setup", "--admin", "a", "--host-name", "h"], "setup"),
            (&["setup", "token"], "setup token"),
            (&["login"], "login"),
            (&["logout"], "logout"),
            (&["prefix", "list"], "prefix list"),
            (&["prefix", "create", "192.0.2.0/24"], "prefix create"),
            (
                &["ipam", "reconcile", "--kind", "ptr_mismatch"],
                "ipam reconcile",
            ), // WP8.2
            (
                &[
                    "ipam",
                    "address",
                    "reserve",
                    "192.0.2.20",
                    "--mac",
                    "02:00:5e:10:00:01",
                ],
                "ipam address reserve",
            ),
            (&["import", "file.csv"], "import"),
            (&["export", "prefixes"], "export"),
            (&["dns", "zone", "list"], "dns zone list"),
            // WP14.0
            (
                &[
                    "dns",
                    "zone",
                    "flip",
                    "z.test",
                    "--to",
                    "primary",
                    "--ns",
                    "ns1",
                    "--mname",
                    "ns1",
                    "--rname",
                    "hostmaster@z.test",
                ],
                "dns zone flip",
            ),
            (
                &["dns", "zone", "release", "z.test", "--dry-run"],
                "dns zone release",
            ),
            (&["migrate", "mirror", "list"], "migrate mirror list"),
            (
                &["migrate", "takeover", "dc1", "192.0.2.0/24"],
                "migrate takeover",
            ),
            (
                &["dns", "record", "add", "z.test", "www", "A", "192.0.2.1"],
                "dns record add",
            ),
            (&["audit", "verify"], "audit verify"),
            (&["hibp", "build", "in", "out"], "hibp build"),
            (&["service", "stop"], "service stop"),
        ];
        for (args, name) in cases {
            let cli = parse(args).expect("valid arguments");
            assert_eq!(cli.command.name(), name);
        }
    }

    #[test]
    fn secrets_are_not_flags() {
        assert!(parse(&["login", "--password", "x"]).is_err());
        assert!(parse(&["login", "--token", "x"]).is_err());
    }
}
