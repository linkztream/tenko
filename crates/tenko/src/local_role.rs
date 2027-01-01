//! The local stop of the `dns` and `dhcp` roles (OPS-31, `docs/cluster.md` section 13.6):
//! root on the machine keeps a role of this node off, whatever the controllers store or send.
//!
//! The stop is the file [`FILE_NAME`] beside `tenko.toml`, which only root writes
//! (`/etc/tenko/local-stop` on Linux, written by the installer's root command
//! `/usr/local/sbin/tenko`, ADR 0040). Its format: one role name per line, `dns` or `dhcp`,
//! and nothing else; the file exists only while a role is stopped. Anything else cannot be
//! trusted and stops both roles: an empty file, another word, a blank line, a space or a
//! carriage return, more than 4 KiB, a path that is not a regular file, and on Unix a file
//! or a directory that group or others may write. The service reads it once at start, after
//! every other source of roles, and never writes it.
//!
//! On Windows an elevated administrator writes it with `tenko dns|dhcp shutdown|start|restart`
//! of the MSI's binary in `Program Files`: beside the configuration file the service is
//! registered with, in the folder only Administrators and SYSTEM write, atomically, and
//! removed when nothing is stopped; a running service then restarts through the Service
//! Control Manager. Nothing talks to the running service. On Linux this binary refuses the
//! verbs and names root's command.

use std::{
    collections::BTreeMap,
    io::{Read as _, Write},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use clap::Subcommand;
use tenko_api::{
    dto::system::StatusWarning,
    routes::node_roles::{LOCAL_STOP_UNREADABLE, STOPPED_LOCALLY},
};
use tenko_core::{Role, RoleSet, Timestamp};
use tenko_store::fs::write_private;

use crate::{
    exec::{Facts as _, Host, Privilege},
    exit, platform, prepared,
};

/// The name of the file, beside `tenko.toml`.
pub const FILE_NAME: &str = "local-stop";

/// The largest file that reads.
const MAX_BYTES: u64 = 4096;

/// A local stop: the roles it keeps off and the finding that says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalStop {
    /// The roles kept off.
    pub roles: RoleSet,
    /// `node.roles.stopped_locally`, or `node.roles.local_stop_unreadable`.
    pub finding: StatusWarning,
}

/// The roles a file's text names, or why it cannot be trusted; never repeats its bytes.
fn parse(text: &str) -> Result<RoleSet, String> {
    let mut roles = RoleSet::EMPTY;
    for (number, line) in text.split_terminator('\n').enumerate() {
        match line {
            "dns" => roles.insert(Role::Dns),
            "dhcp" => roles.insert(Role::Dhcp),
            _ => return Err(format!("line {} is not dns or dhcp", number + 1)),
        }
    }
    if roles.is_empty() {
        return Err("it names no role".to_owned());
    }
    Ok(roles)
}

/// Where and how the account that may change the stop runs `tenko <name>`.
fn elevated(name: &str) -> (&'static str, String) {
    if cfg!(windows) {
        let command = format!(r#"& "C:\Program Files\Tenko\tenko.exe" {name}"#);
        ("in an elevated PowerShell", command)
    } else {
        ("as root", format!("sudo /usr/local/sbin/tenko {name}"))
    }
}

/// What a start of the `dhcp` role brings back beside the role itself, and where that is
/// switched off; `deploy/install.sh` says the same.
const SCOPES_COME_BACK: &str = "if the node has the DHCP role, every active scope then serves \
    clients again: before that, untick Serve clients in the web UI, on the Settings tab of each \
    scope that must not";

/// How root lifts the stop of `role`.
fn lift(role: Role) -> String {
    let (_, command) = elevated(&format!("{role} start"));
    if cfg!(windows) {
        format!("an elevated administrator lifts it in PowerShell: {command}")
    } else {
        format!("root lifts it with `{command}`")
    }
}

/// Reads the stop file at `path`: `None` when it does not exist, else the stopped roles, or
/// both data-plane roles when it cannot be trusted.
pub fn read(path: &Path) -> Option<LocalStop> {
    let read = || -> Result<Option<(RoleSet, String)>, String> {
        let meta = match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            meta => meta.map_err(|error| error.to_string())?,
        };
        if !meta.is_file() {
            return Err("it is not a regular file".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = path.parent().map(std::fs::metadata).transpose();
            let dir = dir.map_err(|error| error.to_string())?;
            if meta.permissions().mode() & 0o022 != 0
                || dir.is_some_and(|dir| dir.permissions().mode() & 0o022 != 0)
            {
                return Err("group or others may write it or its directory".to_owned());
            }
        }
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(MAX_BYTES + 1).read_to_string(&mut text))
            .map_err(|error| error.to_string())?;
        if text.len() as u64 > MAX_BYTES {
            return Err("it is larger than 4 KiB".to_owned());
        }
        let since = meta.modified().map(|t| Timestamp(t.into()).to_string());
        Ok(Some((parse(&text)?, since.unwrap_or_default())))
    };
    let file = path.display().to_string();
    Some(match read() {
        Ok(None) => return None,
        Ok(Some((roles, since))) => {
            let lifts: Vec<String> = roles.roles().map(lift).collect();
            let starts: Vec<String> = (roles.roles())
                .map(|role| elevated(&format!("{role} start")).1)
                .collect();
            LocalStop {
                roles,
                finding: StatusWarning {
                    code: STOPPED_LOCALLY.to_owned(),
                    detail: format!(
                        "The administrator of this machine stopped the role(s) {roles} at \
                         {since}; nothing the controllers store or send lifts the stop: {}",
                        lifts.join("; ")
                    ),
                    params: BTreeMap::from([
                        ("roles".to_owned(), roles.to_string()),
                        ("since".to_owned(), since),
                        ("command".to_owned(), starts.join("; ")),
                    ]),
                },
            }
        }
        Err(problem) => LocalStop {
            roles: RoleSet::from_iter([Role::Dns, Role::Dhcp]),
            finding: StatusWarning {
                code: LOCAL_STOP_UNREADABLE.to_owned(),
                detail: format!(
                    "{file} cannot be read ({problem}), so the dns and dhcp roles do not run on \
                     this machine: fix or remove the file {}",
                    elevated("").0
                ),
                params: BTreeMap::from([
                    ("file".to_owned(), file),
                    ("problem".to_owned(), problem),
                ]),
            },
        },
    })
}

/// The local stop of this start, read once from beside the configuration of `tenko serve`.
pub fn at_start() -> Option<LocalStop> {
    static STOP: OnceLock<Option<LocalStop>> = OnceLock::new();
    STOP.get_or_init(|| read(&crate::prepared::record_path().with_file_name(FILE_NAME)))
        .clone()
}

/// The reason a role the local stop keeps off does not start.
pub fn reason(role: Role) -> String {
    format!(
        "the {role} role is stopped on this machine by its administrator; {}",
        lift(role)
    )
}

/// A verb of `tenko dns` and `tenko dhcp` for the role on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum Verb {
    /// Stop this role on this machine until `start` lifts it, whatever the controllers store
    /// or send (an elevated administrator on Windows; root on Linux runs `sudo
    /// /usr/local/sbin/tenko <role> shutdown`)
    Shutdown,
    /// Lift this machine's local stop of the role and restart the service
    Start,
    /// Restart the service on this machine, with every role it runs
    Restart,
}

/// What a verb does: the file's new text (`Some(None)` removes the file, `None` leaves it),
/// whether a running service restarts (without a restart the message is the whole line),
/// and the message so far.
pub type Change = (Option<Option<String>>, bool, String);

/// Decides `verb` for `role` against the stop as [`read`] found it; a file that cannot be
/// trusted reads as both roles stopped, so `start` of one rewrites it with the other.
///
/// # Errors
///
/// The exit status and the line of a refused verb: `restart` of a stopped role.
pub fn apply(role: Role, verb: Verb, stop: Option<&LocalStop>) -> Result<Change, (u8, String)> {
    let now = stop.map_or(RoleSet::EMPTY, |stop| stop.roles);
    let new: RoleSet = match verb {
        Verb::Shutdown => now.roles().chain([role]).collect(),
        Verb::Start | Verb::Restart => now.roles().filter(|other| *other != role).collect(),
    };
    let lines: String = new.roles().flat_map(|role| [role.as_str(), "\n"]).collect();
    let text = (new != now).then(|| Some(lines).filter(|lines| !lines.is_empty()));
    let still = new.to_string() + if new.is_empty() { "none" } else { "" };
    let (_, start) = elevated(&format!("{role} start"));
    let scopes = |before: &str, after: &str| match role {
        Role::Dhcp => format!("{before}{SCOPES_COME_BACK}{after}"),
        _ => String::new(),
    };
    let said = match (verb, now.contains(role)) {
        (Verb::Restart, true) => {
            let line = format!(
                "the {role} role is stopped on this machine; {start} lifts the stop and starts it"
            );
            return Err((exit::USAGE, format!("[node.local_stop.stopped] {line}")));
        }
        (Verb::Restart, false) => String::new(),
        (Verb::Shutdown, false) => format!(
            "stopped on this machine; nothing the controllers store or send starts it again, and \
             {start} lifts the stop; {}",
            scopes("", "; ")
        ),
        (Verb::Start, true) => format!(
            "the local stop is lifted (still stopped: {still}); the role runs if the node's role \
             set has it (the Nodes page); "
        ),
        // Said again: a first call whose restart failed has not said it.
        (Verb::Shutdown, true) => format!(
            "already stopped on this machine; nothing changed (a service that started before the \
             stop still runs the role: Restart-Service tenko applies it).{}",
            scopes(&format!(" {start} lifts the stop; "), ".")
        ),
        (Verb::Start, false) => "not stopped on this machine; nothing changed (a service that \
             started before a stop was lifted still keeps the role off: Restart-Service tenko \
             applies it)."
            .to_owned(),
    };
    Ok((text.clone(), verb == Verb::Restart || text.is_some(), said))
}

/// `tenko dns|dhcp shutdown|start|restart`; `name` is the command as typed (`dns start`).
pub fn command(
    role: Role,
    verb: Verb,
    name: &str,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (privilege, service) = (Host.privilege(), crate::platform::DEFAULT_SERVICE_NAME);
    let result = run(role, verb, name, &privilege, service, out, err);
    let _ = match &result {
        Ok(line) => writeln!(out, "{line}"),
        Err((_, line)) => writeln!(err, "tenko {name}: {line}"),
    };
    result.map_or_else(|(status, _)| status, |_| exit::OK)
}

/// The stop file service `service` reads on Windows, by the reader's own rule: beside the
/// configuration file the Service Control Manager starts it with.
fn stop_file(service: &str) -> Result<PathBuf, String> {
    let config = platform::service_config(service)?;
    Ok(prepared::beside(Some(&config), prepared::Platform::current()).with_file_name(FILE_NAME))
}

/// The folder of the stop file of this machine's service on Windows.
pub fn folder() -> Option<PathBuf> {
    let file = stop_file(platform::DEFAULT_SERVICE_NAME).ok()?;
    file.parent().map(Path::to_path_buf)
}

/// The verb on Windows, for a process with `privilege` and the service named `service`; on
/// Linux root runs the installer's command (ADR 0040), never this.
fn run(
    role: Role,
    verb: Verb,
    name: &str,
    privilege: &Privilege,
    service: &str,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<String, (u8, String)> {
    if cfg!(not(windows)) || !matches!(privilege, Privilege::Privileged { .. }) {
        let (way, command) = elevated(name);
        let why = match privilege {
            Privilege::Unreadable { why } => format!("{why}; "),
            _ => String::new(),
        };
        let line = format!("[node.local_stop.privilege] {why}run it {way}: {command}");
        return Err((exit::USAGE, line));
    }
    let failed = |message: String| (exit::FAILURE, message);
    let path = stop_file(service).map_err(|why| (exit::USAGE, why))?;
    let stop = read(&path);
    for stop in stop
        .iter()
        .filter(|s| s.finding.code == LOCAL_STOP_UNREADABLE)
    {
        let _ = writeln!(err, "tenko: {}", stop.finding.detail);
    }
    let (text, restart, said) = apply(role, verb, stop.as_ref())?;
    if !restart {
        return Ok(format!("{role}: {said}"));
    }
    // shortcut: no lock, so two administrators who change the stop at the same instant can
    // lose one change; add a lock file once the uninstall removes it with the stop.
    match &text {
        Some(Some(text)) => write_private(&path, text.as_bytes()).map_err(|e| e.to_string()),
        Some(None) => std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display())),
        None => Ok(()),
    }
    .map_err(|error| failed(format!("[node.local_stop.write] {error}; nothing changed")))?;
    let waiting = || {
        let _ = writeln!(
            out,
            "{role}: the service is starting; waiting for its start to end before the restart"
        );
    };
    let written = text.as_ref().map_or("", |_| "the stop is written; ");
    match platform::restart_if_running(service, waiting) {
        Ok(true) => Ok(format!("{role}: {said}the service restarted.")),
        Ok(false) if verb == Verb::Restart => {
            let (_, start) = elevated("service start");
            Err((
                exit::USAGE,
                format!("the service is not running; start it with: {start}"),
            ))
        }
        Ok(false) => Ok(format!(
            "{role}: {said}the service is not running, so this applies at its next start."
        )),
        Err(error) => Err(failed(format!(
            "[node.local_stop.manager] {written}the service did not restart: {error}; Get-Service \
             {service} shows whether it runs: Start-Service {service} starts a stopped one, and \
             Restart-Service {service} applies the stop to a running one (the Application log, \
             source {service}, has the reason)"
        ))),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use tenko_core::testing::TempDir;

    use super::*;

    /// Writes a stop as root's command leaves it, file 0644 in a directory 0755, whatever
    /// the umask of the test.
    pub(crate) fn put(path: &Path, text: &str) {
        std::fs::write(path, text).expect("file");
        #[cfg(unix)]
        for (path, mode) in [(path, 0o644), (path.parent().expect("dir"), 0o755)] {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
    }

    fn set(text: &str) -> RoleSet {
        text.parse().expect("roles")
    }

    fn stopped(path: &Path) -> RoleSet {
        read(path).expect("a stop").roles
    }

    #[test]
    fn a_missing_stop_stops_nothing() {
        let dir = TempDir::new("local-stop-missing");
        assert_eq!(read(&dir.join(FILE_NAME)), None);
    }

    #[test]
    fn a_written_stop_reads_with_its_time() {
        let dir = TempDir::new("local-stop-read");
        let path = dir.join(FILE_NAME);
        for (text, roles) in [
            ("dhcp\n", "dhcp"),
            ("dns\ndhcp\n", "dns,dhcp"),
            ("dns", "dns"),
        ] {
            put(&path, text);
            let stop = read(&path).expect("a stop");
            assert_eq!(stop.roles, set(roles), "{text:?}");
            assert_eq!(stop.finding.code, STOPPED_LOCALLY);
            assert_eq!(stop.finding.params["roles"], roles);
            let starts: Vec<String> = (roles.split(','))
                .map(|role| elevated(&format!("{role} start")).1)
                .collect();
            assert_eq!(stop.finding.params["command"], starts.join("; "));
            assert!(!stop.finding.params["since"].is_empty(), "{stop:?}");
        }
    }

    /// Every form that is not one role name per line stops both roles with the Error
    /// finding, which names the file and never repeats its bytes.
    #[test]
    fn a_malformed_stop_reads_as_both_stopped() {
        let dir = TempDir::new("local-stop-malformed");
        let path = dir.join(FILE_NAME);
        // Its first 4097 bytes are whole lines, so only the size refuses it.
        let big = format!("dhcp\n{}", "dns\n".repeat(1024));
        for text in [
            "",
            "\n",
            "dns\n\n",
            "dns \n",
            " dns\n",
            "dns\r\n",
            "controller\n",
            "DNS\n",
            "stopped=dns\n",
            &big,
        ] {
            put(&path, text);
            let stop = read(&path).expect("a stop");
            assert_eq!(stop.roles, set("dns,dhcp"), "{text:?}");
            assert_eq!(stop.finding.code, LOCAL_STOP_UNREADABLE, "{text:?}");
            assert_eq!(stop.finding.params["file"], path.display().to_string());
            let problem = &stop.finding.params["problem"];
            assert!(
                !problem.starts_with("group or others"),
                "{text:?}: {problem}"
            );
            assert!(!stop.finding.detail.contains("stopped="), "{stop:?}");
        }
        std::fs::remove_file(&path).expect("remove");
        std::fs::create_dir(&path).expect("a directory in its place");
        assert_eq!(stopped(&path), set("dns,dhcp"));
    }

    /// A file or a directory another account may write is no stop root wrote.
    #[cfg(unix)]
    #[test]
    fn a_group_writable_stop_reads_as_unreadable() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new("local-stop-writable");
        let path = dir.join(FILE_NAME);
        std::fs::write(&path, "dns\n").expect("file");
        let chmod = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        };
        chmod(dir.path(), 0o755);
        chmod(&path, 0o644);
        assert_eq!(read(&path).expect("a stop").finding.code, STOPPED_LOCALLY);
        for mode in [0o664, 0o646] {
            chmod(&path, mode);
            assert_eq!(stopped(&path), set("dns,dhcp"), "{mode:o}");
        }
        chmod(&path, 0o644);
        chmod(dir.path(), 0o775);
        let stop = read(&path).expect("a stop");
        assert_eq!(stop.finding.code, LOCAL_STOP_UNREADABLE, "the directory");
    }

    /// A symbolic link in the file's place is not a regular file.
    #[cfg(unix)]
    #[test]
    fn a_linked_stop_reads_as_unreadable() {
        let dir = TempDir::new("local-stop-link");
        std::fs::write(dir.join("elsewhere"), "dns\n").expect("file");
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join(FILE_NAME)).expect("link");
        assert_eq!(stopped(&dir.join(FILE_NAME)), set("dns,dhcp"));
    }

    /// The verb on the file whose bytes are `before` (`None`: no file), as the command reads
    /// it: the new bytes, or `Some(None)` for removal, whether a running service restarts,
    /// and the message.
    fn on(before: Option<&str>, role: Role, verb: Verb) -> Result<Change, (u8, String)> {
        let dir = TempDir::new("local-stop-apply");
        let path = dir.join(FILE_NAME);
        if let Some(text) = before {
            put(&path, text);
        }
        apply(role, verb, read(&path).as_ref())
    }

    /// Every rule of the file: a stop adds its role, a start removes it and removes the file
    /// with the last one, a second shutdown or a start of a role that is not stopped writes
    /// and restarts nothing, and a restart of a stopped role is refused.
    #[test]
    fn the_verbs_follow_the_rules_of_the_file() {
        let written = |text: &str| Some(Some(text.to_owned()));
        let (dns, dhcp) = (Role::Dns, Role::Dhcp);
        let (shutdown, start, restart) = (Verb::Shutdown, Verb::Start, Verb::Restart);
        for (before, role, verb, text, restarts, said) in [
            (
                None,
                dns,
                shutdown,
                written("dns\n"),
                true,
                "stopped on this machine;",
            ),
            (
                Some("dns\n"),
                dhcp,
                shutdown,
                written("dns\ndhcp\n"),
                true,
                "lifts the stop",
            ),
            (Some("dns\n"), dns, shutdown, None, false, "already stopped"),
            (
                Some("dhcp\ndns\n"),
                dns,
                start,
                written("dhcp\n"),
                true,
                "still stopped: dhcp",
            ),
            (
                Some("dhcp\n"),
                dhcp,
                start,
                Some(None),
                true,
                "still stopped: none",
            ),
            (
                None,
                dns,
                start,
                None,
                false,
                "not stopped on this machine; nothing changed (a service that started before a \
                 stop was lifted still keeps the role off: Restart-Service tenko applies it).",
            ),
            (Some("dhcp\n"), dns, restart, None, true, ""),
            (None, dhcp, restart, None, true, ""),
            // A file that cannot be trusted reads as both stopped; a start keeps the other.
            (
                Some("dns \n"),
                dns,
                start,
                written("dhcp\n"),
                true,
                "still stopped: dhcp",
            ),
        ] {
            let case = format!("{before:?} {role} {verb:?}");
            let (new, restart_now, line) = on(before, role, verb).expect(&case);
            assert_eq!((new, restart_now), (text, restarts), "{case}");
            assert!(line.contains(said), "{case}: {line}");
        }
        for before in [Some("dns\n"), Some("dns\ndhcp\n"), Some("controller\n")] {
            let (status, line) = on(before, dns, restart).expect_err("refused");
            assert_eq!(status, exit::USAGE);
            assert!(line.starts_with("[node.local_stop.stopped]"), "{line}");
        }
    }

    /// A stop of `dhcp` says that the active scopes come back with the role, and where they are
    /// switched off, also when the role is stopped already: the restart of the first call may
    /// have failed. A stop of `dns` says nothing of scopes.
    #[test]
    fn a_stop_of_dhcp_names_the_scopes_that_come_back() {
        for before in [None, Some("dns\n"), Some("dhcp\n")] {
            let (_, _, said) = on(before, Role::Dhcp, Verb::Shutdown).expect("stopped");
            assert!(
                said.contains(
                    "lifts the stop; if the node has the DHCP role, every active scope then \
                     serves clients again"
                ) && said.contains("untick Serve clients in the web UI, on the Settings tab"),
                "{before:?}: {said}"
            );
        }
        for before in [None, Some("dns\n")] {
            let (_, _, said) = on(before, Role::Dns, Verb::Shutdown).expect("stopped");
            assert!(!said.contains("scope"), "{said}");
        }
    }

    /// What the command writes is what the service reads, for every stop it can write.
    #[test]
    fn the_written_stop_reads_back() {
        let dir = TempDir::new("local-stop-round-trip");
        let path = dir.join(FILE_NAME);
        for (role, verb, roles) in [
            (Role::Dns, Verb::Shutdown, "dns"),
            (Role::Dhcp, Verb::Shutdown, "dns,dhcp"),
            (Role::Dns, Verb::Start, "dhcp"),
        ] {
            let (text, ..) = apply(role, verb, read(&path).as_ref()).expect("applied");
            put(&path, &text.flatten().expect("a stop"));
            let stop = read(&path).expect("a stop");
            assert_eq!(stop.roles, set(roles), "{role} {verb:?}");
            assert_eq!(stop.finding.code, STOPPED_LOCALLY, "{role} {verb:?}");
        }
        let (text, ..) = apply(Role::Dhcp, Verb::Start, read(&path).as_ref()).expect("start");
        assert_eq!(text, Some(None), "the last start removes the file");
    }

    /// A process that is not elevated, or whose elevation is not known or cannot be read,
    /// gets exit 2 and the command to run instead, with why when its elevation cannot be
    /// read, before the stop is read or written; on Linux an elevated one too, since root
    /// runs the installer's command there.
    #[test]
    fn the_verbs_refuse_a_caller_that_is_not_elevated() {
        let unreadable = Privilege::Unreadable {
            why: "its token could not be read (the test says so)".to_owned(),
        };
        let refused = [Privilege::Unprivileged, Privilege::Unknown, unreadable];
        let root = Privilege::Privileged {
            why: "the test says so".to_owned(),
            advice: None,
        };
        for privilege in refused
            .into_iter()
            .chain(cfg!(not(windows)).then_some(root))
        {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let service = "tenko-test-never-registered";
            let result = run(
                Role::Dns,
                Verb::Shutdown,
                "dns shutdown",
                &privilege,
                service,
                &mut out,
                &mut err,
            );
            let (status, line) = result.expect_err("refused");
            assert_eq!(status, exit::USAGE, "{privilege:?}");
            let way = if cfg!(windows) {
                r#"run it in an elevated PowerShell: & "C:\Program Files\Tenko\tenko.exe" dns shutdown"#
            } else {
                "run it as root: sudo /usr/local/sbin/tenko dns shutdown"
            };
            let why = match privilege {
                Privilege::Unreadable { .. } => "its token could not be read (the test says so); ",
                _ => "",
            };
            assert_eq!(
                line,
                format!("[node.local_stop.privilege] {why}{way}"),
                "{privilege:?}"
            );
            assert!(out.is_empty() && err.is_empty(), "{privilege:?}");
        }
    }

    /// An elevated process on a machine without the service refuses with exit 2 and says
    /// so; it does not fall back to a default folder.
    #[cfg(windows)]
    #[test]
    fn an_elevated_verb_without_the_service_refuses() {
        let elevated = Privilege::Privileged {
            why: "the test says so".to_owned(),
            advice: None,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let service = "tenko-test-never-registered";
        let result = run(
            Role::Dhcp,
            Verb::Start,
            "dhcp start",
            &elevated,
            service,
            &mut out,
            &mut err,
        );
        let (status, line) = result.expect_err("refused");
        assert_eq!(status, exit::USAGE);
        assert!(line.contains("the service is not installed"), "{line}");
        assert!(out.is_empty() && err.is_empty());
    }

    /// A member of tenko-cli who types the verbs gets root's command, not a parser error.
    #[cfg(not(windows))]
    #[test]
    fn this_binary_names_roots_command_on_linux() {
        use clap::Parser as _;
        for (args, line) in [
            (
                ["tenko", "dns", "shutdown"],
                "tenko dns shutdown: [node.local_stop.privilege] run it as root: sudo \
                 /usr/local/sbin/tenko dns shutdown\n",
            ),
            (
                ["tenko", "dhcp", "restart"],
                "tenko dhcp restart: [node.local_stop.privilege] run it as root: sudo \
                 /usr/local/sbin/tenko dhcp restart\n",
            ),
        ] {
            let cli = crate::Cli::try_parse_from(args).expect("the verbs parse");
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(crate::execute(&cli, &mut out, &mut err), exit::USAGE);
            assert_eq!(String::from_utf8(err).expect("text"), line);
            assert_eq!(out, b"");
        }
    }
}
