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

use std::{collections::BTreeMap, io::Read as _, path::Path, sync::OnceLock};

use tenko_api::{
    dto::system::StatusWarning,
    routes::node_roles::{LOCAL_STOP_UNREADABLE, STOPPED_LOCALLY},
};
use tenko_core::{Role, RoleSet, Timestamp};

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

/// How root lifts the stop of `role`.
fn lift(role: Role) -> String {
    if cfg!(windows) {
        format!("an administrator lifts it by removing the line {role} from the file")
    } else {
        format!("root lifts it with `sudo /usr/local/sbin/tenko {role} start`")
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
                     this machine: fix or remove the file as root"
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
}
