# Refusals

Every refusal an operator can meet when Tenko is installed, updated, started, run as a
privileged command, when the Windows takeover script checks its host and reads the domain, or
when the script that moves a network from two Windows DHCP servers guides an administrator.
The rule each one is measured against is in `CONTRIBUTING.md`, "Non-negotiable rules", item 7:
**refuse** where the control holds a real boundary at that moment, **fix** where the project
owns the setting, **warn** where the control can only detect a state that could be used later.

Not listed: validation of an API request body, a configuration that does not parse (`tenko
config check`), a port another program holds, and the consistency stops of the takeover's
windows. Code and message are quoted from the source; a placeholder in angle brackets stands
for the value the message prints.

Columns: **Class** is what the rule makes of the control: `refuse` (it holds a real boundary),
`should be fix`, or `should be warn`. **Fix printed** is what the message tells the operator
to do today. **Way through** is whether a person who does it right can go on. A path under
**Where** that names no top directory is under `crates/tenko/src/`.

## Install on Linux (`deploy/install.sh`)

| Where | Code or first words | Object | Refused | Class | Fix printed | Way through |
|---|---|---|---|---|---|---|
| `main` | "Run as root (sudo bash install.sh ...)" | the installer's user id | an install or update without root (`--check` and `--dry-run` run unprivileged) | refuse | the command | yes |
| `parse_args`, `admin_secret_problem` | "the administrator's password is refused, …" | the password from `--password-stdin` or `TENKO_ADMIN_PASSWORD` | digits only, too short, a line break | refuse | the rule it broke | yes: another password |
| `parse_args`, `valid_url` | "--release-url: an https URL (plain http only to …loopback…)"; the same for `TENKO_GITHUB_API` | the download source | plain HTTP to a host other than loopback | refuse | the accepted form | yes |
| `get_binary`, `check_binary` | "… does not match SHA256SUMS (or is not listed there); nothing was installed"; "… is not an ELF x86_64 executable"; "… reports version …, not …" | the release file | a file the checksum list does not vouch for, not the binary, or another version | refuse | none for the checksum; the release file name for the others | yes: the release's file |
| `check_data_dir` | "--data-dir … is a symbolic link; give the directory itself" | the data directory path | a link | refuse | the fact | yes |
| `check_data_dir` | "--data-dir … exists, is not empty, and is not the account's data directory (owner …, mode …)" | an existing data directory | owner other than `tenko` with files in it | refuse | `chown tenko:tenko <dir> && chmod 0711 <dir>` | yes |
| `check_data_dir` | the same message | an existing data directory | owner `tenko`, mode other than 0711 or 0700 | should be fix | as above | yes |
| `answers`, `valid_data_dir` | "--data-dir: invalid value '…'" | the data directory path | below `/home`, `/root`, `/run`, `/tmp`, `/etc`, `/usr`, or not a plain absolute path; the unit's `ProtectHome`, `ProtectSystem=strict` and `PrivateTmp` leave the service no writable path there | refuse | none, and no reason | yes: another path |
| `stage_for_account` | "The account tenko cannot run …" | the temporary directory | a directory the account cannot pass or a `noexec` mount, since root runs nothing the account can write | refuse | `TMPDIR=/var/tmp bash install.sh …` | yes |
| `step_cli` | "… exists and is not root's own directory without group or other write; fix or remove it" | `/opt/tenko`, `/opt/tenko/cli` | a link, another owner, group or other write | refuse | "fix or remove it", no command | yes |
| `step_cli` | "… is a directory; remove it and run this script again" | `/opt/tenko/cli/tenko` | a directory where the link goes | refuse | the step | yes |
| `plan_kek`, `step_kek` | "--kek sealed: …" | the key-encryption key with `--kek sealed` | a host where `systemd-creds` cannot seal or the service manager does not hand the credential over | refuse | the reason, not the way (`--kek auto` falls back to a plain file with a warning) | yes |

## Install on Windows (MSI, `tenko service install`)

The MSI runs `tenko service install` and, on an upgrade, `tenko service start` with
`Return="check"` (`deploy/windows/wix/Package.wxs`): each refusal below fails the package,
which rolls back.

| Where | Code or first words | Object | Refused | Class | Fix printed | Way through |
|---|---|---|---|---|---|---|
| `Package.wxs`, `Launch` | "A Windows service named tenko exists already, registered without this installer." | the service `tenko` | a service the package did not install | refuse | `tenko service uninstall`, then run the installer again | yes |
| `Package.wxs`, `MajorUpgrade` | "A newer version of [ProductName] is already installed." | the installed product | a downgrade | refuse | uninstall first | yes |
| `platform/service_policy.rs`, `check_account` | `service.account_shared` | the service account | `LocalSystem`, `LocalService`, `NetworkService` | refuse | the virtual account `NT SERVICE\<name>` | yes |
| `platform/service_policy.rs`, `data_dir_plan` | `service.data_dir_link` | the data directory path | a link or a junction | refuse | the fact ("must be a directory") | yes |
| `platform/service_policy.rs`, `data_dir_plan` | `service.data_dir_no_layout` | a data directory with data | no `updates\current\tenko.exe` | refuse | `--no-update-layout`, or restore into a new directory | by hand yes; the MSI passes no `--no-update-layout`, so a new directory only |
| `platform/service_policy.rs`, `data_dir_plan` | `service.data_dir_in_use` | a data directory with data | an owner or access list other than the one `service install` sets, or one it cannot compare | refuse | the account it was set up for, or a new or empty directory | yes, the data stays behind |
| `platform/service_policy.rs`, `adoption_outcome` | "the service runs version … and did not adopt this binary" | the installer's `tenko.exe` at the upgrade's start | a version that refuses the store (the Application log names why) | refuse | none: the log | depends on the logged cause |

## Update and service start

| Where | Code or first words | Object | Refused | Class | Fix printed | Way through |
|---|---|---|---|---|---|---|
| `deploy/install.sh`, `step_upgrade` | "tenko upgrade check refused the data directory (exit …)" | the data directory, checked by the new version on a copy | any `refused` verdict below; the old version keeps running | refuse | `docs/upgrades.md`, section 5.3 | yes |
| `deploy/install.sh`, `is_old_bootstrap` | "… runs …, which this installer removes: delete that line from the drop-in" | an operator drop-in | it runs the old bootstrap binary | refuse | `systemctl edit tenko` | yes |
| `deploy/install.sh`, `config_add_kek_file` | "… has a [kek] section; set provider = \"file\" and path = …" | `tenko.toml` | a `[kek]` section the installer would contradict | refuse | the two keys, or `--reconfigure` | yes |
| `upgrade/datadir.rs`, `preflight`, `reconcile`, `space_problem` | `upgrade.format_newer` (exit 3), `upgrade.migration_missing`, `upgrade.format_mismatch`, `upgrade.no_space` | the data directory format | newer format, a missing step, marker and record disagree, too little space for the copy | refuse | per code: the newer version or the copy, an intermediate release, a matching copy, the bytes to free | yes |
| `upgrade/datadir.rs`, `migrate` | `upgrade.migration_failed` ("the migration to format … failed: …") | a migration step | it returned an error; its batch is not committed | refuse | none | the previous version still reads the directory; nothing for the new one |
| `serve/mod.rs`, `start` (probation) | `upgrade.attempt_unreadable` | the update attempt record | it cannot be used | refuse | none | unverified |
| `serve/mod.rs`, step `kek`; `crates/tenko-vault/src/error.rs` | `vault.kek.unavailable` ("no usable key-encryption key: …") | the key-encryption key | missing, unreadable, or not unsealable on this host | refuse | none beyond the reason | yes: the key or credential back |
| `crates/tenko-cluster/src/peers/mod.rs`, `join` | `cluster.join.format_newer` | a joining controller | a binary that does not know the cluster's format | refuse | upgrade the joining controller first | yes |

## Privileged command line

`exec.unsafe_owner` exits with status 2 and comes from `crates/tenko/src/exec.rs`
(`check_with`, `Refusal`'s `Display`). The commands it covers are listed in
`guarded_paths` and in `docs/backup.md`, "Who runs the offline commands".

| Where | Code or first words | Object | Refused | Class | Fix printed | Way through |
|---|---|---|---|---|---|---|
| `exec.rs`, `check_with` | `exec.unsafe_owner`, "refusing to run as root: the directory … belongs to …"; for a path not created yet "<path> does not exist yet, and the directory above it … belongs to …" | data directory or a directory the command uses, or the nearest existing directory above it (Linux) | root over another account's files | refuse | the command as that account, in a form of [backup.md](backup.md) section 3; for `serve` only `systemctl start tenko` | yes |
| `exec.rs`, `check_with` | `exec.unsafe_owner`, "refusing to run as root: this executable … belongs to …" or "the directory of this executable … belongs to …" | this binary and the directory that holds it (Linux, every command) | root running a file another account owns or could swap | refuse | the command as that account, in a form of [backup.md](backup.md) section 3; for a command that signs in, a workstation or a member of `tenko-cli`; and `sudo /usr/local/sbin/tenko dns shutdown` for the local stop | yes |
| `exec.rs`, `Refusal::write_fix` | `exec.unsafe_owner`, "… belongs to root (0), and its mode lets group <gid>, others write it; only root may write it: chmod go-w <path>" | a root-owned binary, its directory, or a directory the command uses, with a group or other write bit (Linux; the group root counts) | root working where another account can write | refuse | `chmod go-w <path>` | yes |
| `exec.rs`, `Refusal::write_fix` | `exec.unsafe_owner`, "… its mode lets … write it; name a directory only root may write instead, such as one created with install -d -m 0700 <new directory>" | a sticky shared directory such as `/tmp` named as a directory the command uses (Linux) | as above; the shared directory keeps its mode | refuse | `install -d -m 0700 <new directory>` | yes |
| `exec.rs`, `Refusal::write_fix` | `exec.unsafe_owner`, "<path> does not exist yet, and the directory above it … lets … write it; create it for root alone first, install -d -m 0700 <path>, and run the command again" | a path the command would create below a directory others may write (Linux) | as above | should be fix | `install -d -m 0700 <path>` | yes |
| `exec.rs`, `linux::classify` | `exec.unsafe_owner`, "refusing to run as root" | a process that holds `CAP_DAC_OVERRIDE` or another capability that reaches other accounts' files, but is not root | as above | refuse | as above, but the line says "as root" and not the capability | yes |
| `exec.rs` | `exec.unsafe_owner`, "refusing to run because …, and a process whose privileges cannot be read counts as privileged" | the process (`/proc/self/status`; on Windows `whoami.exe` within 30 s) | privileges that cannot be read | refuse | the platform's usual advice | yes |
| `exec.rs`, `host::owner`; `platform/service_policy.rs`, `parse_sddl` | `exec.unsafe_owner`, "… has an owner that could not be read (its security descriptor could not be read)" | a checked path on Windows whose security descriptor the parser cannot account for in full (text before the first tag, a tag twice, an unclosed parenthesis or quotation mark, an unknown flag, text between or after the entries), a NULL list on a real file included | an elevated process on a list it cannot read (fail closed) | refuse | the usual Windows advice (`tenko service start`, or the MSI's payload), which does not repair the list | yes: a readable list |
| `exec.rs`, `Refusal::write_fix` | `exec.unsafe_owner`, "refusing to run with a privileged token (…): the directory … belongs to Administrators …, and its access list lets … write it" | a directory the command uses, or the directory above a path not created yet, that `SYSTEM` or Administrators own and another account may write: every allowing entry kind counts (only `D`, `OD`, `XD` deny), and a NULL list in the descriptor text counts as Everyone (on a real file it reads as unreadable, row above); the data directory of an installed node is the common case (the service account writes it) | an elevated process in a directory a less privileged account writes | refuse | none: "there is no way yet to run this command as that account by hand" | no |
| `exec.rs`, `Refusal::write_fix` | `exec.unsafe_owner`, "refusing to run with a privileged token (…): this executable … / the directory of this executable … belongs to …, and its access list lets … write it; only SYSTEM and Administrators may write it: icacls …" | `tenko.exe` or its directory, owned by `SYSTEM` or Administrators, that another account may write (`setup token` gets no exception here) | an elevated process running a file someone else could swap, or loading a library beside it | refuse | `icacls "<path>" /inheritance:r /grant:r` for `SYSTEM` and Administrators (full) and Users (read), then `/remove:g <account>` for what is left, or the MSI's payload; the fix removes inheritance, on which the owner has an open question | yes |
| `exec.rs` | `exec.unsafe_owner`, "refusing to run with a privileged token" | a path that a non-privileged Windows account owns, or `tenko.exe` or its directory that a service account (`S-1-5-80-…`) owns | an elevated or `SYSTEM` process | refuse | `serve`: `tenko service start`; other commands: run `C:\Program Files\Tenko\tenko.exe` | yes |
| `exec.rs` | `exec.unsafe_owner`, "… belongs to <account> (<SID>); that owner is the reason …" | `tenko.exe` or its directory that an owner other than a service account (`S-1-5-80-…`) owns, such as a copy unpacked as the built-in Administrator | an elevated or `SYSTEM` process running a file only `SYSTEM`, Administrators or TrustedInstaller may own | refuse | `icacls "<tenko.exe>" /setowner "*S-1-5-32-544"` and the same for its directory, or the directory alone when the directory is refused; the next run names any account that may still write it; `tenko service install` to run the server | yes |
| `exec.rs`, `token` advice | `exec.unsafe_owner`, "… its token holds …" | a Tenko service's virtual account with more than `SeChangeNotifyPrivilege` | a token with a privilege beyond its account | refuse | `sc.exe privs <service> SeChangeNotifyPrivilege`, or `tenko service install` | yes |
| `exec.rs` | `exec.unsafe_owner` for `dns`/`dhcp shutdown`, `start`, `restart` | the folder of the local stop file (Windows) | an owner or writer other than `SYSTEM` and Administrators | refuse | `icacls … /setowner`, `icacls … /remove:g`, `msiexec /fa <package>` | yes |
| `local_role.rs`, `run` | `node.local_stop.privilege` | the local stop of a role | a process that is not elevated (Windows) or not root | refuse | `sudo /usr/local/sbin/tenko <role> <verb>`, or the elevated PowerShell form | yes |
| `deploy/install.sh`, `root_command_text` (`/usr/local/sbin/tenko`) | `node.local_stop.write` | `/etc/tenko` and its lock | group or other write, or a lock that is a link | refuse | remove the lock link, run the installer again | yes |
| `deploy/install.sh`, `root_command_text` | "as root this command only stops, starts and restarts …"; "run it as root or as one account, not with a mixed user id" | root's command | any other command as root; a mixed user id | refuse | an account in `tenko-cli` | yes |
| `kek.rs`, `check_settings` | `vault.kek.unavailable` ("… the service has its key from …/kek.cred, which only the service manager opens, and this command was started without it …") | the key settings of `backup restore`, an offline `backup create`, `kek rotate`, `cluster join` | the default provider, while the installer's sealed key lies beside the configuration file; or `provider = "systemd_credential"` without the credential of the service manager | refuse | `docs/backup.md`, section 6, which has the `systemd-run` form; or the provider's name in `[kek]` | yes |
| `kek.rs`, `check_settings`; `crates/tenko-vault/src/kek/dir.rs`, `check_plain` | `vault.kek.plain_refused` ("… this command would write the key-encryption key as a plain file, since …") | the new key generation of `backup restore`, `kek rotate`, `cluster join` | `systemd-creds` cannot seal for the account, at the start of the command or when it writes, and nobody asked for a plain key | refuse | `docs/backup.md`, section 6: a key file, a sealed key, or `TENKO_KEK__ALLOW_PLAIN=true` for the one command | yes |
| `kek.rs`, `run` | "this controller is a member of a cluster of … controllers; rotate online …" | `tenko kek rotate` | a controller in a cluster | refuse | `POST /system/kek/rotate` or the web UI | yes |
| `cluster/recover.rs`, `check_offline_write` | "this controller stopped writing (…)" | offline writers (`kek rotate`) | a fenced controller | refuse | `docs/cluster.md`, sections 12.3 and 12.11 | yes |
| `crates/tenko-vault/src/kek/dir.rs`, `check_plain` | `vault.kek.plain_refused` | a new or restored key generation | a plain generation beside a sealed one | refuse | make the sealing work again, or the key settings of the service (`docs/backup.md`, section 6) | yes; `kek.allow_plain = true` lifts it (`docs/secrets.md`, section 8) |
| `client/login.rs`, `token` | "tenko setup token: cannot read …; run it as the account that runs `tenko serve`" | `<data_dir>/setup-token` | an account that cannot read it, or a file without a token's shape (the start-up guard lets it read a data directory others may write; the binary and its directory get no such exception) | refuse | the account; on Windows the Start menu entry elevates (`setup-token.cmd`) | yes |
| `backup/restore.rs`, `restore` | `backup.restore.target_not_empty`; `backup.in_use` | the target data directory | a store already there; a running server | refuse | restore into an empty directory; stop the server | yes |
| `backup/create.rs`, `existing_dir_not_link`; `docs/backup.md` | `backup.io` ("the path is a symbolic link; refusing to follow it") | `store`, `restored`, `restored.json` under the target | a link, or what an earlier restore left | refuse | the leftover is named; move it away | yes |
| `backup/create.rs`, `check_keys` | `backup.check_failed` ("…; no backup was written, since it would not bring the installation back") | the keys that go into a backup, and its secrets | the active key or the key of a secret is not among them; or a secret, named by its id, is damaged | refuse | a key: the server's own key settings, or an online backup; on a cluster member, try again in a minute. A secret: delete it or its object, and create it again | yes; for a secret that cannot be deleted (the key of the internal CA), an earlier backup |
| `backup/restore.rs`, `check` | `backup.check_failed` ("the backup lacks the installation's active key-encryption key …") | a backup file under `tenko backup verify` | the active key is not in it, although its secrets open | refuse (`backup restore` warns with the same text) | restore it with `[kek]` settings that hold the missing key, or with a new key file and the old ones as `retired` | yes |
| `backup/restore.rs`, `check_provider` | `backup.key.invalid` ("the file provider seals the key generations under its key file …, which does not exist") | the target's key file | a missing file | refuse | create it (32 random bytes) | yes |
| `backup/restore.rs`, `unpack` | `backup.format_newer` (exit 11) | the backup | a newer data format | refuse | restore with a newer Tenko | yes |
| `backup/error.rs`, `backup/restore.rs`, `verify_store` | `backup.key.refused`; `backup.archive.not_a_backup`, `.unsupported`, `.corrupt`; `backup.digest_mismatch`; `backup.check_failed` | the backup and the restored store | a wrong passphrase or key; a damaged or foreign file; a restored state that differs from the record (format, CA root, secrets) | refuse | none | yes: the right key, or another backup |

## Windows takeover script (`deploy/windows/takeover/Tenko-Takeover.ps1`)

All exit with status 1 before anything changes.

| Where | Code or first words | Object | Refused | Class | Fix printed | Way through |
|---|---|---|---|---|---|---|
| `Assert-TkHost` | "the takeover runs on a domain-joined Windows machine"; "this copy is not a release build"; "run the script elevated" | the host, the file, the process | not Windows, not a release copy, not elevated | refuse | the step | yes |
| `Assert-TkHost` | "PowerShell runs this script in <mode>: the domain's AppLocker or App Control for Business policy must allow the file" | the language mode | anything but `FullLanguage` | refuse | allow the file by signature or hash (takeover `README.md`) | yes |
| `Assert-TkHost`, `Get-TkDiscovery` | "the logon this runs under is not a member of Domain Admins [of <domain>]" | the logon token | no Domain Admins SID | refuse | the fact | yes |
| `Assert-TkTrustedTree` (from `Open-TkState`) | "… is owned or writable by an account other than SYSTEM and Administrators, or is a link: remove it and run again" | each level of `%ProgramData%\Tenko\takeover\<domain>` and everything in it | another owner or writer, inherited ones included, or a reparse point | refuse | remove it; a missing level is created protected | yes |
| `Get-TkPayload`, `Assert-TkPayloadFile` | "… is not the release's …"; "the embedded … does not match its digest" | the embedded and copied payloads | a digest other than the release's | refuse | remove it or put the release's file there; none for a damaged script | yes: the release's script |
| `Connect-TkNode` | "Tenko at <host> runs version …; this script is version …" | script against node | another release | refuse | the script of the node's release | yes |
| `Get-TkDiscovery` | "The zone <zone> takes secure updates only. This release of Tenko cannot yet take over …" | each zone of the plan (the domain and `_msdcs` always are) | secure-only dynamic updates while `$TkKerberosLineComplete` is `$false` | refuse | a later release | no |
| `Get-TkDiscovery` | "The zone <zone> is replicated to '…' / not directory-integrated: its reverse could not put it back" | each zone of the plan | a zone the reverse cannot restore | refuse | none | no |
| `Get-TkDiscovery` | "the DHCP authorization list names …, whose computer object … created under the machine account quota" | the DHCP authorization list | an entry a non-administrator could have created | refuse | remove the entry or the object | yes |
| `Get-TkNodeName` | "the node's name … is on the deny list"; "the name … is taken in <domain>" | Tenko's name in the domain | `wpad`, `isatap`, `localhost`, or a name an account or SPN holds | refuse | another name implied | yes |
| `Resolve-TkRunObject` | "… exists and carries neither the SID nor the mark of this run: it is not used and never removed" (and its siblings: created under the quota, another owner, other writers) | the run's account, computer object, group policy object | an object the run did not make, or one others could change | refuse | none | unverified |
| `Select-TkMirrorHost` | "the domain has no member server for the exporter; a controller is never the mirror host"; "WinRM does not answer on <host>, port 5985" | the mirror host | no member server; no Kerberos WinRM session to it | refuse | none | add a member server; under tiered administration see below |

## Windows move script (`deploy/windows/move/Move-Dhcp.ps1`)

What the guide itself refuses. None of these changes anything in DHCP. The steps it starts have
refusals of their own, which say what to mend; [the page](../deploy/windows/move/README.md) has
the places they point to.

| Where | Code or first words | Object | Refused | Class | Fix printed | Way through |
|---|---|---|---|---|---|---|
| the first line of the release notes (`build/New-MoveNotes.ps1`) | "Nothing was run. The SHA-256 of Move-Dhcp.ps1 is …, and the release has …" | the script in `%ProgramFiles%\TenkoMove` | a digest other than the release's; a file that was there is never written over | refuse | both digests; the release notes and the page say when to delete the file, and when to keep it | yes |
| the first line | "Copy Move-Dhcp.ps1 to … first."; "Open the Command Prompt as administrator. …" | the release page; the folder | no network; no right to write there | refuse | the step | yes |
| `#Requires`, "how it was started", "which way" | Windows' own sentence; "A step needs both -Scope and -Prefix. …"; "this file runs from …, a real folder that only administrators can write" | the window; the parameters; the script's own folder | not elevated, PowerShell 7; a parameter without the network; another folder | refuse | the missing parameters, or none for the guide; the right folder | yes |
| `Protect-Folder` | "… is a link. This line takes it away, in the Command Prompt: …" | the folder `TenkoMove`, on either server | a link | refuse | `rmdir "<folder>"`, then the first line, which checks the file | yes |
| `Protect-Folder` | "<account> may write in …. This line mends it, in the Command Prompt: …" | the folder and the script in it, on either server | a writer other than `SYSTEM`, Administrators, Windows' installer and the inherited `CREATOR OWNER`. The signed-in account's own right is taken back, and that is said | refuse | `icacls "<folder>" /reset /T & icacls "<folder>" /inheritance:r /grant …`, then the first line | yes |
| `Read-Network` | "… has … active networks. This moves exactly one"; "… shares … in failover with …. It must be one"; "the partner of … is written '…' in the failover pair" | the DHCP service of this server | not one active network, not one partner, a partner that is no plain computer name | refuse | the fact | no: the script moves one network of one pair |
| `Read-Network` | "the DHCP service on … does not answer: …"; "the partner of … is …. Windows knows the partner by an address. …" | the same | the service is off or refuses, and the partner is not known yet; a pair made with an address, which the steps refuse too | refuse | Windows' reason, and to start on the other server when a move is open; make the pair with the name | yes |
| `Show-Off` | "<server> ANSWERS NOBODY, and no move is open. …" | the DHCP service and the cards of both servers | a service that is stopped or disabled, or cards that are off, with port 67 shut | refuse | the lines that turn that server on, or the way in the DHCP console for a card with an unusual name, unless Tenko serves the network already. The guide does not run them | yes |
| `Send-File` | "<server> does not answer, or refuses this account: …"; "<server> does not take the file: …" | the partner | remoting or the administrative share refuses, or it is dead | refuse | Windows' reason in one line, the whole of it in `log.txt`, and if this server answers devices | yes |
| `Read-Look` | "the pool is … on …, and … on …"; "no move is open, and not known to answer devices: …" | the two DHCP servers | two different pools; a server that serves nobody already | refuse | make them equal in Windows; the page's "One server is dead" | yes |
| `Find-T`, `New-Plan` | "the move was prepared on <server>, …"; "too few addresses of the pool are free on both servers: …"; "…\plan.json cannot be read back" | the plan; the pool | a second plan; no free run of two addresses; a plan that the disk does not give back | refuse | start it on that server; none; the file | yes for the first and the last |
| `Assert-NoMain` | "Tenko will give … to … to new devices, and a router or a DNS server of Windows' options stands there: …" | the options 3 and 6; the addresses for Tenko | an address that Tenko would give to a new device beside the machine that has it | refuse | keep it out in Windows; when the addresses are kept out already, the page's "Taking the preparations back" first | yes |
| `Add-T` | "These addresses are in use, though Windows does not know it: …" | the addresses for Tenko | a device that answers there. The plan is deleted | refuse | keep them out in Windows: DHCP, the scope, *Address Pool*, *New Exclusion Range* | yes |
| `Add-Early` | "<server> does not answer any more: …" | the DHCP service, while every device is reserved | a server that stops in the middle. A device that it refuses is named, and stops nothing | refuse | Windows' reason; the next start goes on | yes |
| `Start-Evening` | "… and … do not both keep … to … out" | the exclusion on both servers | addresses that Windows can give out while Tenko does | refuse | the fact; the next start keeps them out again | yes |
| `Show-Evening` | "a folder evening is open, but no note in it can be read. …" | `evening\note.json` on both servers | a move that is open and cannot be read | refuse | copy the note from the other server, or the page's "That does not work either" | yes |
| `Write-Log` | "…\log.txt cannot be written: …" | the log | before the evening alone; while a move is open it is said, and the guide goes on | refuse | Windows' reason | yes |
| `Open-Lock` | "a step runs already on <server>. Nothing is changed" | `step.lock` on both servers | a second step beside one that runs | refuse | none needed: the guide shows the words of that step to its end, and reads everything anew | yes |

## Open against the rule

Ordered by how many installs each can stop. Behavior is unchanged; each line is input for a
later package.

1. **Every default Active Directory domain is refused by the takeover** (`Get-TkDiscovery`):
   the domain zone and `_msdcs` are always in the plan and take secure updates only by
   default, so the takeover stops until the Kerberos line is complete. No way through in this
   release; the release notes must say so.
2. **No maintenance path on an installed Windows node** (`exec.unsafe_owner`, service-writable
   data directory): `backup restore`, an offline `backup create`, `kek rotate`, `user unlock`,
   `upgrade check`, `upgrade layout`, the node commands and `cluster join` cannot run by hand.
   No way through, no fix printed. The same text answers any directory of the command that
   `SYSTEM` or Administrators own and another account may write, by any allowing entry.
3. **Tiered administration denies Domain Admins a network logon to member servers**, so the
   session to the mirror host fails. The message is probably "WinRM does not answer on <host>,
   port 5985", which names the wrong fact; no documented way through. Unverified: not run in
   a tiered lab.
4. **`--data-dir: invalid value`** (`install.sh`, `valid_data_dir`) prints neither the reason
   (the unit's sandbox) nor the accepted places.
5. **An existing data directory owned by `tenko` with another mode** (`install.sh`,
   `check_data_dir`): should be fix, the installer can set the mode of its own account's
   directory.
6. **Integrity refusals print no fix** (SHA256SUMS mismatch, `backup.archive.*`,
   `backup.digest_mismatch`, `backup.check_failed`, `backup.key.refused`): the way through is
   another copy or the right key, which the message could say.
7. **`--kek sealed` refusals** print why sealing fails, not that `--kek auto` installs with a
   plain key.
8. **Start and update refusals without a fix**: `upgrade.migration_failed`,
   `upgrade.attempt_unreadable`, `vault.kek.unavailable`, and the Windows upgrade that
   points to the Application log only.
9. **`/opt/tenko` not root's own** (`install.sh`, `step_cli`) says "fix or remove it" with no
   command.
10. **A non-root Linux process with a capability** is told "refusing to run as root": the line
    names the wrong fact (`exec.rs`).
11. **Takeover refusals with no fix or no way through**: a zone the reverse cannot restore,
    an object the run did not make (`Resolve-TkRunObject`, way through unverified), no member
    server for the mirror host.
12. **`service.data_dir_no_layout` through the MSI**: the fix it prints (`--no-update-layout`)
    is not reachable from the package; only a new directory is.
13. **A path the command would create below a directory others may write** (`exec.rs`,
    `Refusal::write_fix`, Linux): should be fix, the command can create its own directory
    with mode 0700 as the printed `install -d -m 0700 <path>` does, refusing a name that
    exists already.
14. **A Windows security descriptor the parser cannot read** (`parse_sddl`, a NULL list on a
    real file included): the line names the fact, but the advice it prints (`tenko service
    start` or the MSI's payload) does not repair the list.
