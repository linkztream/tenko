# The Windows DHCP mirror

`Tenko-DhcpMirror.ps1` runs every minute on a Windows DHCP server, reads the DHCPv4
configuration and the active leases with the `DhcpServer` module, maps them onto Tenko's
migration IR and pushes the snapshot to a **mirror** on a Tenko controller. Nothing flows
the other way: Tenko opens no connection to the server, holds no Windows credential, and
the script acts on nothing but the HTTP status of the answer. The mirror feeds the diff,
the prepare and the takeover of a scope ([MIGRATION.md](../../../docs/MIGRATION.md),
[active-directory.md](../../../docs/active-directory.md); the design is
[docs/plans/windows-takeover-plan.md](../../../docs/plans/windows-takeover-plan.md),
sections 2.1 to 2.3).

Two files go to the server: the exporter and `Install-TenkoDhcpMirror.ps1`, which
registers the scheduled task. Both run on Windows PowerShell 5.1 and on PowerShell 7, use
the `DhcpServer` module and nothing else, and download nothing.

## Requirements

- Windows Server 2016 or later with the DHCP Server role, Windows PowerShell 5.1 (with
  .NET Framework 4.7.2 or later) or PowerShell 7.
- A Tenko controller with a mirror of kind `windows-dhcp` (created on the connectors
  page). The mirror card shows the three values the install needs: the mirror id, the
  token (shown once) and the SHA-256 fingerprint of the controller's certificate
  authority. Give the mirror the server's address as a source address when you create it
  (one address, or the network the server is in): the token is then accepted from there
  only, and a push from anywhere else is refused like an unknown token (`answer=401` in the
  log). A network is at least a /16 (IPv4) or a /48 (IPv6). That bound does not see what
  a prefix stands for: a NAT64 prefix such as `64:ff9b::/96` is a /96 but covers every IPv4
  address behind the translator, so give the server's own address rather than such a
  prefix. The Hardened profile requires
  a source address; a mirror created without one before the switch to Hardened is refused
  the same way until its token is replaced with one (the system status names it,
  `migrate.mirror.unbound`). If the server reaches Tenko through a reverse proxy, configure
  the proxy as trusted in Tenko (`[tls] trusted_proxies`): otherwise Tenko sees the proxy's
  address, and the source address has to be the proxy's.
- A body that arrives too slowly is cut by the controller's deadline for request bodies
  (`answer=408 code=sys.body_timeout`); the exporter's own request timeout is 30 s.
- At most 1,000 scopes, 10,000 reservations and 20,000 leases per server. Above them the
  exporter warns before it pushes and the controller refuses the push with 422
  `migrate.mirror.invalid`, naming the count.
- An account for the task: a member of `DHCP Users` and of **no** privileged group. A group
  managed service account where the domain has a KDS root key (`CORP\gmsa-mirror$`, no
  password to keep), otherwise a user account with a long random password. The exporter
  refuses to push when its account is a member of `Domain Admins`, `Enterprise Admins`,
  `Administrators`, `DHCP Administrators` or `DnsAdmins`, or is SYSTEM, so a convenient
  misconfiguration fails loudly instead of running the task with rights it does not need.
  The account needs the right **Log on as a batch job** (`SeBatchLogonRight`) on the host
  that runs the task, a group managed service account as much as a user, before the
  install: registering the task does not give it. Grant it to the account, or to a group it
  is in, in the local security policy (`secpol.msc`, Local Policies, User Rights Assignment),
  or, where a Group Policy defines that right for the host, in that policy (then run
  `gpupdate /force`). Without the right the task never starts, and the install stops,
  naming the task, the account and this right; event 101 in the task's history or event
  4625 in the Security log confirms the cause.

## Installing

1. **Take the scripts from the repository** at the tag of the Tenko release your
   controller runs (a checkout of the tag, or the tag's source archive on GitHub), and read
   them. The release does not ship them as assets, and its `SHA256SUMS` does not list them.
   Note their digests where you took them and compare after copying them to the server, so
   that what runs there is the file you read:

   ```powershell
   Get-FileHash .\Tenko-DhcpMirror.ps1, .\Install-TenkoDhcpMirror.ps1 -Algorithm SHA256
   ```

   Tenko never serves, generates or updates these files: what runs on the server is what
   you copied there (ADR 0023, the privilege boundary).

2. **Check the fingerprint.** The mirror's Settings tab shows the controller URL, the
   mirror id and the SHA-256 fingerprint of the controller's certificate authority as text.
   Compare the fingerprint with the one you read on the Tenko node's own console, not only
   with the page, since the page is served by the node you are about to pin. On the node, the
   `openssl` command in [docs/MIGRATION.md](../../../docs/MIGRATION.md) prints it at any
   time (with colons, which the install accepts), and every start of the node prints it on
   standard output below `internal CA root (install it on admin clients)` as
   `SHA-256 fingerprint: <hex>`. The install pins it; the exporter then accepts only a certificate chain that ends
   in that certificate authority, and adds nothing to the server's trust store.

3. **Install**, in an elevated PowerShell, from the directory holding both scripts. Type
   the command yourself with the three values in place of the placeholders; Tenko shows no
   command line to copy, so that nothing a node produced runs in an administrator's shell:

   ```powershell
   .\Install-TenkoDhcpMirror.ps1 -Url <controller URL> -MirrorId <mirror id> `
     -Fingerprint <fingerprint> -Account 'CORP\gmsa-mirror$' -PromptToken
   ```

   For a user account add `-Credential (Get-Credential CORP\svc-tenko-mirror)`. The
   install copies the exporter to `%ProgramFiles%\Tenko\mirror\` and, after every copy, sets
   the list of that file to SYSTEM and Administrators full, Users read and execute, creates the data directory `%ProgramFiles%\Tenko\mirror\local\`
   (SYSTEM and Administrators write, the account reads) with `config.json` (the URL, the
   mirror id, the fingerprint and the account's SID) and, inside it, the state directory
   `state\`, the only place the account writes, runs one dry run under your own identity
   and prints the counts and the loss entries the first push will carry, registers the task
   `\Tenko\Tenko DHCP mirror` (every minute, "run whether the user is logged on or not", no
   highest privileges, a new instance is not started while one runs, five minutes at most),
   starts it once and reports the token stored or not stored (the first push then shows on
   the mirror's card).

   The install creates `Tenko\` and `Tenko\mirror\` for SYSTEM and Administrators only, so
   other users cannot list them, and the task's account reaches the exporter file by
   traverse only: it relies on the default right "Bypass traverse checking"; on a host where
   a policy removed that right from Users, grant it to the account.

   The install works only where administrators alone can change a folder. Every level of
   both directories, from below the drive's root, must be owned by SYSTEM, Administrators
   or TrustedInstaller, be written by them alone, and be no link; the install refuses any
   other level, names it and changes nothing, so a folder made beforehand by another account
   (or below `%ProgramData%`, where every user may create folders) has to be removed first.
   Once `state\` is made, nothing the install does as administrator goes into it again: on a
   new install it is made together with the data directory, and a later install never looks
   at it.

   Run the install again to change the URL, the fingerprint or the token; it registers the
   task anew. Another account than the one of the first install is refused: run `-Remove`
   first. Use `-PowerShell 'C:\Program Files\PowerShell\7\pwsh.exe'` to run the task
   under PowerShell 7 instead of Windows PowerShell.

   **From a member server.** With `-ComputerName <DHCP server's FQDN>` the install runs on a
   member server with the DHCP Server Tools (`RSAT-DHCP`) instead, and the task reads that
   DHCP server over RPC, which a member of `DHCP Users` may do. The name must be fully
   qualified; an address is refused. Each server gets a task and a data directory of its
   own, `\Tenko\Tenko DHCP mirror <name>` and `%ProgramFiles%\Tenko\mirror\<name>\`, so that
   one host carries the tasks of several servers, each with its own mirror, token and
   sequences; `-TaskName` and `-DataDir` override them. The server's name goes to the
   exporter in `config.json` (`computer`), and the task's arguments name only the script and
   the configuration file. The account needs the right to log on as a batch job on the
   member server only, granted there before the install. The takeover script installs this
   way through a remote session with `-SkipDryRun`, after it grants the account that right
   on the member server where no Group Policy defines it (where one does, it stops until the
   policy gives the right to the account): the dry run is left out, because inside
   that session the read of another server would be a second hop, and the task's own first
   run is the first read.

### Upgrading from an earlier install

An install from before this layout kept its configuration, token, state and log in
`%ProgramData%\Tenko\mirror\`. The install now leaves that tree alone: it is dead data. Install as above with a token (`-PromptToken`): the task of the same name is
registered anew against the new data directory, and the earlier stored token is not
carried over. Replace the token on the mirror card first (the old one stops at once).

Delete the earlier tree only once the old task is gone and its account runs no process,
with `cmd /c rmdir /s /q "%ProgramData%\Tenko\mirror"`, which removes a link in it without
following it, then check that the folder is gone. Leave the tree where `%ProgramData%\Tenko` is
itself the data directory of a Tenko service on the same host. Never use `Remove-Item -Recurse` in
Windows PowerShell 5.1 there: it follows a junction and deletes what it points to.

A data directory of an earlier or unfinished install in the new place (no `config.json`, no
account in it, or no `state\`) is refused by the install before it writes anything, and by
`-Remove`, which unregisters the task without starting it. Both print the steps to remove
it by hand: unregister the task, make sure no process of the task's account runs, run
`cmd /c rmdir /s /q "<data directory>"`, check that the folder is gone, then run the script
again.

## The token

The token is shown once on the mirror card. It can write this one mirror and nothing
else: every other operation of the API answers 403 to it, including reads of its own
mirror. It expires within the lifetime the profile allows and is replaced from the mirror
card; the old one stops at once. A token bound to source addresses starts with `tnkc_`
instead of `tnk_`; the new token of a replacement has the source addresses given with the
replacement, not the old token's. If the server's address changes, replace the token with
the new address and run the install again.

The install never stores the token itself: it hands it over as `token.pending` in the data
directory, readable by SYSTEM, Administrators and the account only, which the account
cannot change or delete. Each run of the exporter under the account while that file is
there stores it with DPAPI for that account (`ConvertFrom-SecureString` without a key) as
`token.dpapi` in `state\`. The install waits at most 90 s for the task's first run to end,
reads its result from Task Scheduler, and deletes the plain file in any case. The run that
stores the token ends there with 0, without a read or a push: 0 means stored. 7 means the
run stopped before it stored it, for example because the account is a member of a
privileged group. 7, any other result, or none within 90 s fail the install, naming the
result and the causes to check: a privileged group, the right to log on as a batch job, the
account's profile or key that DPAPI needs. The exporter's log in `state\` says why. A task
that never started within the wait fails the install with the remedy for the right to log
on as a batch job (see Requirements). A token the controller refuses shows on the mirror
card and as the task's last result 5, which Task Scheduler's history shows as return code
2147942405 (0x80070005).

Other accounts on the server cannot decrypt `token.dpapi`; an administrator can, since an
administrator can run code as the account. The account itself reads its token, and may
keep a copy: a token is protected from the other accounts on the server, not from its
own. Where one account runs the tasks of several servers (as the takeover script does),
each of them can read the others' tokens.

To replace the token, run the install again with `-PromptToken` (the other parameters as
before). The token never appears in the log, in the task's arguments or in the
configuration file. The run that stores a new token also resets `state.json`: a new token
starts a new series of sequences, on the controller and here.

**A mirror stuck on 409.** If every run logs `answer=409 code=migrate.mirror.sequence`
followed by `the controller holds the largest sequence there is`, the token pushed a
sequence no push can follow, by mistake or because someone else has the token. Replace the
token on the mirror's Settings tab in Tenko (the old one stops at once), then run the install
again with `-PromptToken` and the new token. Nothing else needs to be deleted.

## The fingerprint

The exporter accepts the controller only when the certificate chain it presents builds and
ends in the certificate whose SHA-256 fingerprint is pinned, and when the certificate
names the host of the URL. A chain to a publicly trusted root is refused as well: the pin
is the only trust. When the controller's certificate authority changes, the pushes fail
with the fingerprint the exporter saw in the log; compare it with the mirror card and run
the install again with the new one.

On Windows PowerShell 5.1 and on PowerShell 7 alike the check is a small C# class
compiled at start (`Add-Type`), because the TLS handshake calls back on a thread where a
PowerShell script block cannot run on PowerShell 7.

## The takeover

The takeover is carried out by the takeover script, which makes the Windows servers silent
at the right moment. Nobody deactivates a Windows scope by hand to prepare one: a
deactivated scope refuses the clients' next renewal, and they drop their addresses at once.

## What is exported, and what is lost

Every minute, read-only, with these cmdlets and nothing else (the server's DNS credential
is never read):

| Cmdlet | Carried as |
|---|---|
| `Get-DhcpServerv4Binding` | `bindings[]`, read first, before the scopes and the leases: every IPv4 interface, bound or not, as `{address, bound}`; an empty list when the server has none. A read that fails (the service stopped, an older module, no access) or a row Tenko cannot carry (a state that is not a boolean, an address that is not IPv4, an address twice) leaves `bindings` out, never a partial list; the run goes on and its log line says `bindings not read: Get-DhcpServerv4Binding: <error category>`; the controller then holds the server's bindings as not read |
| `Get-DhcpServerv4Scope` | `dhcp.scopes[]`: the network from `ScopeId` and `SubnetMask`, the name, the description, `active` from `State`, the lease time, the pool from `StartRange` and `EndRange`, `delay_ms` |
| `Get-DhcpServerv4ExclusionRange -ScopeId` | `exclusions[]` of the scope |
| `Get-DhcpServerv4Reservation -ScopeId` | `reservations[]`: the address, the client (a MAC address when `ClientId` is six octets, else the identifier octets), the name when it is a host name, the description, `bootp` |
| `Get-DhcpServerv4OptionValue -All`, `-ScopeId -All`, `-ReservedIP -All` | `server_options[]`, the scope's `options[]`, the reservation's `options[]`: code, vendor class, user class, the values as Windows writes them. Two codes are settings Windows stores as options and are never carried as options: 51 (carried as the lease time) and 81, where Windows keeps the DNS update settings as a bit field that holds bits of earlier settings (carried as `ddns`, read from `Get-DhcpServerv4DnsSetting`) |
| `Get-DhcpServerv4OptionDefinition -All` | `option_defs[]`: the definitions of codes 128 to 254 and of vendor classes other than Microsoft's (the standard ones are Tenko's catalog) |
| `Get-DhcpServerv4Class` | `classes[]`, with `builtin` for the Microsoft and Default classes |
| `Get-DhcpServerv4DnsSetting -ScopeId` | `ddns` of the scope, by the table of [active-directory.md](../../../docs/active-directory.md) step 10 |
| `Get-DhcpServerv4Lease -ScopeId -AllLeases` | `leases[]` in the states `Active`, `ActiveReservation` and `Declined`, the expiry in UTC; `Expired` and `InactiveReservation` rows are left out. The script asks for every lease and leaves the expired ones out itself, so that it behaves the same on every Windows version: Microsoft's page says the call without `-AllLeases` returns active leases only, while Windows Server 2025 returns active and declined leases and the reservations and omits only expired ones |
| `Get-DhcpServerv4FilterList`, `Get-DhcpServerv4Filter` | `filters[]`: the entries of the lists that are on, the address lowercase with colons (`00:00:5e:00:53:20`), allow or deny. With the allow list on, every scope is `restricted`: Tenko then serves only the clients an allow entry matches, as Windows does, and with an empty allow list nobody. Entries of a list that is off filter nothing and are not carried. A run that cannot read the state of the lists fails instead of pushing a server as open |
| `Get-DhcpServerv4Policy`, `Get-DhcpServerv4Superscope`, `Get-DhcpServerv4Failover` | The loss report only; the scopes in no superscope come as one row without a name, which is no loss |

Every read keeps the properties it uses by name (a whole object carries about 69 KB of
metadata) and treats no object, one object and many alike.

The envelope is `{format, sequence, taken_at, source, dhcp, losses}` (plan section 3.1).
`sequence` is the Unix time of the run, or one more than the last push when the clock went
back; the controller refuses an older or equal one. `taken_at` is the server's clock, in
UTC; the controller computes each lease's remaining time against it, so a clock difference
between the server and the controller does not change a lease. The source names the
server, the adapter and its version.

The **loss report** lists what Tenko does not take over, each entry with the cmdlet and the
object key it came from (`{sheet, column}`), so that nothing is dropped silently. The
mirror card shows it; an entry has to be acknowledged before a scope is prepared or taken
over, and the acknowledgment holds while the entry recurs unchanged.

The codes are the server's (`tenko_core::migrate::losses`). The column of an entry names
the scope it belongs to by an address first (`192.0.2.101`, `192.0.2.0:81` for an option of
the scope, `192.0.2.0:guests` for a policy of the scope); an entry without an address belongs
to every scope.

| Code | Entry |
|---|---|
| `migrate.loss.policy` | A policy, with its scope, order and conditions |
| `migrate.loss.filter` | An entry of an enabled filter list that is not a MAC address pattern Tenko can match; the entry says which way the restriction is not carried |
| `migrate.loss.filter_reservation` | With the allow list on, a reservation no allow entry lists: Windows does not serve it, and Tenko serves a reservation on a restricted scope whatever the allow list says |
| `migrate.loss.superscope` | A superscope and its member scopes; each scope is prepared alone |
| `migrate.loss.failover` | A failover relationship (name, partner, mode, scopes); the shared secret is never read |
| `migrate.loss.scope_delay` | A scope with an offer delay; Tenko has no offer delay |
| `migrate.loss.bootp_only`, `migrate.loss.reservation_bootp` | A BOOTP-only scope or reservation |
| `migrate.loss.reservation_name` | A reservation whose name is not a host name (a space, an apostrophe, a leading hyphen, a label above 63 characters); the name is kept as it is in the entry and the reservation is carried without one |
| `migrate.loss.option_policy` | An option value a policy sets |
| `migrate.loss.option_managed` | Option 58 or 59; Tenko computes T1 and T2 from the lease time |
| `migrate.loss.option_def_default`, `migrate.loss.option_def_type` | A default value of a custom definition; a definition type Tenko has no kind for |
| `migrate.loss.ddns_keep_on_expiry` | `DeleteDnsRROnLeaseExpiry` off; Tenko removes the records it wrote when the lease ends |
| `migrate.loss.ddns_suffix` | A scope `DnsSuffix`; the IR carries none, set the forward zone in Tenko |
| `migrate.loss.lease_state` | A lease in a state other than the three carried and the two left out |

A reservation of the Windows type `Both` (the default) is carried with `bootp: true`, as
Windows holds it; Tenko serves no BOOTP, and the flag changes nothing it serves.

## Two servers in a failover relationship

Install the exporter on each server with a mirror of its own, then pair the two mirrors on
either mirror's Settings tab. A mirror is bound to the server its first push names: a push
from another server is refused (`answer=409 code=migrate.mirror.source`) until the mirror's
token is replaced, so that two exporters cannot share one mirror. The two servers name each
other differently in their relationship (one by its full name, the other by its short name),
so the pair is what you choose, never a match of names. Windows copies neither a scope's
state nor a new reservation to the partner by itself, so the two mirrors differ as a rule;
the diff of a paired mirror lists every difference with the partner as a row to decide.

## The dry run and the log

`.\Tenko-DhcpMirror.ps1 -Once` reads, maps and prints the whole snapshot as JSON on
standard output and pushes nothing; it needs no token and no configuration, and warns
instead of refusing when run by an administrator, since nothing leaves the server. Read it
to see exactly what the task will push:

```powershell
.\Tenko-DhcpMirror.ps1 -Once | Out-File snapshot.json -Encoding utf8
```

A task run writes one line to `%ProgramFiles%\Tenko\mirror\local\state\mirror-<date>.log`
(the `state` directory beside the task's `config.json`) and keeps seven days. The dry run
reads nothing in `state\`, since it runs as administrator:

```text
2026-11-06T09:30:00Z seq=1794130200 scopes=1 reservations=30 leases=60 losses=13 hash=3f1a9c0b7e2d4a61 answer=200 changed=true duration_ms=812
```

`answer` is the HTTP status, `changed` what the controller decided (an unchanged snapshot
is pushed every minute and costs the controller nothing); a refusal adds `code` and
`detail` from the controller's answer (409 a replayed sequence, 413 above the bounds, 422
an IR that does not validate with the path of the first error, 429 faster than one push
per 10 s), and a failed connection adds `error`. The task's last result in Task Scheduler
is 0 for a push or a stored token, 5 for a refusal, 6 for a failed connection or a controller error, 1 for a
failure before the push (the account, the configuration, the reads; bindings that were not
read add a line of their own and do not stop the run), 7 for a stop before a token handed
over was stored. The mirror card turns stale after three missed minutes.

## Uninstalling

```powershell
.\Install-TenkoDhcpMirror.ps1 -Remove
```

stops the task, writes `forget` in the data directory, waits until the task no longer runs
(90 s at most; otherwise it fails naming the task and starts nothing), and starts it once
more: that run, under the account, deletes the stored token, `state.json` and the logs in
`state\`, stores nothing and pushes nothing. The remove prints that run's result (or that
it gave none within 90 s), unregisters the task, deletes `forget` in any case, deletes
`token.pending`, `forget` and last `config.json`, removes `state\` only when it is empty (a link there is
removed, never followed), the data directory when it is then empty, and the exporter in
`%ProgramFiles%\Tenko\mirror\`. When `state\` still holds anything (the account could not
run, or something else is in it), the remove leaves it in place and fails with exit code
1, naming the directory and the steps to remove the data directory by hand, as for an
earlier install above. For a task of a member server add
`-ComputerName <name>` (or the same `-TaskName` and `-DataDir` as the install): that
server's task and data directory go, and the exporter stays while the task of another
server runs it. Deleting the mirror in Tenko deletes its service account and token.

## Running the tests

The Pester 5 suites under `tests/` run on any host with PowerShell 5.1 or 7 and need no
DHCP server: the cmdlets are replaced by mocks that answer with the recorded output under
`tests/fixtures/` (one file per cmdlet and level, as `ConvertTo-Json -Depth 6` wrote it)
of the fictitious domain `corp.example.test` of plan section 3.4, and under
`tests/fixtures/lab-dc1/` in the shapes a Windows Server 2025 lab server returned (one
object where many are possible, no file where the cmdlet returns no object), with
documentation addresses only. The lab set was recorded before the exporter read the
bindings: a set without `Get-DhcpServerv4Binding.json` makes that read fail, so its
expected snapshot carries no `bindings` (not read) rather than an empty list (read, none). The suites hold the mapping to the `expected-snapshot.json`
of each set, push against a local HTTP listener for every answer of the route, and check
the account guard and the certificate pin with certificates made in memory. The server's
tests (`crates/tenko-migrate/tests/mirror_service.rs`) decode, store and diff the same two
expected snapshots and fail on a loss code the server does not know or an entry it cannot
place in its scope, so that the script and the server read one contract. After a change of
the mapping, write each `expected-snapshot.json` anew from what the script produces for its
set, review the diff, and run both suites.

```powershell
Invoke-Pester -Path deploy/windows/mirror/tests -Output Detailed
deploy/windows/mirror/tests/Invoke-Analysis.ps1
```

`Invoke-Analysis.ps1` runs PSScriptAnalyzer with `PSScriptAnalyzerSettings.psd1` in two
passes, `PSUseCorrectCasing` apart from the other rules: in one pass, PSScriptAnalyzer
1.24.0 and 1.25.0 fail in about one call of two with an error of their own (a race between
that rule and the others in the analyzer's command cache), never with a finding. Exit code 1
means findings, exit code 2 a failure of the analyzer itself.

To record new fixtures from a lab server (never from a real one; nothing from a real
export enters the repository), run each cmdlet as the exporter does and write it with
`Select-Object -Property * -ExcludeProperty Cim*,PSComputerName | ConvertTo-Json -Depth 6`,
one file per call: `Get-DhcpServerv4Scope.json`, `Get-DhcpServerv4OptionValue.json` for the
server level, `Get-DhcpServerv4OptionValue-ScopeId-<scope>.json`,
`Get-DhcpServerv4OptionValue-ReservedIP-<address>.json`, and so on as `tests/Fixtures.ps1`
names them.
