# The Windows takeover script

`Tenko-Takeover.ps1` moves the DNS zones and the DHCP scopes of an Active Directory domain
from its Windows servers to Tenko DDI, one phase at a time, each phase up to the parallel
period reversible; the finish after it has no scripted way back
(MIG-17, MIG-08; [ADR 0038](../../../docs/adr/0038-takeover-script-and-delegated-session.md)).
A domain administrator runs it, elevated, on a domain controller or on a privileged access
workstation of the domain. It uses the logon it runs under and asks for no credential. It
signs in to Tenko through an approval: it shows a code, and an administrator signed in to
Tenko's UI types that code on the page `https://<node>:8443/approve`, reads the plan the
script sent and approves it. Tenko never holds a Windows right, and the script never runs
text that Tenko sends: it checks every value against what Windows reports and uses it in
fixed commands.

The file comes from the release and nowhere else. No page of Tenko shows the script, a
command line or a digest to copy.

## Intake: a locked-down domain

A domain whose controllers and administrators' workstations do not reach the internet
brings the takeover files in with Tenko's own release, through the same intake:

1. On the connected intake machine, download from the release: `Tenko-Takeover.ps1`,
   `tenko-takeover-<version>.zip` and `SHA256SUMS`, with Tenko's own release files.
2. Run the intake check below in that folder (PowerShell 7 and the GitHub CLI `gh`). It
   verifies the release run's attestation of each file, compares each with `SHA256SUMS`,
   and only then writes the start line, with the verified digest built in, to
   `Start-Tenko.txt`.
3. Carry the files and `Start-Tenko.txt` in.

<!-- intake-check -->
```powershell
$version = (Get-ChildItem -Filter 'tenko-takeover-*.zip' | Select-Object -First 1).Name -replace '^tenko-takeover-|\.zip$', ''
$files = 'Tenko-Takeover.ps1', "tenko-takeover-$version.zip", 'SHA256SUMS'
foreach ($file in $files) {
    gh attestation verify $file --repo linkztream/tenko --signer-workflow linkztream/tenko/.github/workflows/release.yml
    if ($LASTEXITCODE -ne 0) { throw "the attestation of $file does not verify; nothing was written" }
}
$sums = @{}
foreach ($line in Get-Content -LiteralPath SHA256SUMS) { $hash, $name = $line -split '\s+', 2; $sums[$name.TrimStart('*')] = $hash }
foreach ($file in $files | Where-Object { $_ -ne 'SHA256SUMS' }) {
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $sums[$file]) { throw "$file does not match SHA256SUMS; nothing was written" }
}
$digest = (Get-FileHash -LiteralPath Tenko-Takeover.ps1 -Algorithm SHA256).Hash
$line = '$f=[Environment]::GetFolderPath(''ProgramFiles'')+''\Tenko\takeover\Tenko-Takeover.ps1''; if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash -eq ''' + $digest + ''') { Unblock-File -LiteralPath $f; & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $f } else { Write-Error (''Tenko-Takeover.ps1 does not match the release digest; nothing was run. Its SHA-256 is '' + (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash) }'
Set-Content -LiteralPath Start-Tenko.txt -Value $line -Encoding ascii
$line
```
<!-- /intake-check -->

Inside the domain, on the controller or the workstation:

| Step | What you do |
|---|---|
| The file | Copy `Tenko-Takeover.ps1` to `%ProgramFiles%\Tenko\takeover` (only Administrators may write there; the script warns when its folder is writable by others). Through RDP's file redirection, or, where that is off, paste its text into Notepad and save it there: the file is ASCII with CRLF line ends, so the saved copy has the released bytes. |
| The start | Open `powershell.exe -NoProfile` with **Run as administrator**, on a controller or a privileged access workstation that no ordinary account uses (code an ordinary account runs on the same host can reach an elevated process through its profile and its environment), and paste the line of `Start-Tenko.txt`. It hashes the file, compares the digest with the one it carries, and only then unblocks and starts it; otherwise it names the digest it found and runs nothing. The line names the folder and PowerShell as the platform names them, never through an environment variable. |

For the archive, which an organization signs (below), check it first, with cmdlets only, so
that it runs in Constrained Language too:

```powershell
$z = 'tenko-takeover-<version>.zip'; if ((Get-FileHash $z).Hash -ne ((Select-String -Path SHA256SUMS -SimpleMatch $z).Line -split ' ')[0]) { throw 'digest differs' }; Expand-Archive $z -DestinationPath .\tenko-takeover
```

### Where application control enforces script rules

The scripts carry no Authenticode signature. Where AppLocker or App Control for Business
enforces script rules, PowerShell runs a script the policy does not allow in Constrained
Language, and this script then stops with exit 1 at its first line, because it needs Full
Language (it builds the TLS chain, signs with the run's key and hashes through .NET). Sign
the archive's three scripts with the organization's own code-signing certificate, so that
the policy allows them:

```powershell
Get-ChildItem .\tenko-takeover\*.ps1 | Set-AuthenticodeSignature -Certificate <the organization's certificate>
```

Then run `powershell.exe -NoProfile -File .\tenko-takeover\Tenko-Takeover.ps1` under the
domain's own execution policy. The script uses the signed exporter and installer beside it
when their text before the signature block is the release's (it carries their digests),
and its embedded copies otherwise; it refuses a copy beside it whose text differs.

Where a group policy sets the execution policy (**Turn on Script Execution**), it overrides
the line's `-ExecutionPolicy Bypass`: with **Allow only signed scripts** PowerShell says the
file is not digitally signed, with script execution off it says that running scripts is
disabled. Sign the scripts as above, or run on a host where the domain's policy allows
local scripts. The execution policy is not a security boundary; the digest check of the
line is what proves the file.

## Other ways the file arrives

| Way | Fit | What you do |
|---|---|---|
| The fetch, on a host that reaches the release page | A privileged access workstation with internet access | Paste the fetching form of the release notes: it creates the folder, downloads the file with `curl.exe` and then runs the start line. Windows Server 2016 has no `curl.exe`: use `Invoke-WebRequest -UseBasicParsing -OutFile` with the same URL, then the start line. |
| RDP from a connected everyday workstation | Not suitable for a domain administrator's session: the file and its digest both come from one ordinary workstation, and whatever can change that workstation's clipboard can change the line's digest with it | Download the file and copy the line from the release notes there, paste the file on the controller as above, then the line. |

On an open network the line from the release notes is as strong as the account that
publishes the releases. For the stronger check, on any machine:
`gh attestation verify Tenko-Takeover.ps1 --repo linkztream/tenko --signer-workflow linkztream/tenko/.github/workflows/release.yml`.

## What it needs

- Windows PowerShell 5.1 with .NET Framework 4.7.2 or later, elevated, as a member of the
  domain's Domain Admins. Its first statement sets its module path to the system's module
  directories, as the platform names them, before any command can load a module.
- WinRM (HTTP, port 5985) to every domain controller and to the member server the exporter
  runs on, with Kerberos. Every session goes to the host's name as Active Directory reports
  it, never to an address, never through a second hop; the script changes no WinRM,
  firewall or CredSSP setting. A privileged access workstation needs no Remote Server
  Administration Tools: every Windows cmdlet runs in a session on a server that has it.
- HTTPS to Tenko's own TLS on the API port (8443 unless written `host:port`). Behind a
  reverse proxy that ends TLS the code cannot match and the run does not start; the script
  says so when the root it reached is one this machine's own store trusts. When Tenko's name
  resolves to both families the script tries IPv4 first, because Tenko's approval bounds count
  an IPv6 /64 as one source, so a neighbor on that segment could use them up.
- On both editions the pin and the code bind a chain that the platform verified by its
  signatures, from the node's leaf to the root the person approved: an interceptor's chain
  ends in another root and fails on both. That the node itself presented that root in the
  handshake holds on Windows PowerShell 5.1 only. PowerShell 7 hands the script the chain
  the platform built, which may take an authority from this machine's certificate stores;
  there no issuer is fetched from a URL the leaf names, while on 5.1 only a Group Policy
  setting stops that fetch. Windows PowerShell 5.1 is the supported and lab-tested runtime.
- Tenko of the same version as the script (`GET /api/v1/health`), whose compare of a takeover
  zone (`POST /api/v1/dns/zones/{id}/compare`) leaves the apex NS set out once Tenko holds the
  zone as primary (a node of the script's own version does; the script refuses any other version), and whose run view
  (`GET /api/v1/migrate/runs/{run}`) names the DHCP window's jobs (`takeover`) and what it
  could not adopt (`skipped`): a node without them is refused in the first sitting, before
  phase 2 changes anything.
- On that node both the DHCP and the DNS role, and a DHCPv4 listener that gives addresses: an
  entry of `[dhcp] listen` in `tenko.toml` with an IPv4 address, `relay` or `direct`. A
  DHCPv6 listener and a proxy DHCP listener do not count. Set it before phase 1, since it
  needs a restart of the node: Tenko refuses the DHCP window (phase 5) without it, and no
  earlier phase checks it. A plan without a DHCP scope needs no listener. A scope on the node's
  own link needs `direct` on that link, unless a relay agent forwards it; every other scope needs
  a relay agent that sends to this node. Tenko does not check that the listener reaches the
  network, so see to it before the window (`docs/MIGRATION.md`, "Windows DHCP", step 6).
- A machine with no Name Resolution Policy Table rule (local or from Group Policy) that sends
  the domain's names to name servers: the DNS window's check asks Tenko by address, and no
  form of the query goes around such a rule, so the script stops before any change (and
  again before that check) when the effective policy lists a name server for the domain or
  its locator names, a child rule inheriting its parent's included, or cannot be read; a
  rule with DNSSEC settings only and no covering rule with servers is fine.

## What you type

Started without a parameter, the script asks for the domain (the joined one is offered);
shows the DHCP servers of that domain (only those whose computer object names the address
the authorization list gives; any other entry is shown as a warning and never contacted, and
a listed name whose computer object a domain user made under the machine account quota stops
the run) and asks you to confirm them with `y` before it opens a session to any (Enter
declines);
asks for the member server
the exporter runs on (from the domain's member servers), and for Tenko's address, as a host
name under the domain (`tenko.corp.example.test`), whose first label is the node's name in
the zones: a name no computer account or service principal name of the domain holds, and
that resolves to the node only. A resumed run reads the domain and the address from its
state file. After a stop before the approval (a refused or late approval, a closed console)
after the change list was confirmed, the next start takes the domain from the state file,
asks everything else again, and confirms the change list again with the same run. To drop
such a run instead, release its marker by hand as described under "The state, the exit codes and a failed step",
then delete that domain's `state.json`. You confirm by typing the domain's name: the change list before the first
change, the DNS window before phase 4 (the script shows who started the window and when,
according to Tenko), the finish (below), and, in the reverse of phase 4, the records Tenko added
(below). The DNS window's confirmation carries the DHCP window's warning in its own prompt,
where no redirection of the script's output can hide it: the window's order (Tenko adopts
each network in a job while Windows still answers; the Windows DHCP servers stop answering
on the interfaces that serve those networks; Tenko answers; then the DHCP Server service is
stopped and disabled and the authorizations are removed) and how to go back (`-Reverse`).
This version stops before Windows stops answering (below). The DHCP window asks its own
questions in every sitting that reaches them: once, the person to call during the window
(a name, then a phone number, at most 64 characters each, printed on the page as text and
never part of a command); once Tenko's jobs wait, what Tenko could not adopt (the count per
cause, every item another source owns, and "cause missing" where Tenko does not say why)
with the same warning, as a choice of Abort (the default) or Continue; and after the page, a
choice of Abort (the default) or Continue that asks you to print the page or copy it off this
machine. Abort cancels the window's jobs in Tenko, changes nothing in Windows and ends with
exit 3; a person then replaces the window in Tenko (the run's page) before the next try.

On Tenko's approval page the person types or pastes the code the script shows, once. An
approval that is denied or withdrawn, or whose approving administrator signed out everywhere,
was disabled or lost the administrator role before the script collected it, is never
collected: the script says so and offers a new approval with a new code (`y`; anything else
ends the sitting with nothing collected). Where a zone takes secure updates, the plan the
approval page shows names Tenko's computer account: the realm, `<NODE>$` and its service
principal name.

The first sitting, from the start to the end of the DHCP window in this version, asks ten
answers at the console: five values (the domain, or Enter for the joined one; the mirror
host's number; Tenko's address; the person to call and their phone number) and five
confirmations (`y` for the DHCP servers; the domain's name for the change list and for the
DNS window; Continue at what Tenko could not adopt and at the page), and the code once on
Tenko's approval page.

| Parameter | What it does |
|---|---|
| none | Runs or resumes the next phase; when a run exists, offers to reverse its latest phase instead, until the finish has started |
| `-DryRun` | Discovers and prints the change list and the warnings; changes nothing on Windows and contacts no Tenko |
| `-Reverse` | Undoes the latest phase done or failed, both halves; run again to walk one more phase back. A reverse that stops leaves its phase failed, to resume or to reverse again. Refused with exit 1 once the finish has started. With no state file on this machine it says "no run is recorded on this machine; nothing was changed (a run is reversed on the machine that started it)", exit 1; on a state file written before the first approval it says "nothing to reverse; nothing was changed", exit 1. In both it asks nothing but the domain, when the machine holds state files of several domains, and the run's marker stays |

## The phases

| Phase | Windows | Tenko | Reverse |
|---|---|---|---|
| 0. Discover | Reads only: the domain, the controllers, their zones with each server's transfer and notify lists and serials, the DHCP servers, scopes and failover relationship, the member computers that are DHCP clients, and the settings a compromised DNS authority could use (shown as warnings) | None | None |
| 1. Approval | None | The request with the plan and the run's key; the code; the delegated session | The session ends with the script |
| 2. Prepare, nothing served | Refused before any change while the release's installer lacks the parameters of the scripted install (`-ComputerName`, `-SkipDryRun`); backups (`Export-DhcpServer -Leases`, `Export-DnsServerZone`) into the state directory; the exporter's account in `DHCP Users`; the right **Log on as a batch job** for that account on the member server (below); the exporter's task per DHCP server on the member server; Tenko added to the transfer list of each zone on every controller that hosts it (the lists are per server and never replicate) and to the PDC emulator's notify list, each read back on its controller; the DHCP DNS credential where the servers differ; Tenko's computer account where a zone takes secure updates; the group policy object `Tenko takeover: DNS client registration off` for the member computers | The mirrors first and their pairing, within five minutes of the approval, made anew in every sitting until the exporter holds their tokens (refused with exit 1 once the run's window was started: reverse to the start, have a person close the run and start a new one); the secondary zones (not served; the controllers keep their conditional forwarders, which this release does not copy); the first pushes, awaited for ten minutes at most; the prepare of each scope, switched off | The mirrors deleted first, then the prepared scopes, both within five minutes of the approval (a scope Tenko keeps, because someone changed it or switched it on, is named in a warning with the administrator's removal), then everything else of the phase removed and each controller's lists restored from the state file |
| 3. Review | None | You start the window on the run page; the script waits | None |
| 4. DNS window | Each DHCP server's mirror checked first: the one this script made (exit 1 without one), paired with the other server's, and its snapshot the configuration the window bound by hash (exit 4 otherwise); then each DHCP server's configuration compared with that snapshot (leases are not); at the freeze's start, a zone Tenko holds as primary while a controller takes updates for it again (what a reverse without Tenko leaves) is flipped back to a secondary of the PDC emulator when no controller is a secondary of Tenko yet and Tenko took no write since its flip or every controller holds what Tenko holds; the sitting then ends with exit 3, and the next one checks the configuration again and takes the zone like any other; otherwise exit 4 (see the stops below); the freeze: every zone set to take no dynamic update (`DynamicUpdate None`) on every controller directly and read back on each, since a Set on one controller reaches another only at its directory poll (the interval read 180 s on both lab controllers; one poll took 196 s) and that one takes updates meanwhile; replication forced; a quiet period of 200 seconds, one directory poll and a margin, so that every write taken before the freeze has reached each controller before the comparison; just before each zone's flip the setting is read again on every controller that hosts the zone, and one that takes updates again, or no longer holds the zone, is exit 4. Every stop from the freeze until the conversions, and the reverse, first reads the zone on every controller that hosts it. The update setting of a directory-integrated zone is one value the controllers replicate, not each controller's own (lab, 2026-12-03): a write on any controller replaces, at the others' next directory poll, a value a person set on one. So where a directory-integrated copy shows a value other than `None` and the zone's own, the zone is left as it is on every controller, and a warning names the zone, the controller and the value and says that the script did not set it back (check the setting on each controller once replication has run, and where it still reads `None`, set it with the commands the warning gives); a controller that cannot be read is not written and is named like a controller that cannot be set back, while the others are set back, since it still holds the freeze's `None` unless someone changed it meanwhile and a zone frozen everywhere is the certain harm; otherwise each controller that the freeze left at `None` gets the zone's update setting back, directly, so that it takes registrations at once. The read and the write are separate calls: a change made between them, or one still replicating from seconds before, is not seen, and nothing outside the controllers can close that gap. The freeze writes the same `None` on every controller, so its read-back on each stays a proof of that controller. The set back skips a zone Tenko already holds as primary: that zone stays frozen on every controller, since a writable Windows copy beside Tenko's would take writes that its conversion drops, and the stop names it; run the script again to convert it, or `-Reverse`, which flips it back first and then sets it back. A `-Reverse` without Tenko (the Windows half alone) sets every zone back, since Windows is the authority again, and names each zone Tenko may still hold as primary: once Tenko answers, flip it back to a secondary of the PDC emulator in an administrator's session with `tenko dns zone flip <zone> --to secondary --primary <PDC emulator's address>` (the warning gives the line; Tenko's UI flips only toward primary). Tenko's answer decides which zones it holds; when Tenko cannot be asked, every zone the state file records as flipped (`flipped.<zone>`, written just before each flip call) stays frozen. A controller that cannot be set back is named in a warning of its own with the command that sets it back (`Set-DnsServerPrimaryZone -ComputerName <dc> -Name <zone> -DynamicUpdate <value>`). A sitting that ends without a stop inside the window (a closed console, a killed process, a restart, most likely during the 200 seconds) sets nothing back: its zones stay at `None` and take no client registration. Run the script again, or with `-Reverse`, at once, or set each zone back by hand with that command, except a zone the state file records as flipped, which stays frozen until the script runs again or with `-Reverse`; the next sitting warns about it first, with the commands for the others. Then per zone, `_msdcs` last: the PDC emulator's copy converted to a secondary of Tenko, then at once each other controller's still-loaded directory copy converted the same way (one that holds no copy gets a secondary added), so that no controller is without the zone, each set to refuse transfers; before a zone's conversion, Tenko's compare and the authenticated read run again on every controller not yet converted: a record a controller's still-writable copy holds that Tenko's copy lacks (written after the flip, in this sitting or before a stop) is exit 4, naming it, since the conversion would drop it: add it on Tenko or run `-Reverse`, then run the script again; while Tenko's serial is still the one its flip answered (Tenko took no write), a record Tenko holds that the PDC emulator lacks was deleted on Windows after the compare and is exit 4 too, since the conversion would bring it back (another controller gets one directory poll to follow the PDC emulator first): delete it on Tenko or put it back on Windows, or run `-Reverse`, then run the script again; a record Tenko holds that a controller lacks after Tenko took a write is Tenko's own and passes (it does not catch a write in the seconds between the check and the conversion, which is dropped; the freeze does not stop an administrator's change in the DNS console or by cmdlet: make none on Windows during the window, and undo with `-Reverse` such a stop that a rerun does not clear); the controllers register. The freeze refuses every dynamic update while it holds (a controller answers it with RCODE 4, NOTIMP, not 5, REFUSED; lab, 2026-12-03), and that costs names: a Windows client retries by itself (its record came back after about an hour in the lab), but the Windows DHCP server does not retry an update the frozen zone refused, and its lease still shows the name as registered, so that name is missing until the client renews, up to half the lease time. Start the window in a quiet time of the network. After the last conversion, before the controllers register, the script lists those names: it reads each DHCP server's active leases directly (`Get-DhcpServerv4Lease`) and lists each active lease whose name lies in a forward zone of the plan and whose A record at its address, or PTR record in a reverse zone of the plan, Tenko's copy lacks. A bare name is shown under the domain, not under the scope's own DNS domain (option 15). No lease is left out by its time, since a policy or a failover partner may give a shorter one than the scope's and a grant time reckoned from the scope's would hide a lost name; so the list also holds names that were missing before the freeze, a client that registers no name, and one that registers its own A record (a Windows client does, about an hour later). It does not name the A and PTR records of a lease released during the freeze, which stay in Tenko's zones until removed. Every line goes to `lost-names.txt` in the state folder, the first 200 to the console; a DHCP server or scope that cannot be read is a line of its own (`not read`), never an empty list. Nothing is written to DNS: each name comes back when its client renews, and a later version writes those still missing at the DHCP window's adoption. DHCPv6 leases are not read | After the quiet period, per zone: a transfer, then a wait of at most a minute until Tenko's copy holds the PDC emulator's serial (exit 4 otherwise); Tenko's compare of the zone with every controller of the plan (`POST /dns/zones/{id}/compare`, every type, by an unsigned transfer from each controller; asked again every 5 seconds for up to two minutes while another compare runs on the node or while it answers a serial behind the one waited for); then the authenticated read of each controller that hosts the zone with the DNS server cmdlets, in A, AAAA, CNAME, PTR, NS, MX, SRV and DHCID only, against Tenko's copy of those types (names without case, other data with its case; a record of those types a controller cannot read in full, or a page Tenko names past the bound of a zone the flip takes or a second time, is exit 4). Every zone agrees first, none flipped: while a controller other than the PDC emulator differs, fails or is not tried, the zone is taken and compared again every 30 seconds until twice the controllers' longest directory polling interval after the freeze, since a registration reaches the other controllers only at their poll (exit 4 after that, naming the controller; run the script again). Then per zone, within the budget below: the freeze read back on each host, both compares once more, any finding exit 4; the PDC emulator's records read with the cmdlets and kept for the way back; Tenko's copy and the PDC emulator still at the serial compared (exit 4 otherwise); then the flip, forward zones first, which also allows the controllers' transfers from Tenko through the access list `takeover-<run>` (it stays after the reverse and after the run's close; a person deletes it once no zone names it); a zone whose transfer settings a person changed on Tenko is refused before any conversion on Windows; the flip's answer gives Tenko's serial, kept in the state file (`flipserial.<zone>`) to tell later whether Tenko took a write since | First each zone on the PDC emulator is cut loose from Tenko: its secondary becomes a file-backed primary that takes no transfer, notify or update. Then those copies are compared with the records the PDC emulator held at the flip (read with the same cmdlets, so Windows is compared with Windows), counted per zone and type, and every difference is shown by name and type; a record that cannot be read in full or exactly shows there as `unrendered: not read`, to keep with the copy or to restore with the export, and is always a change, also where it read alike at the flip (`(at the flip)` marks that side). A TXT string is not exact when it holds a character that code page 1252 maps from an octet 0x80 to 0x9F, since Windows reads such an octet as that character: curly quotes and similar in a TXT record show as a change on every way back. A known limit: a NUL octet ends Windows' read of a TXT string, so a change after it does not show. Typing the domain's name keeps that version, except at the records that steer authentication or hand a subtree away (everything at or under `_msdcs`, `_tcp`, `_udp`, `_sites`, `DomainDnsZones` and `ForestDnsZones`, the `_kerberos`, `_kpasswd`, `_ldap` and `_gc` names, every NS and DNAME below the apex, the apex's A, AAAA, CNAME and DNAME, every wildcard, the controllers' own addresses, and the A and AAAA of a name server the zone names or of a name below a delegation), which go back to their flip-time records unless each name is typed too; anything else, or a difference there in a type the script cannot write back, restores the export of phase 2 (put in place under its own name and checked by its SHA-256 first, so that a stop halfway is finished by the next reverse). The start of authority goes back to its flip-time names, and the apex NS set, which Tenko's flip made Tenko alone, always goes back to the controllers with no question; each other controller reads it back once it loads the zone (every controller named, Tenko not, else exit 2). What the copy then holds is compared record by record with what was shown, every time to live and the start of authority's timers included (they are not shown, and come as the copy held them), and only then is it made directory-integrated in the partition the discovery read (a zone that was not directory-integrated, or whose partition the script cannot name, is refused in phase 0), its update setting set back and read back (a zone left open to unsigned updates fails the reverse), and its own transfer and notify lists restored as phase 2 left them, Tenko in them, so that a run forward again can transfer (only the reverse of phase 2 takes Tenko out); then each other controller loads the directory copy and gets its own lists back the same way; Tenko's flip back, which stops serving the copy so that the reverse of phase 2 deletes it |
| 5. DHCP window | Before any call of the window: the window's refusals (below); each DHCP server read for a pending restart (exit 1, restart it first) and for the interfaces it serves DHCP on (`Get-DhcpServerv4Binding`): none bound, or a bound interface whose name is not letters, digits, spaces and `. _ ( ) # -` (at most 64), is exit 1, naming the server, so rename the interface. Once Tenko's jobs wait and you continued: each server's bound interfaces with their addresses, the DHCP Server service's start type, and the leases (read once) kept in the state file (`w.bindings.<server>`, never rewritten once the window changed a binding), on each server as `restore-<run>-<window>.json` in the script's folder (`<window>` the window's start in UTC as `yyyyMMddTHHmmssZ`; values only, read back), and on the page (below). An interface gone or renamed by then cancels the jobs and is exit 2. No Windows setting is changed: this version stops here | The start of the window's jobs, one per network of the plan, sent once per window (sent again after a conflict, at most three times, and after an unanswered start only while the run view shows no job; a refusal before any job is exit 1; a network missing or named twice, or a job not of its form, cancels and is exit 4); then the run view, read until every job waits at its silence step without a cancel (a job missing, ended or with an error, or none waiting within ten minutes, cancels and is exit 2); what Tenko could not adopt, every page. Then this version cancels the jobs and ends with exit 3, "this version stops before the notice": Tenko's notice, the silence and the commit come with the next version. Every cancel is read back in the run view until Tenko is silent for each job, for at most ten minutes (exit 2 otherwise, naming the jobs still open: Windows serves and Tenko holds those networks until each job has ended). A session that ended while a question stood open gets a new approval in the same sitting | Before the notice: the window's jobs canceled and read back ended; Windows was not changed, so nothing is set back there (exit 5). Without Tenko it is refused with exit 1, since only Tenko ends the jobs. Once the state file records the notice or a silenced server, `-Reverse` of phase 5 is refused with exit 1 before any call, until the next version |
| 6. Finish, after the parallel period | The exporter and its tasks removed; the account's batch logon right removed where no Group Policy defines it, otherwise a warning (below); the account removed; the DNS credential user removed when the script created it; the plan's zone objects deleted from the directory partitions. The DHCP Server role stays installed on each DHCP server with its database, the service stopped and disabled and the authorization removed, as in the parallel period; no role is removed or installed and no server restarted | The frozen names released; the mirrors deleted | None: `-Reverse` is refused (below) |

The batch logon right. The exporter's task runs as the run's account, and a task whose
account lacks **Log on as a batch job** (`SeBatchLogonRight`) on the member server never
starts. Phase 2 therefore grants that right to the account on the member server just before
the exporter is installed, and again before each later install of it, through `secedit` in
the script's administrators-only work folder; it reads the right first and writes nothing
when the account holds it already. Every write names this one right alone and is read back:
the account holds it, every earlier holder still holds it, and every other user right is
unchanged, otherwise the step fails. Where a Group Policy defines the right for that host,
the script never writes the local value: when the policy names the account and the host
shows it held, the step passes; otherwise the step stops before any exporter is installed
and names the host, the account and the right: the account does not hold the right on the
host yet. Then add the account itself to that right in the policy if it is not there
(`gpresult /h <file>` on the host shows which policy defines the right), run
`gpupdate /force` on the host and run the script again; if a policy was
just changed to stop defining the right, run `gpupdate /force` once more first. `-Reverse`,
after the exporter is removed, and the finish remove the run account's batch logon right
where no policy defines it, by the account's SID, also when the account is gone; otherwise
they write nothing and warn: the warning names the SID, and if that SID is on "Log on as a
batch job" in local policy after the next policy refresh, remove it there (`secpol.msc`,
Local Policies, User Rights Assignment). Known limits: a grant made while no policy defined
the right, then undone while one does, can come back from the local value once that policy
goes, which is what the warning is for; a holder that someone else adds in the fraction of
a second between the script's read and its write is lost; and an account that holds the
right through a group the policy names is not recognized, so the step stops, and adding
the account itself is the remedy. The grant to a group managed service account is not
tested in the lab yet.

The DNS window's budget. The zones stay frozen from the freeze until their conversion, and the
time is bounded in two parts, with P the controllers' longest directory polling interval (180
seconds by default), Z the zones the sitting flips, and 150 seconds one zone's round: Tenko's
compare (its own two-minute deadline), the transfer and the cmdlet read. The first comparison
of every zone, retries included, ends within B1 = 200 + 2 x P + Z x 150 seconds of the freeze
(`frozen_at` in the state file, in .NET ticks); past it, exit 4 before any flip, which costs
nothing: every zone is set back from the freeze. The second comparison and the flips then have
B2 = Z x 150 seconds from the end of the first; B2 is checked before each zone's flip, and
past it, exit 4: the zones flipped stay frozen until the next sitting converts them. With
P = 180 and three zones, B1 is 1010 seconds and B2 450. A round on a large zone may take
longer than 150 seconds; the lab measures it.

No scavenging during the window. The freeze stops dynamic updates only: on a controller
whose server-level scavenging is on, a scavenging run deletes stale records in a frozen zone
with aging on and moves its serial (lab, 2026-12-03). Phase 0 warns about both settings.
Before the window, read `Get-DnsServerScavenging` on each controller (`ScavengingState`, and
`LastScavengeTime` with `ScavengingInterval` for the next run) and
`Get-DnsServerZoneAging -Name <zone>` (`AgingEnabled`) for each zone of the plan, and start
the window where no run falls inside it, or turn scavenging off for it. A run inside the
window shows as a stop with exit 4: at the serial check (`The copy changed after the
compare`), at the compare (`differs`), or after the flip (`A record only Tenko holds`).

The masters of a converted zone. `ConvertTo-DnsServerSecondaryZone -MasterServers` keeps the
masters in memory only: `Get-DnsServerZone` shows them, but the zone's key under
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\DNS Server\Zones` has no `MasterServers`
value, and at the next start of the DNS Server service (a restart, a reboot) the controller
logs events 503 and 500 and serves none of the converted zones (lab, Server 2025,
2026-12-07). So after each conversion, and for a zone an earlier sitting converted, the script
sets the masters again with `Set-DnsServerSecondaryZone -MasterServers <Tenko's address>`,
which writes the value, and reads that value back from the controller's registry: a zone
without it stops the step with exit 2, named with its controller. The check that ends the
DNS window reads the value again for every zone on every controller and gives the command
that sets it for a zone that lacks it. Where a zone was already lost at a restart,
`Add-DnsServerSecondaryZone -Name <zone> -MasterServers <Tenko's address> -ZoneFile <zone>.dns`
on that controller brings it back.

The failures of Windows' DNS cmdlets the script expects, as the lab measured them
(2026-12-03; Windows PowerShell 5.1 on the controller, 5.1 and PowerShell 7 calling):
`Remove-DnsServerResourceRecord -Force` of a name and type the zone lacks, whether the name
holds other types or none, fails with `WIN32 9714,Remove-DnsServerResourceRecord` even under
`-ErrorAction SilentlyContinue`; `Get-DnsServerResourceRecord` of a missing record (the apex
NS set of a secondary never transferred) is `WIN32 9714`, and `Get-DnsServerZone` of a
missing zone `WIN32 9601`, both quiet under `SilentlyContinue` and terminating under `Stop`.
The script's remote blocks run these under `-ErrorAction Stop` and pass only those ids, so
that any other failure still stops the block; the apex NS read of a zone's read-back names
its failure instead, which stops the way back but not the set back from the freeze, which
needs the update setting alone.

The DNS window's stops, all exit 4. Each names the controller, its state in Tenko's compare,
its counts (records only it holds, records only Tenko holds) and the first three
differences:

| Stop | What it means | Way out |
|---|---|---|
| `refused` | The controller's transfer list does not name Tenko (the zone was read on it just before, so a missing zone is named as missing instead) | Set the list with the `Set-DnsServerPrimaryZone ... -SecondaryServers` line the stop prints, then run again |
| `failed`, `not_tried` | No transfer from the controller, or none within the compare's two minutes; compared again until the bound first | Bring the controller back, or demote it, then collect and approve the plan again |
| `differs` | Its zone differs from Tenko's copy; from the PDC emulator at the serial the copy holds, at once; from another controller, after the bound | Find the record the stop names and make the controllers agree, then run again |
| A controller holds a zone the discovery did not record | It answered `equal` or `differs` for a zone it was not read with | Collect the plan again |
| No result for a controller | Tenko's report leaves out a controller that hosts the zone, or names a difference without counts | Run again; if it repeats, the node's compare is at fault |
| 429 for two minutes, or a serial behind | Another compare kept running on the node, or Tenko's report never reached the transfer's serial, for two minutes of asking (a compare that started may take two more) | Run again once no other compare runs |
| No answer to a compare in 150 seconds | The script waits for one compare as long as the route's own 120-second deadline and a margin; no answer by then is no result, which never passes | Run again; the node answers 429 while that compare still runs |
| The copy changed after the compare | Tenko's transfer state or the PDC emulator's serial moved between the compare and the flip | Run again; the zone is taken and compared anew |
| Past B1 | The first comparison of every zone took longer than B1 | Run again; nothing was flipped |
| Past B2 | The second comparison and the flips took longer than B2 | Run again; the zones already flipped stay frozen and are converted by the next sitting |
| A record only a controller holds, after the flip | Written on Windows after Tenko's flip; the conversion would drop it | Add it on Tenko, or run `-Reverse`, then run again |
| A record only Tenko holds, after the flip, while Tenko took no write | Deleted on Windows after the compare; the conversion would bring it back | Delete it on Tenko or put it back on Windows, or run `-Reverse`, then run again |
| A zone Tenko holds as primary while a controller takes updates for it again, and Tenko took writes since its flip (or recorded no serial at it, or a controller is a secondary of it already) | Two writable copies | Write on Windows what Tenko holds, or remove it on Tenko, until every controller is equal, then run again; or flip the zone back with the `tenko dns zone flip ... --to secondary` line the stop prints, which keeps Windows' copy and loses Tenko's writes since its flip |

The residual risk: the authenticated read covers A, AAAA, CNAME, PTR, NS, MX, SRV and DHCID.
TXT and every other type rest on Tenko's compare alone, whose transfers are not signed, since
Windows does not sign zone transfers: an attacker on the path between Tenko and every
controller could make both sides of that compare agree. This is the accepted risk of the
RFC 5936 row of `docs/CONFORMANCE.md`.

The DHCP window refuses while a DHCPv6 or multicast scope exists that Tenko does not take
over, while a group policy sets the start mode of `DHCPServer`, while a scope's lease time
is under an hour, while a DHCP server waits for a restart or serves on no interface or on
one whose name the page cannot carry, or without a person to call; each before any call of
the window, with exit 1. A domain with a zone that takes secure updates only is refused in
phase 0 until a release whose notes say the Kerberos line is complete.

The page of the DHCP window. Before it changes anything in Windows the script shows a page
and writes it to `window-<run>.txt` in the state folder, every value of the run filled in:
who to call, the networks and the Windows servers that served them, what to run first (the
script again, part A) and, only when renewals fail in every network and the script cannot
help, how to stop Tenko's DHCP and turn Windows on by hand (part B). Print it, or copy it off
this machine, before you continue. Its form, for one server and one network:

```text
TENKO DHCP WINDOW: KEEP THIS PAGE UNTIL THE RUN'S PAGE IN TENKO SHOWS THIS RUN CLOSED
Run <run>, window <window>, script <version>
CALL WHEN UNSURE, AND CHANGE NOTHING: <name>, phone <phone>.
Networks, with the Windows DHCP servers that served them before the window:
   <network>    <SERVER> <the server's address on the interface that serves it>
Tenko runs on <node>. Its other networks are NOT part of this run.
DHCPServer "Running" does not mean that Windows serves: the bindings decide.
A. ALWAYS FIRST: RUN THE SCRIPT AGAIN. It reads both sides, decides and acts.
   On <this machine> as a Domain Admin, PowerShell as administrator, paste the
   start line of Start-Tenko.txt; it checks and runs Tenko-Takeover.ps1.
   Machine lost: another domain computer, script <version> from Tenko's release page.
   Get-FileHash Tenko-Takeover.ps1 must show this SHA-256, else do not run it:
     <the SHA-256 of the running script>
   Then: Tenko-Takeover.ps1 -TakeOver <run>
   It asks for an approval: a Tenko administrator signs in to Tenko and gives it.
   Add -Reverse only when the on-call says so. Do what the script prints.
   Go to part B only when, on a client in EACH network above, ipconfig /renew ends
   with an error (unable to contact your DHCP server), AND the script cannot run,
   or cannot reach Tenko, or says that Tenko serves.
   Only some clients or some networks fail: call.
B. BY HAND: RENEW FAILS IN EVERY NETWORK AND THE SCRIPT DOES NOT HELP. Start at B1.
B1 Stop Tenko's DHCP, for EVERY network on <node>. Call first. No answer: go on
   only if renew fails in Tenko's other networks too; else change nothing, keep calling.
   A Linux node: on <node's host name> as root (console or SSH):
     sudo /usr/local/sbin/tenko dhcp shutdown
   Proof: ss -Hulpn 'sport = :67' prints nothing. (If it waits over a minute: Ctrl+C.)
   A Windows node: on <node's host name>, PowerShell as administrator:
     & "C:\Program Files\Tenko\tenko.exe" dhcp shutdown
   Proof: Get-NetUDPEndpoint -LocalPort 67 -ErrorAction SilentlyContinue prints nothing.
   No login, or the proof prints a line: power the node off and disconnect its network.
   No proof, no B2.
B2 Windows on. PowerShell as administrator, on each server named below. B2 uses each
   server's own address, not the network addresses above.
   Only where Get-Service DHCPServer shows Stopped:
     <SERVER>: Add-DhcpServerInDC -DnsName <server> -IPAddress <server's address>
     (Add-DhcpServerInDC needs an Enterprise Admin.)
     Then:  Set-Service DHCPServer -StartupType Automatic; Start-Service DHCPServer
   Each:  Set-DhcpServerSetting -ConflictDetectionAttempts 2
   <SERVER>: Set-DhcpServerv4Binding -InterfaceAlias '<interface>' -BindingState $true
   Proof on each: Get-DhcpServerv4Binding shows True for these names. An error: call now.
B3 A client in each network: ipconfig /renew works; ipconfig /all names a server above.
B4 Tape this to the node, its VM, snapshots and backup. Tell the on-call what you did:
   "WINDOWS SERVES DHCP. Start this node, its backup, a snapshot or a replacement ONLY
   with its network disconnected. At its console first: B1's stop; its proof prints
   nothing. Then connect it and run the script, part A."
```

Each further network adds one line, each further server two (its `Add-DhcpServerInDC` and
`Set-DhcpServerv4Binding` lines). A line is at most 90 characters; a command that carries a
long name stands on a line of its own. The page names both forms of B1, since the script does
not know the node's platform, and it cannot list the other networks Tenko serves.

After the takeover every client's renewal ends in a broadcast that whichever server answers
first can take: DHCP snooping or a DHCP guard on the switches keeps a rogue server out.

The check after the window (an answered client in every network, the quiet network) comes
with the next version, with the notice and the silence.

## After the finish

Before the finish records anything, it checks that Tenko admits what its steps ask: the
release of each zone's frozen names as a dry run, which changes nothing; then the
confirmation, where you type the domain's name; then its first change, the real release of
the first zone, still before anything of the finish is recorded. When Tenko answers that
release with any 4xx (a refused session with 401 or 403, a node busy with another flip or
release with 429), it has changed nothing: the sitting ends with exit 1, the message names
the zone and Tenko's code, nothing of the finish is recorded, and the takeover can still be
reversed. A first release that fails otherwise, for example with no answer, may have
happened, so the finish counts as started, the sitting says so, and a run without a
parameter resumes it; a release done twice changes nothing the second time. The deletion of the mirrors, the
finish's last call to Tenko, is not checked in advance: when Tenko refuses it after the rest
is done, delete the run's mirrors in Tenko's interface and run the script again.

The finish has started as soon as its first step is recorded in the state file, and from
then on there is no scripted way back: `-Reverse` is refused with exit 1, also after a
finish that stopped at a failed step or was cut short (a closed window, a stopped process),
and a run of the script without a parameter resumes the finish without asking again. Its
last step replaces the run's marker on the PDC emulator by a mark that names the run as
finished, so that a copy of the state file from before the finish cannot reverse it either.
A run started after the finish says that the takeover is finished and ends with exit 0,
changing nothing.

What stays on each DHCP server: the DHCP Server role with its database, the DHCP Server
service stopped and disabled, and the server's authorization removed from the directory;
the confirmation and the last line read the service and the authorization of each server
and say what they read. What stays as files: the export of phase 2
(`Export-DhcpServer -Leases`), as `dhcp-export.xml` in `Tenko\takeover\backup` below each
DHCP server's Program Files folder, and as `dhcp-<server>.xml` in
`%ProgramData%\Tenko\takeover\<domain>\backup` on the machine that ran the script, beside
each zone's export of phase 2 (`tenko-backup-<zone>.dns`).

### Going back by hand

Measured in the lab, each by itself, on a member server with a new DHCP Server role: steps 1, 2,
4 and 5; the authorization, the restart and the bindings also on both servers of a failover
pair. Not measured in the lab: step 3, the parts in Tenko, the rows of the table, and the whole
order. What the rows say that Tenko answers is checked by tests of its server, with no Windows
server.

**One rule holds for every step, also when one fails: either Tenko answers a scope or Windows
does, never both.** A Windows server is silent when `Get-DhcpServerv4Binding` shows no binding
as True, or when its service is disabled and stopped (`Set-Service DHCPServer -StartupType
Disabled; Stop-Service DHCPServer`; if it does not stop, restart the server). Removing its
authorization does not make it silent: it goes on serving until its service restarts.

"The scopes" below are every scope that is active on one of the servers you turn on
(`Get-DhcpServerv4Scope`), since a binding turns on all of a server's scopes at once. Read the
scopes in Tenko and the bindings on every server that holds one of them first, also when
somebody else began. A stopped service has no binding that is True; read its scopes after
step 1. A scope that is on in Tenko counts as off while DHCP is stopped on its node:
`GET /api/v1/nodes/{id}/dhcp` answers 409 `dhcp.node.not_dhcp`, `serving` is false or
`listeners` is empty. It answers again when DHCP starts, so part B disables it too. Right after
Tenko's service started, read the node again a minute later: the API answers before DHCP does.
A scope counts as on until the `revision` check of part B holds for the change that switched it
off. While the API does not answer, or cannot read a scope, the scope counts as on until port 67
of the node is closed or the node is powered off (part B). If only some scopes are on, take the
row off / none True when no binding is True, else the row on / True, which is only for the
servers that hold a scope that is on. Leave a network out of this when Tenko has no scope of it
only because its prefix was renumbered since the takeover (the row `renumbered` says how to find
that prefix): go by the other scopes. It counts as off when there are no others.

Of a network's takeovers (`GET /api/v1/migrate/takeovers`) only the newest that is not
`rolled_back` counts. Read them again when Tenko refuses the revert with `window` or `moved`. Go
by the scopes and the bindings, not by the findings alone: no finding says that nobody answers
the old network of a prefix that was renumbered while its scope is on, and when Windows serves
that network again `migrate.mirror.scope_active` (`two_answer`) says that both can answer it,
also where Tenko answers only the network that the prefix has now.

Take the first row that fits, and do its acts in their order: every act keeps the rule, also
when you stop after it. Read the table again when an act failed, when somebody else acted, when
Tenko refuses something, and where the row says so. The names in brackets can bring you to the
row: a refusal of the revert (`params.reason`, else the code) or a case of the finding
`migrate.takeover.both_silent`.

| The scopes in Tenko | The bindings in Windows | Do |
|---|---|---|
| the DHCP module is off: every path below `/api/v1/dhcp` and `/api/v1/migrate` answers 404 `sys.route_not_found`, the revert too, and no finding speaks of a takeover. Tenko answers nobody, but its scopes are stored as they were, and those that are on answer again as soon as the module is on | any | first `dhcp shutdown` on every node of Tenko (part B), which holds also when the module is on. Only then turn on the DHCP module, and the DNS module with it ("A module", below), and read the table again. The scopes then count as off; before the stop is lifted they must be disabled, as part B says |
| a job holds one of them: the revert, or a change of the scope, is refused with 409 `migrate.takeover.running` (`job`; `reverting`) | any | turn nothing on, in Tenko or in Windows, until the job has ended (`params.job`, else the Jobs page); where a scope is on and a binding is True, turn that binding off. Then read the table again. A revert ends by itself within about 4 minutes and a restore within 10, while Tenko's service runs. A takeover's job belongs to a window of the script: run the script again, which ends it, or cancel the job and complete the undo steps it then asks for (the Jobs page) |
| off, but another Tenko scope that is on, in any VRF, has a network at, around or inside one of theirs (`migrate.takeover.scope_enabled`; `overlap`). It can be the scope of one of their own prefixes, renumbered since | none True | that scope answers their clients, with its own pools and options: part A, then part B, which disables it too, then part C. If it must stay on for other clients: part D |
| the same | True | both can answer. Disable that scope now, make the `revision` check (part B) and read the table again. If it must stay on for other clients, turn the bindings off instead |
| off, and the revert was refused because the DNS module is off (501, `modules`) | True | part B once more, since Tenko's service restarts. Then turn the module on ("A module", below), which changes nothing in who answers, and read the table again |
| off, and their takeover reads `reverted`, or `silencing` with no job open, so that Tenko refuses to switch them on (`reverted`; `stuck`) | none True | nobody serves them, and only Windows can: part A; then part B, which first disables each of the scopes that is still on (one whose takeover reads `silencing` is off already and refuses the change) and then makes its checks; then part C, at once. Not part D |
| the same | True | the checks of part B; step 5 on each server that is still off and through step 4; the proof of part C. For `reverted` nothing is left to do in Tenko. For `silencing` send the request of part E with `silencing` in `expect_state`: it puts back what the window changed in Tenko's data and switches no scope, and the takeover then reads `rolled_back`. When the request is refused, or its job fails, with `dhcp.scope.not_found`, leave it: Windows serves, and a prefix created again does not help, since the restore needs the network's scope too, which Tenko refuses to create |
| on | none True | part A |
| off (`revert_failed`, `scope_off`, `not_serving`) | none True | nobody serves: part B once more and then part C if every server is through step 4, else part D |
| off, and the revert was refused because a prefix has another network now (`renumbered`; `params.scope` is the old network) | True | the prefix must not get its old network back while its scope is on, or that scope answers it beside Windows at once. So part B once more, and in it disable the scope of that prefix too, also when its present network is none of the scopes; its clients there then get no address from Tenko, so see first who serves them. Only then `PATCH /api/v1/prefixes/{prefix}` with `{"cidr": "<the old network>"}`, and read the table again. `{prefix}` is the prefix in `job.spec.targets` of `GET /api/v1/jobs/{id}`, `{id}` being the takeover's `job`. If it cannot have that network again, or those clients have no other server: leave it, and do the second point of part E |
| off, and the revert was refused because no mirror is left (`no_mirror`) | True | part B once more, then the second point of part E |
| off | True | part B once more, which changes nothing where every scope is disabled; step 5 on each server that is still off and through step 4; the proof of part C; part E. Not part A |
| on | True | both can answer: turn the bindings off now, then part A |

**A module.** `GET /api/v1/system/modules` shows which are on. Turn one on with `PUT` on the same
path and the whole set, `{"modules": ["ipam", "dns", "dhcp", "discovery"]}`, or in `modules` of
`tenko.toml` where that decides (409 `modules.pinned`). It applies when Tenko's service has
restarted: after the `PUT` a service manager does that at once, after an edit of `tenko.toml`
restart the service yourself.

**Two states no row makes safe.** Turn no binding on in them:

- You cannot prove that a node of Tenko is silent: its API does not answer, its port 67 is open
  or unknown, and nobody can power it off or disconnect it.
- Another Tenko scope overlaps one of the scopes and must stay on, for clients that only it
  serves. The way back is closed until those clients have another server; scopes whose takeover
  reads `reverted` have no server but that scope until then.

**One state has no server.** The takeover reads `reverted` and none of the scopes' Windows
servers can serve. Tenko refuses them from then on, also once the run is closed. A newly
installed DHCP Server role can, with the export of phase 2 (the next section; not measured). Where
the takeover reads `silencing`, the request of part E with `silencing` (the DNS module must be
on) opens part D again.

If you do not know whether a server is through step 4, do step 4 again: with the bindings off
nobody notices it.

**A. Prepare each Windows server while Tenko serves.** Everything that can be refused is done
here, since nobody serves from part B until part C.

1. Where the service is stopped (the DHCP window stops it, not only the finish): read
   `Get-DhcpServerInDC` on every controller. A server that is still listed would answer beside
   Tenko once it runs, so remove it first:
   `Remove-DhcpServerInDC -DnsName <server> -IPAddress <address>`, then
   `repadmin /syncall /AdeP`, until no controller lists it. The cmdlet warns that it cannot
   start the server's authorization check, since the service is stopped. Only then start the
   service: `Set-Service DHCPServer -StartupType Automatic; Start-Service DHCPServer`.
   Unauthorized, it serves nobody, but its cmdlets answer.
2. Its bindings off. Write down the interfaces that served before the window: they are under
   `bound` in the newest `restore-<run>-<window>.json`, in `Tenko\takeover` below the server's
   Program Files folder, and on the machine that ran the script, in
   `%ProgramData%\Tenko\takeover\<domain>`, under `w.bindings.<server>` in `state.json` and in
   the `Set-DhcpServerv4Binding` lines of `window-<run>.txt`. Without these files, take each
   interface whose address lies in the network of a scope or is the one the relays send to; the
   server itself no longer tells, since the window turned its bindings off. Then
   `Set-DhcpServerv4Binding -InterfaceAlias '<interface>' -BindingState $false` for each
   interface that `Get-DhcpServerv4Binding` shows as True, and check that it shows none. A list
   with one unknown name is refused whole and changes nothing.
3. What needs the running service:
   - conflict detection on (`Set-DhcpServerSetting -ConflictDetectionAttempts 1`), since the
     database is as old as the DHCP window and Tenko has given out addresses since;
   - what was changed in Tenko since the window (reservations, exclusions, options, lease
     times), which the database does not have either: enter it, in a failover pair on both;
   - where the script created the DNS credential user `tenko-dhcp-dns`, which the finish
     deleted while the server's stored DNS credential still names it, another credential with
     `Set-DhcpServerDnsCredential`.
4. The authorization: where `Get-DhcpServerInDC` does not list the server on a controller,
   `Add-DhcpServerInDC -DnsName <server> -IPAddress <address>`, then
   `repadmin /syncall /AdeP`, until every controller lists it. "Access is denied" means that
   your account may not write the `NetServices` container of the directory, and nothing
   changed: an account that may must do it, and Tenko must serve while you wait (part D if the
   scopes are off and no other Windows server serves them). Then, with the bindings still off,
   `Restart-Service DHCPServer`, and read `Get-DhcpServerv4Binding` again: none may read True,
   else go back to step 2. While the bindings are off nothing proves the authorization:
   `IsAuthorized` of `Get-DhcpServerSetting` can read True on an unauthorized server, and the
   System log shows neither event 1044 nor 1046.

**B. Make Tenko silent**, when every server is through step 4. Do not stop between here and the
proof of part C. Do not revert the takeover in Tenko yet, also while its mirrors are left: after
a revert Tenko refuses to serve the scopes again, and part D is closed.

- Disable each of the scopes in Tenko (`PATCH /api/v1/dhcp/scopes/{prefix}` with
  `{"enabled": false}`; `{prefix}` is the field `prefix` of the scope in
  `GET /api/v1/dhcp/scopes`, not its network). One whose takeover reads `silencing` with no job
  open is off already and refuses the change (409 `migrate.takeover.running`, `silencing`): go on
  with the next.
- Read every page of that list with an account that may read every network. Any other scope that
  is on, in any VRF, with a network at, around or inside one of these would answer beside
  Windows, and Tenko does not refuse it: disable it too. Its clients outside these networks then
  get no answer from Tenko, so see first who serves them.
- **The `revision` check**: Tenko's DHCP server may answer from the old setting until it has
  taken the change in. On the node that serves the scopes the `revision` of
  `GET /api/v1/nodes/{id}/dhcp` must be at or above that of every one of these scopes
  (`GET /api/v1/dhcp/scopes/{prefix}`), or, for a scope that was deleted in Tenko, that of its
  record `dhcp.scope.delete` in `GET /api/v1/audit`. If it stays behind, restart Tenko's service
  on that node and check again. A node whose `serving` is false answers nobody.

If Tenko's API does not answer, or the `revision` stays behind after the restart, stop DHCP on
the whole node instead: `sudo /usr/local/sbin/tenko dhcp shutdown` on Linux, where
`ss -Hulpn 'sport = :67'` must then print nothing; `& "C:\Program Files\Tenko\tenko.exe" dhcp
shutdown` on Windows, where `Get-NetUDPEndpoint -LocalPort 67` must then find nothing. This
silences every network of that node and stays over a restart. If you cannot sign in to the node,
or the port stays open, power the node off and disconnect its network, and run `dhcp shutdown`
at its console before you connect it again. Before anybody lifts the stop with `dhcp start`,
disable the scopes as above.

**C. Turn Windows on**, one server at a time, only while part B still holds.

5. `$t = Get-Date`, then `Set-DhcpServerv4Binding -InterfaceAlias '<interface>' -BindingState
   $true` for each interface of step 2. A minute later read
   `Get-WinEvent -FilterHashtable @{LogName='System'; Id=1044,1046; StartTime=$t}`:
   - Event 1044: the server serves. After the restart of step 4 it comes within a second.
   - Event 1046, or neither event: it is not proven that the server serves. Turn its bindings
     off again, check that none reads True, and do steps 4 and 5 once more. If event 1044 does
     not come then either, turn the bindings off and leave them off: this server is not through
     step 4 until the cause is found. While another Windows server serves the scopes, leave them
     off in Tenko; when none does, do part D.

   In a failover pair, a server whose service runs with its bindings off keeps its share of
   the clients: in load balance its partner answers them only after they have tried for some
   seconds, so the scope is served in part until both servers log 1044. Hot standby is not
   measured.

The proof is a client in each scope: `ipconfig /renew` works, and `ipconfig /all` names a
Windows server of the scope. If a client gets no address, do part D. Else do part E.

**D. Let Tenko serve again**, when Windows does not. Make every server of the scopes silent, as
the rule says, and check it. Only then switch all of the scopes on in Tenko, and any other you
switched off for them. A prefix that has another network now is renumbered back first, but only
when its clients in the present network have another server, since Tenko answers them no more
after it; otherwise leave the prefix as it is, and its old network waits for Windows, from
part A on. The node serves the scopes only while its DHCP runs with a `relay` or `direct` entry
of `[dhcp] listen` that has an IPv4 address. A scope that was deleted is created again with
`enabled` false, and switched on when its exclusions and options are in. Lift a `dhcp shutdown`.
Make the `revision` check, and check that a client gets an address from Tenko. Then find the
cause, and start over at part A.

If Tenko refuses to switch a scope on here (409 `migrate.takeover.running`), nobody serves that
one, while Tenko serves those you have switched on: the table has a row for each reason
(`params.reason`), an open job, `reverted` and `silencing`.

**E. The end in Tenko**, when every scope has the proof of part C. When no takeover of them reads
`done`, there is nothing to revert; one that reads `silencing` has its row in the table.

- While every scope of the DHCP window has a mirror left, its own or its partner's: revert the
  takeover now, in an interactive session of a person who may change every scope of the window:
  `POST /api/v1/migrate/takeovers/{id}/revert` with the run in `confirm` and `done` in
  `expect_state` (`GET /api/v1/migrate/takeovers` lists the takeovers with their run and state).
  Its job switches off every scope of the window, also one that Tenko still serves, and marks
  each takeover `reverted`: send it only when Windows serves them all. From then on Tenko refuses
  to switch the scopes on beside Windows, or to delete them. A refused request changed nothing. A
  job that failed left the scopes off, or as they were when it was refused at its first step, and
  its error names the same reasons. After either read the table again; after
  `jobs.step.timeout` make the `revision` check, then send the request again. The error
  `migrate.takeover.both_silent` ends when a recent push of every mirror shows the bindings on,
  so leave the exporters until then. If it is gone while the error `migrate.findings.unread` is
  shown, do not take it as ended: Tenko could not read its findings. A new window of the same
  run can take the networks over again; this version refuses them to a new run, so close the
  run only when Tenko is not to serve them again.
- When a scope of the window has no mirror left, or its prefix does not get its old network
  again, the takeover cannot be reverted, and nothing in Tenko refuses to switch the scopes on
  beside Windows. Delete the mirrors that remain. A person closes the run
  (`POST /api/v1/migrate/runs/{id}/close`, in a session signed in within five minutes; refused
  while a mirror or an unserved zone of the run is left), which ends the error. Only where a
  revert had failed or was canceled earlier the close does not end it: then delete each of these
  scopes in Tenko (`DELETE /api/v1/dhcp/scopes/{prefix}`, audited as `dhcp.scope.delete`), but
  not the scope of a prefix that keeps its present network: it is there for the clients of that
  network, and it raises no such error while it is on. A delete takes with it the scope's
  exclusions, its options, the settings of its pools and its policies. The network's prefix, its
  ranges, its addresses and reservations, and the lease records stay in Tenko.

If a `dhcp shutdown` is still in place on a node, lift it now (`dhcp start`), since the node
serves none of its networks until then; but only when every scope that part B names is disabled
or deleted, also the others at, around or inside these.

DNS goes back as ADR 0034 decides, from the controllers' current secondary copies of Tenko's
zones, not from the exports of phase 2, which are older than the parallel period. On the PDC
emulator, for each zone: turn its secondary into a file-backed primary, which cuts it loose
from Tenko (`ConvertTo-DnsServerPrimaryZone -Name <zone> -ZoneFile <zone>.dns -Force`);
compare in that copy the records that steer sign-in (the `_msdcs` zone, the SRV records, the
apex NS and the controllers' own address records) with the zone's export of phase 2, as the
scripted reverse does, and set back by hand any that differ; only then make it
directory-integrated in its partition (`ConvertTo-DnsServerPrimaryZone -Name <zone>
-ReplicationScope <scope> -Force`) and set its update setting back
(`Set-DnsServerPrimaryZone -Name <zone> -DynamicUpdate Secure`). Then remove the other
controllers' secondaries so that they load the directory copy, and make Tenko's zone a
secondary or delete it. The exports of phase 2 are otherwise the last resort.

### Removing the DHCP Server role yourself

The finish leaves the role installed because removing it needs a restart of the server, a
domain controller, and the script never restarts a server. Remove it when you choose, one
server at a time, with one restart each:

1. Check first: Tenko answers every scope; on the server
   `Get-Service DHCPServer | Select-Object Status, StartType` reads `Stopped` and
   `Disabled`; `Get-DhcpServerInDC` does not list it; the database folder, read from the
   registry since the DHCP cmdlets need the running service:
   `(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\DHCPServer\Parameters').DatabasePath`
   (by default `%SystemRoot%\System32\dhcp`); and the export of phase 2 where the previous
   section says, with a copy kept off the server.
2. `Uninstall-WindowsFeature -Name DHCP`. Right after it `Get-WindowsFeature DHCP` already
   reads not installed while the service still exists: the removal is not done yet.
3. Restart the server (`Restart-Computer`) and wait until it is back, the other controller
   answering meanwhile.
4. After the restart, with `Get-Service DHCPServer` finding no service, move the database
   folder of step 1 into the backup folder or delete it. A role installed later over a
   folder left in place loads the old scopes and leases again instead of starting empty.
5. The same on the other server.

What remains of the Windows DHCP configuration is then the export file, as it was when
phase 2 ran, and the moved database folder where you kept it, as it was at the DHCP window.
Import the export (`Import-DhcpServer -Leases`) only into a newly installed role whose
database folder was cleared: over a scope that already exists the import changes nothing and
only warns. Neither carries the DNS credential, which is set again by hand.
## The state, the exit codes and a failed step

The state file is `%ProgramData%\Tenko\takeover\<domain>\state.json`, beside the backups
and `lost-names.txt`, the DNS window's list of the names the freeze cost.
Every level below `%ProgramData%` is created owned by Administrators with SYSTEM and
Administrators alone in its access list, set as it is created; a level another account owns
or may write, or a link, stops the script with exit 1. Inside the state folder a file may
also be owned by the elevated user that runs the script, as files are where the policy
"Default owner for objects created by members of the Administrators group" is "Object
creator". As owner that user may change those files' access lists, also from a process that
is not elevated: code that runs as the same account is out of the script's reach anyway,
which is why the host must be one only its administrators use. On the servers the script works only in `Tenko\takeover` below the Program Files
folder the server names in its own registry (`<drive>:\Program Files`, nothing else), under
the same rule: every level owned by SYSTEM or Administrators and written by them alone. A
payload is hashed again from its bytes right before it runs. The state holds the plan, each
step's state, the values the reverse restores, the record sets read at the flip, the
servers this run stopped, the DHCP window's values (`w.window`, the window's start;
`w.job.<network>`, its job per network; `w.old_windows`, the jobs of a window a person
replaced; `w.confirmed`; `w.contact`; `w.bindings.<server>`, each bound interface with its
address, the server's address and the service's start type; `leases`), the secret of the run's marks, and the SID of every account the run
created; it holds no password, token, session or code. Each object the run creates carries
its own mark in its description: SHA-256 over that secret and the object's name, so that a
mark anyone can read fits no other name. The secret is recorded before the run creates its
first object, so that a sitting that ended between a creation and the record of its SID
knows the object as its own; but only while no one made it under the machine account quota,
the Domain Admins of the domain own it, and no one outside the closed list may write it. An
account, a computer account or a group policy object of the run's name that fails any of
this is refused with exit 1 and never removed; the reverse removes objects by their recorded
SID.
The script holds the state locked while it runs, and records its run on the PDC emulator
under `HKLM\SOFTWARE\Tenko\Takeover` before the approval, read back; a second run finds
either and stops. The reverse restores a value only when the discovery recorded it, and a
controller's address only when this sitting's own discovery reports it (exit 4 otherwise),
and a later sitting compares the DC locator's answer and the controllers' addresses with the
discovery's before it opens any session. A later sitting does not read a DHCP server whose
service this run stopped; it takes what the state file recorded of it.

A run abandoned before its first phase keeps its marker, and every other machine is refused
until the marker is gone; so is a marker an earlier version of the script left without a
state file. `-Reverse` does not release it. Release it by hand only when no run is in
progress: read the marker on the PDC emulator
(`Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Tenko\Takeover'`); on the machine its `Host`
value names, check that no copy of the script runs and that
`%ProgramData%\Tenko\takeover\<domain>\state.json` records nothing: the file is missing, or
its `run` is empty and its `phases` and `steps` are both empty. Where the marker has a
`Pending` value, or the state a `run` value, a phase or a step, the run may have changed
something: run the script or `-Reverse` on that machine instead. Otherwise remove the run's three values on the
PDC emulator, and keep a `Finished` value if there is one:
`Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Tenko\Takeover' -Name Run, Host, Time`.

The delegated session's secret and the passwords the script makes are held as SecureStrings
and never reach a cmdlet, so that module logging and transcription do not record them; while
they are used they are in the process's memory, which the page file or a crash dump of an
elevated process can hold.

| Exit | Meaning |
|---|---|
| 0 | The phase is done |
| 1 | Refused before any change (a precondition, a right missing, you declined) |
| 2 | Stopped at a failed step, named in the state file: run again to resume there, or `-Reverse`; in the DHCP window also after it canceled its jobs, where a person replaces the window in Tenko first |
| 3 | Waiting for the review or for the parallel period; the DHCP window aborted, or stopped before its notice in this version |
| 4 | A value from Tenko disagreed with Windows or was not of its form; nothing further was changed |
| 5 | Reversed |

When Tenko cannot be reached, `-Reverse` offers the Windows half alone, after a warning
that a node whose API is unreachable may still serve DHCP; Tenko's half is recorded in the
state file as pending. The DHCP window is not reversed that way (exit 1): only Tenko ends its
jobs, and it changed nothing in Windows.
A node that answers with another version than the script's is not unreachable: `-Reverse`
stops with exit 1 before any change and names both versions; reverse with the script of the
node's own release.

## What the lab still has to confirm

- Which registry values say that a server waits for a restart (the script reads the
  component servicing `RebootPending` key, Windows Update's `RebootRequired` key and
  `PendingFileRenameOperations`), and whether the last one is set on servers that need none.
- The fields `Get-DhcpServerv4Binding` reports (`InterfaceAlias`, `IPAddress`,
  `BindingState`) on the server versions the takeover supports, and the form of `scope` in
  the answer to the window's start.

- That the lease writes (`Add-DhcpServerv4Lease`) and `Set-DhcpServerSetting` work on a
  server whose DHCP Server service runs while it is not authorized, which the reverse of the
  DHCP window relies on; and that a running unauthorized server keeps serving nobody until
  its restart.
- That event 1044 is logged within a minute of the restart of an authorized server that has
  an interface bound. With every binding off, a restart logs neither 1044 nor 1046, and a
  binding turned on after it logs 1044 within a second (measured). A service that was not
  restarted logs neither when its bindings go off and on again, and serves (measured).
- That Windows PowerShell 5.1 hands the callback the certificates the server presented
  (`ChainPolicy.ExtraStore`). Where that list is empty on 5.1 the script refuses the
  connection with a sentence that says so; only PowerShell 7 takes the chain the platform
  built.
- Whether building the chain on 5.1 fetches an issuer from a URL in the leaf, and which
  policy stops it there.
- Which attributes the creator of a computer account made under the quota may write on
  Server 2025 (`description`, `msDS-SupportedEncryptionTypes`), and what
  `ConvertTo-DnsServerPrimaryZone -ReplicationScope -Force` does when a `dnsZone` object of
  that name already exists in the partition.
- The format of the `dhcpServers` values on each controller's replica, whose name field the
  read-back compares whole, and that `Add-DhcpServerInDC` and `Remove-DhcpServerInDC` are
  needed only once (the script reads `Get-DhcpServerInDC` first and acts only when needed).
- That `Select-String` reads the UTF-16 `GptTmpl.inf`, and the group names `DHCP Users`
  and `Authenticated Users` the cmdlets take on a localized controller.
- That `ConvertTo-DnsServerSecondaryZone` removes the zone object from the directory; that
  `ConvertTo-DnsServerPrimaryZone -ZoneFile` makes the secondary a file-backed primary that
  takes no transfer from Tenko; that `Add-DnsServerPrimaryZone -LoadExisting` loads the
  export of phase 2 under its new name and reports that name as `ZoneFile`; and that the
  start of authority is set with `Clone()` and `Set-DnsServerResourceRecord` in a remote
  session in Constrained Language.
- That a converted zone whose `MasterServers` value the script wrote is served after a
  restart of the DNS Server service, and that the way back above still turns such a
  secondary into a file-backed primary and then a directory-integrated one.
- That `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion` `ProgramFilesDir` names the Program
  Files folder on every server, and the SDDL each server reports for the script's folders.

## The tests

Pester 5.7.1 on Windows PowerShell 5.1 and PowerShell 7, with a fake domain and a fake
Tenko (`tests/Fake.ps1`), a TLS server on a loopback port (`tests/TestTls.ps1`) and the
approval's test vector (`tests/fixtures/approval-code.json`, the same as
`crates/tenko-auth/tests/fixtures/approval-code.json`), and the answer of Tenko's zone compare
(`tests/fixtures/zone-compare-report.json`, which `crates/tenko-core/src/dns/tests.rs` holds
the API's answer to; its `serial` is Tenko's copy as compared, so a compare whose `serial` is
not the transfer serial the script waited for is run again, not taken as a stop):

```powershell
Invoke-Pester -Path deploy/windows/takeover/tests
deploy/windows/takeover/tests/Invoke-Analysis.ps1
```

`tests/Invoke-Mutation.ps1`, which CI does not run, proves that the named tests fail without
the line each one guards: it changes one line at a time in a copy under the temporary folder
and runs the test that must then fail (`pwsh -NoProfile -File
deploy/windows/takeover/tests/Invoke-Mutation.ps1`, exit 0 when every change is caught).

`build/New-TakeoverRelease.ps1` makes the release files; CI runs it on every change to
refuse a script that is not ASCII with CRLF line ends.
