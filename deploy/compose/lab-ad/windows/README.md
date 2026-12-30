# The Windows interop lab (E44)

Exit check E44 of the identity plan ([identity-plan.md](../../../../docs/plans/identity-plan.md)
section 1.2, API-18): Tenko DDI as the DNS server of a real Windows Server domain, with secure
dynamic updates (GSS-TSIG) from two domain controllers, a member server and a Windows 11
client. The container lab next to this directory proves the protocol against Samba; only real
Windows shows what Windows does (risks R120, R121 and R134). This lab is owner-run with the
lead: the owner runs each step, the lead reads the result with the owner and decides the next.

It is also the first run of the runbook end to end ([active-directory.md](../../../../docs/active-directory.md)
sections 4 to 6): the throwaway domain starts as an ordinary domain with the DNS Server role on
its first controller, and the steps move its zones to Tenko by a zone file import, as an
operator would. (Once the in-place flip of a secondary zone exists, the takeover plan replaces
the import by it; it does not exist yet, so this lab does not use it.)

Each step has what to run, what you should see, and what to keep. Every command block can be
pasted as it is into an elevated PowerShell (or a shell on the Tenko node, where marked). Write
each result into [RESULTS.md](RESULTS.md) and put each file named under **Keep** into
`results/` here; packet captures go to `captures/`. The lead commits them after reading them.

## The names, and why they are fixed

Build the throwaway domain with exactly these names and addresses. They are documentation
names (RFC 6761 `.test`, RFC 5737 `192.0.2.0/24`), so the captures, exports and logs of the
lab can be committed as they are, and nothing of a real domain ever reaches the repository.
Do not run any step against a real domain, and never commit a capture of one.

| What | Name | Address |
|---|---|---|
| The forest and its only domain | `corp.example.test`, NetBIOS `CORP`, realm `CORP.EXAMPLE.TEST` | |
| First domain controller, Windows Server 2022 or 2025 | `dc1.corp.example.test` | `192.0.2.5` |
| Second domain controller, never with the DNS Server role | `dc2.corp.example.test` | `192.0.2.6` |
| Member server with a static address | `srv1.corp.example.test` | `192.0.2.20` |
| Windows 11 client | `pc1.corp.example.test` | `192.0.2.30` (static, or a DHCP lease whose option 6 is `192.0.2.53`) |
| The Tenko node (Linux or Windows), roles `controller,dns` | `ns1.corp.example.test` | `192.0.2.53` |
| A static record created by an administrator | `printer1.corp.example.test` | `192.0.2.40` |
| The reverse zone | `2.0.192.in-addr.arpa` | |

One isolated virtual network, `192.0.2.0/24`, with no route to any other network except, if
you need it for updates, through a NAT of the hypervisor. The gateway is `192.0.2.1`. Every
machine's clock follows the first controller (Kerberos allows five minutes of skew): the
domain members do by default; give the Tenko node `dc1` as its NTP server. A controller that keeps
time from its own clock reports a root dispersion of about ten seconds, more than
systemd-timesyncd accepts by default: set `RootDistanceMaxSec=30` beside `NTP=192.0.2.5`.

## What you need

- Windows Server 2022 or 2025 installation media for two controllers and the member server,
  and Windows 11 Pro or Enterprise for the client (Home cannot join a domain).
- The Tenko node built from the commit under test (its version is the first line of
  RESULTS.md), set up with an administrator account, the `dns` module on, the profile
  **Standard** to begin with (step W9 moves it to Hardened). On the node, `tenko` on the
  PATH, a terminal with an administrator's session (`tenko login`), and `openssl`, `curl`
  and `python3` for the reader's enrollment of W0 (all three are in a stock Ubuntu Server).
- `pktmon` on the Windows machines (in the box); Wireshark on any machine where you read the
  captures (optional; the lead reads them too).
- A folder `C:\lab` on each Windows machine for what you keep.
- For the two machines that become plain domain members (`srv1`, `pc1`): a virtual CPU model
  that does not offer virtualization to the guest, unless the hypervisor is known to run a
  nested Windows hypervisor. Windows Server 2025 and Windows 11 turn Credential Guard on by
  themselves for a domain member, at the second start after it joins, and where the nested
  hypervisor cannot start the machine no longer boots. Without virtualization in the guest
  Windows logs that the feature is not supported and starts as usual; the lab measures
  nothing that depends on it. The controllers are not affected.

## W0. The Tenko node

On the node, check its version, its profile and its roles, and that the DNS role answers on
`192.0.2.53`:

```
tenko --version
tenko system diagnostics
dig @192.0.2.53 ns1.corp.example.test A
```

**Expect:** the version of the commit under test; the diagnostics name the profile
`standard`, the roles `controller,dns` and the module `dns`, and no health finding; `dig`
answers (REFUSED or NXDOMAIN is fine before W4: the server answers). **Keep:** the outputs in
`results/w0-node.txt`.

Then the lab's reader: a service account that reads the records, the owners, the audit and
the metrics for the later steps, and keeps reading under Hardened (W9), which removes every
service-account token that is not bound to a client certificate. It is enrolled as an
integration ([integrations.md](../../../../docs/integrations.md) sections 4 to 7). In the web
UI, **Settings, Access, Service accounts**: create `lab-reader` with the role `viewer`. Then
**Integration certificates, Enroll a host** for `lab-reader`: the code is shown once. On the
node, as root, save the script `tenko-enroll.sh` of section 5.1 of the documentation of the
commit under test, put the code in `/root/lab/secrets/enroll.code`, and enroll with the label
`ns1`:

```
install -d -m 700 /root/lab/secrets
TENKO_API=https://localhost:8443 TENKO_LABEL=ns1 TENKO_DIR=/root/lab/secrets sh tenko-enroll.sh
cd /root/lab/secrets && mv client.pem tenko_reader_client.pem && mv tenko-ca.pem tenko_reader_ca.pem
```

In the token dialog of `lab-reader`, create a token `lab-reader` for 30 days with the role
`viewer` and the scopes `metrics` and `audit:read`, bound to the certificate `ns1`; save it as
`/root/lab/secrets/tenko_reader_token`. It is read on the integration listener, port 8445,
with the certificate:

```
cd /root/lab/secrets
printf 'Authorization: Bearer %s\n' "$(cat tenko_reader_token)" >call.headers
curl -fsS --cacert tenko_reader_ca.pem --cert tenko_reader_client.pem -H @call.headers \
  https://localhost:8445/api/v1/dns/zones
rm call.headers
```

The installer leaves `[integrations] listen` unset, so the listener opens by itself on port
8445 of the API's addresses while a code waits or a certificate is valid; nothing is
configured for it. **Expect:** the token starts with `tnkb_`; the read answers the zones (none
before W4). The certificate lasts 30 days under Standard; Hardened's 7 days apply only at its
next renewal, which starts in the last third of its lifetime, so the lab needs none. Nothing
of this is kept: the key, the certificate and the token stay on the node.

## W1. The domain, as an operator has it before the takeover

On `dc1` (a fresh Windows Server, static address `192.0.2.5`, DNS client pointing at
itself), create the forest with the DNS Server role, as a domain is usually built:

```powershell
Rename-Computer -NewName dc1 -Restart
```

After the restart:

```powershell
Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools
Install-ADDSForest -DomainName corp.example.test -DomainNetbiosName CORP -InstallDns:$true `
  -SafeModeAdministratorPassword (Read-Host -AsSecureString 'Directory services restore password')
```

After the restart, sign in as `CORP\Administrator`. Create the reverse zone, turn aging on
for the three zones (the import of W4 reads the aging timestamps to tell dynamic records
from static ones), add one static record, and have the controller register again so that
its records carry a timestamp:

```powershell
Add-DnsServerPrimaryZone -NetworkId 192.0.2.0/24 -ReplicationScope Domain -DynamicUpdate Secure
foreach ($zone in 'corp.example.test', '_msdcs.corp.example.test', '2.0.192.in-addr.arpa') {
  Set-DnsServerZoneAging -Name $zone -Aging $true
}
Add-DnsServerResourceRecordA -ZoneName corp.example.test -Name printer1 -IPv4Address 192.0.2.40 -CreatePtr
ipconfig /registerdns
nltest /dsregdns
Start-Sleep -Seconds 60
```

Join `srv1` (static address `192.0.2.20`, DNS client `192.0.2.5`) to the domain now, so that
the takeover has a member server's dynamic records to carry over:

```powershell
# On srv1, as its local administrator.
Rename-Computer -NewName srv1 -Restart
# After the restart:
Add-Computer -DomainName corp.example.test -Credential CORP\Administrator -Restart
# After the restart, signed in as CORP\Administrator:
ipconfig /registerdns
```

**Expect:** `Resolve-DnsName srv1.corp.example.test -Server 192.0.2.5` answers `192.0.2.20`.

## W2. The starting state

On `dc1`:

```powershell
New-Item -ItemType Directory -Force C:\lab | Out-Null
Get-DnsServerZone | Format-Table ZoneName, ZoneType, IsDsIntegrated, ReplicationScope, DynamicUpdate -AutoSize |
  Out-File C:\lab\w2-zones.txt
foreach ($zone in 'corp.example.test', '_msdcs.corp.example.test', '2.0.192.in-addr.arpa') {
  Get-DnsServerResourceRecord -ZoneName $zone |
    Select-Object HostName, RecordType, Timestamp, TimeToLive, @{ n = 'Data'; e = { $_.RecordData | Out-String } } |
    Export-Csv -NoTypeInformation "C:\lab\w2-records-$zone.csv"
  dnscmd /ZoneExport $zone "$zone.dns"
  Copy-Item "$env:SystemRoot\System32\dns\$zone.dns" C:\lab\
}
Get-DnsServerDsSetting | Format-List TombstoneInterval, DirectoryPartitionAutoEnlistInterval | Out-File C:\lab\w2-ds.txt
Copy-Item "$env:SystemRoot\System32\config\netlogon.dns" C:\lab\w2-netlogon-dc1.dns
Select-String -Path C:\lab\*.dns -Pattern '\[AGE:' | Measure-Object | Select-Object Count
dcdiag /test:dns /v > C:\lab\w2-dcdiag-before.txt
```

**Expect:** the CSV files list the controller's records and `srv1` with a `Timestamp`, and
`printer1` without one (static); the export files hold lines with `[AGE:n]` (the count is
above zero). If no record has a timestamp, aging was not on when they registered: run
`ipconfig /registerdns` and `nltest /dsregdns` again, wait a minute and repeat this step.
**Keep:** everything in `C:\lab` (copy it to `results/w2/`). The export files are the first
real Windows zone files of the project; the tests of the import read them later.

**Answer in RESULTS.md (R121):** does a record registered while aging was off get a
timestamp at its next refresh once aging is on? What is `TombstoneInterval` (how long
Windows keeps a deleted name, and its owner, as a tombstone)?

## W3. Tenko's Kerberos account (the PowerShell block of WP13.3)

This is the run of the block of [active-directory.md](../../../../docs/active-directory.md)
section 4.1 that WP13.3 left to this lab. On a management host with the RSAT Active Directory
module, or on `dc1`, as `CORP\Administrator`:

1. Save the block from section 4.1 of the documentation **of the commit under test** as
   `C:\lab\New-TenkoAccount.ps1`, read it, and record its hash:

   ```powershell
   (Get-FileHash C:\lab\New-TenkoAccount.ps1 -Algorithm SHA256).Hash
   New-ADOrganizationalUnit -Name 'Service Accounts' -Path 'DC=corp,DC=example,DC=test'
   ```

2. Run it and type the values at its prompts (do not paste them): the account name
   `TENKO-DNS`, the organizational unit `OU=Service Accounts,DC=corp,DC=example,DC=test`, the
   SPN `DNS/ns1.corp.example.test`, then an empty line, and a one-time password twice.

   ```powershell
   powershell -NoProfile -File C:\lab\New-TenkoAccount.ps1
   ```

3. In Tenko: **DNS, Kerberos**, *Adopt a pre-staged account*: the realm
   `CORP.EXAMPLE.TEST`, the account `TENKO-DNS$`, the SPN `DNS/ns1.corp.example.test`, the KDCs
   `192.0.2.5`, and the one-time password. Or on the node:

   ```
   tenko dns kerberos adopt CORP.EXAMPLE.TEST 'TENKO-DNS$' --spn DNS/ns1.corp.example.test --kdc 192.0.2.5
   tenko dns kerberos status
   ```

4. The one-time password no longer works, on `dc1`:

   ```powershell
   Get-ADComputer TENKO-DNS -Properties msDS-KeyVersionNumber, msDS-SupportedEncryptionTypes, servicePrincipalName, PasswordLastSet |
     Format-List Name, msDS-KeyVersionNumber, msDS-SupportedEncryptionTypes, servicePrincipalName, PasswordLastSet
   ```

**Expect:** the block prints the realm, the account name, the SPN and encryption types `24`;
the adopt answers with the account, version `N+1` where `N` was the version the block set,
and no finding; `tenko dns kerberos status` shows the same version as
`msDS-KeyVersionNumber`; `PasswordLastSet` is the minute of the adopt. **Keep:** the hash,
the block's output, the status, in `results/w3-account.txt` (no password anywhere).

If the block refuses a value or stops with an error, write down the message: the block is
static and versioned, so a fix goes into the documentation and the lab runs it again.

## W4. The zones on Tenko, by import

The runbook's steps 2 to 4. On the node, copy the three export files of W2 to the node
(any way you like) and import each into a primary zone in the Windows dialect, first as a dry
run:

```
tenko dns zone create corp.example.test --kind primary --ns ns1.corp.example.test \
  --mname ns1.corp.example.test --rname hostmaster.corp.example.test --serial date_counter
tenko dns zone create _msdcs.corp.example.test --kind primary --ns ns1.corp.example.test \
  --mname ns1.corp.example.test --rname hostmaster.corp.example.test --serial date_counter
tenko dns zone create 2.0.192.in-addr.arpa --kind primary --ns ns1.corp.example.test \
  --mname ns1.corp.example.test --rname hostmaster.corp.example.test --serial date_counter
for zone in corp.example.test _msdcs.corp.example.test 2.0.192.in-addr.arpa; do
  tenko dns import "$zone" "$zone.dns" --windows --dry-run
done
```

**Expect** for each zone: the records per type, the list under `would become claimable by
their hosts (origin ad)`, one line per RRset with the computer account that may claim it, then
`approve exactly these with: --approve-claimable <digest>`, then the list under `kept static`
with the reason of each name, and as losses at most the SOA (kept as the zone's values) and
WINS records if any. In the domain zone the claimable names are the dynamic A records of the
members and the servers (`pc1`, `srv1` and the like); in the reverse zone, their PTR records;
in `_msdcs` the locator names are held back as `reserved`, and a name that is a name server of
the zone (`ns1`, or a controller's host name that is an NS host of the zone) is held back as
`name_server`: it comes in static, and a controller is privileged and still changes it. Read
each list and check that every name in it is a computer you expect, and that every name you
do not want claimed is in the held-back list (narrow the set with `--claimable-under`,
`--claimable-within` or `--claimable-except` and run the dry run again if not). Then import
for real, approving the list you read, and give the domain zone the name server's address and
the delegation of `_msdcs` to Tenko. The loop takes each zone's digest from its own dry run;
that is only safe after you have read the lists above:

```
for zone in corp.example.test _msdcs.corp.example.test 2.0.192.in-addr.arpa; do
  digest=$(tenko dns import "$zone" "$zone.dns" --windows --dry-run --json | jq -r .claimable_digest)
  tenko dns import "$zone" "$zone.dns" --windows --approve-claimable "$digest"
done
tenko dns record replace corp.example.test ns1 A 192.0.2.53
tenko dns record replace corp.example.test _msdcs NS ns1.corp.example.test.
tenko dns record replace corp.example.test @ NS ns1.corp.example.test.
tenko dns record replace _msdcs.corp.example.test @ NS ns1.corp.example.test.
tenko dns record replace 2.0.192.in-addr.arpa @ NS ns1.corp.example.test.
tenko dns record list corp.example.test --origin ad
tenko dns record list corp.example.test --origin manual
```

The import takes the file's SOA values, which name `dc1`; set `mname` back to the node on each
zone (a Windows client sends its update to the server the SOA names):

```
for zone in corp.example.test _msdcs.corp.example.test 2.0.192.in-addr.arpa; do
  tenko dns zone update "$zone" --mname ns1.corp.example.test --rname hostmaster.corp.example.test
done
```

Then the secure-only policy (runbook step 4): the SIDs come from `dc1`:

```powershell
(Get-ADDomain).DomainSID.Value
(Get-ADGroup DnsAdmins).SID.Value
(Get-ADGroup DnsUpdateProxy).SID.Value
```

In each zone's **Settings, Dynamic updates**: an access list `ad-corp` with one Kerberos entry
for `CORP.EXAMPLE.TEST`, *Require a signature* on, and **Secure updates (Kerberos)** on: the
realm, ownership *Windows rules*, owner hold 14 days, the privileged groups `<domain SID>-512`,
`-516`, `-519` (the *Domain SID* button adds the three) and the DnsAdmins SID, and the
DnsUpdateProxy SID. The same through the API:

```
POST /api/v1/dns/acls
{"name": "ad-corp", "entries": [{"kind": "kerberos", "realm": "CORP.EXAMPLE.TEST"}]}

PATCH /api/v1/dns/zones/{id}
{"update": {"allowed": ["<the list's id>"], "require_tsig": true, "may_replace_ipam": false,
  "kerberos": {"realms": ["CORP.EXAMPLE.TEST"], "ownership": "windows", "owner_hold_days": 14,
    "privileged": ["<domain SID>-512", "<domain SID>-516", "<domain SID>-519", "<DnsAdmins SID>"],
    "update_proxy": "<DnsUpdateProxy SID>"}}}
```

**Expect:** `record list --origin ad` shows exactly the names of the lists you approved
(`srv1` and the other members' and servers' records); `--origin manual` shows `printer1`, the
zone's apex records and the names held back with their reasons (the controller's host name when
it is an NS host of the zone, `wpad` and `isatap` if the zone has them). The zone's **Owners**
tab is empty: nothing is owned until a secure update claims it. **Keep:** the dry-run reports
and the two record lists in `results/w4-import.txt`, a screenshot of the update settings in
`results/w4-settings.png`.

## W5. The first controller registers with GSS-TSIG (the early probe of R120)

The first secure update a Windows controller sends to Tenko. On `dc1`, point the DNS client
at Tenko only, capture, and register:

```powershell
$adapter = (Get-NetIPAddress -IPAddress 192.0.2.5).InterfaceAlias
# Both address families: the promotion left ::1 as the IPv6 server, and a controller that
# still asks itself sends its updates to itself.
Set-DnsClientServerAddress -InterfaceAlias $adapter -ResetServerAddresses
Set-DnsClientServerAddress -InterfaceAlias $adapter -ServerAddresses 192.0.2.53
Clear-DnsClientCache
(Resolve-DnsName corp.example.test -Type SOA -DnsOnly).PrimaryServer   # must be ns1.corp.example.test
pktmon filter remove
pktmon filter add -p 53
pktmon filter add -p 88
pktmon start --capture --pkt-size 0 -f C:\lab\w5-dc1.etl
ipconfig /registerdns
nltest /dsregdns
Restart-Service Netlogon
Start-Sleep -Seconds 120
pktmon stop
pktmon etl2pcap C:\lab\w5-dc1.etl -o C:\lab\w5-dc1.pcapng
nltest /dsquerydns
nltest /dsgetdc:corp.example.test /force
Get-WinEvent -LogName System -MaxEvents 200 |
  Where-Object { $_.ProviderName -in 'NETLOGON', 'Microsoft-Windows-DNS-Client' } |
  Format-List TimeCreated, Id, Message | Out-File C:\lab\w5-events.txt
```

Then check every record of the controller's `Netlogon.dns` against Tenko (this block reads
the file and asks Tenko for each record; it changes nothing):

```powershell
$server = '192.0.2.53'
$missing = @()
foreach ($line in Get-Content "$env:SystemRoot\System32\config\netlogon.dns") {
  $fields = $line -split '\s+'
  if ($fields.Count -lt 5 -or $fields[2] -ne 'IN') { continue }
  $name, $type = $fields[0].TrimEnd('.'), $fields[3]
  $want = ($fields[4..($fields.Count - 1)] -join ' ').TrimEnd('.')
  $got = Resolve-DnsName -Name $name -Type $type -Server $server -DnsOnly -NoHostsFile -ErrorAction SilentlyContinue |
    Where-Object { $_.Section -eq 'Answer' }
  $text = @(foreach ($record in $got) {
      switch ([string]$record.Type) {
        'SRV' { "$($record.Priority) $($record.Weight) $($record.Port) $($record.NameTarget)" }
        'A' { $record.IPAddress }
        'AAAA' { $record.IPAddress }
        'CNAME' { $record.NameHost }
        default { $record.ToString() }
      } })
  if (-not ($text | Where-Object { $_.TrimEnd('.') -eq $want })) { $missing += "$name $type $want" }
}
"records not in Tenko: $($missing.Count)"
$missing
```

In Tenko's **Audit log**, filter the actions `dns.update.apply`, `dns.update.refuse` and
`dns.gss.refuse` (or `GET /api/v1/audit?action=dns.update.apply&limit=50`, and the same for
the other two), and read the update counters on the node:

```
curl -s http://127.0.0.1:9100/metrics | grep -E 'tenko_dns_(tkey|updates)_total'
```

(The metrics address is the node's `[metrics] listen`; use yours.)

**Expect:** `records not in Tenko: 0`; `nltest /dsquerydns` reports success for every record;
no NETLOGON event 5774 or 5781 after the restart; `dns.update.apply` records with the
principal `DC1$@CORP.EXAMPLE.TEST`, its SID and the decision `privileged`; no refusal of a
signed update. Windows first sends each update unsigned, and Tenko refuses that one: a
`dns.update.refuse` record whose `key` is `none` is expected (the audit holds at most one
refusal a minute per client, however many the capture shows). The
zone's **Owners** tab lists `dc1.corp.example.test` owned by `DC1$` (`created`), and no
locator name. **Keep:** the capture `captures/w5-dc1.pcapng`, the events, the nltest outputs
and the audit lines in `results/w5/`.

**Answer in RESULTS.md (R120)**, from the capture and the node's counters:

| Question | Where it shows |
|---|---|
| Does Windows send TKEY over TCP only, and its updates over UDP or TCP? | The capture's transports |
| Which mechanisms does it offer in SPNEGO, and does the negotiation take one TKEY leg? | The TKEY query's key data; `tenko_dns_tkey_total{outcome="continue"}` |
| Does it accept the signed TKEY answer and sign its update on the same context? | An update follows the TKEY answer without a new TKEY |
| Does it reuse a context for several updates, and for how long? | Several updates under one key name |
| Is any update refused, and why? | `dns.update.refuse` and its reason |

## W6. The DNS Server role leaves the first controller

The runbook's step 9, once W5 passes: the domain no longer needs the role.

```powershell
Uninstall-WindowsFeature -Name DNS -Restart
```

After the restart:

```powershell
Get-Service DNS -ErrorAction SilentlyContinue
nltest /dsregdns
nltest /dsquerydns
dcdiag /test:dns /v > C:\lab\w6-dcdiag.txt
```

**Expect:** no DNS service; the registration and its check succeed against Tenko.
`dcdiag /test:dns`: the registration and delegation tests pass; the tests that ask the
Windows DNS Server service itself (its configuration, its forwarders) cannot pass without the
role; write down which fail and compare with `w2-dcdiag-before.txt`. **Keep:**
`results/w6-dcdiag.txt`.

## W7. A second controller, without the DNS Server role

`dc2` (static address `192.0.2.6`, DNS client `192.0.2.53` only) is promoted without the role:

```powershell
Rename-Computer -NewName dc2 -Restart
# After the restart:
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSDomainController -DomainName corp.example.test -InstallDns:$false `
  -Credential (Get-Credential CORP\Administrator) `
  -SafeModeAdministratorPassword (Read-Host -AsSecureString 'Directory services restore password')
```

After the restart, sign in as `CORP\Administrator` on `dc2` and run the capture and the
`Netlogon.dns` check of W5 with `dc2` in the file names (`C:\lab\w7-dc2.etl`).

**Expect:** the promotion succeeds through Tenko (it finds `dc1` by its SRV records);
`records not in Tenko: 0` for `dc2`; the audit has `DC2$@CORP.EXAMPLE.TEST`, decision
`privileged`; `dc2.corp.example.test` owned by `DC2$`. `nltest /dsgetdc:corp.example.test
/force` on `srv1` finds either controller. `repadmin /replsummary` on `dc1` shows no error
once the controllers have replicated again: the first attempts right after the promotion
fail (errors 8524 and 1908) while the records of `dc2` are not yet registered, and Windows
tries again within a quarter of an hour. To have it at once, run `repadmin /kcc` for both
controllers and `repadmin /syncall /Ade` and `repadmin /syncall /AdeP` on `dc1` first.
**Keep:** `captures/w7-dc2.pcapng`, the outputs in `results/w7/`.

## W8. The hourly registration

Netlogon registers its records again every hour. Leave the lab running for at least 70
minutes with a capture on `dc1`, then look:

```powershell
pktmon filter remove
pktmon filter add -p 53
pktmon start --capture --pkt-size 0 -f C:\lab\w8-dc1.etl
Start-Sleep -Seconds 4200
pktmon stop
pktmon etl2pcap C:\lab\w8-dc1.etl -o C:\lab\w8-dc1.pcapng
```

On the node, the zones' serials (`tenko dns zone list`, before and after the hour), and in
the **Audit log** the `dns.update.apply` records of the last 75 minutes.

**Expect:** within the hour, each controller sends its updates again (in the capture: TKEY
when its context is gone, then the updates), every update is answered NOERROR, and an update
that re-sends the same records writes nothing: the serials of the zones do not move for a
pure refresh, and the audit holds no `dns.update.apply` for it. **Keep:**
`captures/w8-dc1.pcapng` (it may be large: keep the first ten minutes after the refresh if
so), `results/w8.txt`.

## W9. Secure only, by group policy, and the Hardened profile

On `dc1`, a group policy object linked to the domain that sets the DNS client's update
security level to *Only secure* (`UpdateSecurityLevel` = 256):

```powershell
New-GPO -Name 'Lab DNS secure only' | New-GPLink -Target 'DC=corp,DC=example,DC=test'
Set-GPRegistryValue -Name 'Lab DNS secure only' -Key 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient' `
  -ValueName UpdateSecurityLevel -Type DWord -Value 256
Invoke-GPUpdate -Computer dc1 -Force
Invoke-GPUpdate -Computer dc2 -Force
Invoke-GPUpdate -Computer srv1 -Force
```

On the node, the profile moves to **Hardened** (Settings, Security profile; read what it
changes first). Among what it changes: service-account tokens must be bound to a client
certificate (TGL-47), and the switch removes every unbound one at once, each audited as
`auth.token.revoke` ([integrations.md](../../../../docs/integrations.md) section 9). The
profile dialog first shows how many tokens of which accounts it removes, from a dry run of the
same change, which the API answers too (with an interactive session of an administrator):

```
PATCH /api/v1/settings/security?dry_run=true
{"profile": "hardened"}
```

Here `unbound_tokens_removed` names no token of `lab-reader`, whose token is bound (W0).
After the switch the reader still reads on port 8445 with its certificate (the `curl` of W0),
and an unbound service-account token, if one was left, answers 401 `auth.unauthenticated`.
Then on each controller and on `srv1`:

```powershell
gpresult /r /scope computer | Select-String 'Lab DNS secure only'
ipconfig /registerdns
nltest /dsregdns
nltest /dsquerydns
```

**Expect:** the dry run and the switch name the same tokens, none of `lab-reader`; the reader
still reads; the policy is applied; every registration succeeds, as GSS-TSIG is what they use
already; under Hardened the zones' ownership is on whatever the zone says, and an unsigned
update is refused. **Keep:** `results/w9.txt`.

**Answer in RESULTS.md:** what happens to service-account tokens at the switch to Hardened.

## W10. A Windows 11 client joins the domain through Tenko

`pc1` (Windows 11, address `192.0.2.30`, DNS server `192.0.2.53` only). Capture its join and
its first registration:

```powershell
Rename-Computer -NewName pc1 -Restart
# After the restart, in an elevated PowerShell:
New-Item -ItemType Directory -Force C:\lab | Out-Null
pktmon filter remove
pktmon filter add -p 53
pktmon filter add -p 88
pktmon start --capture --pkt-size 0 -f C:\lab\w10-pc1.etl
Add-Computer -DomainName corp.example.test -Credential CORP\Administrator
```

Do not restart from the prompt yet; restart from the Start menu, sign in as
`CORP\Administrator`, wait two minutes, then:

```powershell
pktmon stop
pktmon etl2pcap C:\lab\w10-pc1.etl -o C:\lab\w10-pc1.pcapng
ipconfig /all
nltest /dsgetdc:corp.example.test /force
Resolve-DnsName pc1.corp.example.test -Server 192.0.2.53
Resolve-DnsName 192.0.2.30 -Server 192.0.2.53
```

(The capture stops at the restart; `pktmon start` again right after the sign-in if the first
registration is to be in it, with `-f C:\lab\w10-pc1-after.etl`.)

**Expect:** the join finds a controller through Tenko and succeeds; after the restart `pc1`
registers its A record (and its PTR record when no DHCP server registers it) with GSS-TSIG as
`PC1$`; both answer; the **Owners** tab lists `pc1.corp.example.test` and
`30.2.0.192.in-addr.arpa` owned by `PC1$`. **Keep:** `captures/w10-pc1*.pcapng`, the outputs
in `results/w10.txt`.

## W11. The member server registers and refreshes its records

`srv1` carried its records over from Windows in W4 (origin `ad`, claimable by `SRV1$`, since
its name was in the list you approved there). Point
its DNS client at Tenko and register:

```powershell
$adapter = (Get-NetIPAddress -IPAddress 192.0.2.20).InterfaceAlias
Set-DnsClientServerAddress -InterfaceAlias $adapter -ServerAddresses 192.0.2.53
ipconfig /registerdns
Start-Sleep -Seconds 30
ipconfig /registerdns
```

On the node, and the last `dns.update.apply` records in the **Audit log**:

```
tenko dns record list corp.example.test --name srv1
tenko dns record list 2.0.192.in-addr.arpa --name 20
```

**Expect:** the first registration claims the imported names: `srv1.corp.example.test` and
`20.2.0.192.in-addr.arpa` are owned by `SRV1$`, `claimed` (the Owners tab); the second is a
refresh: NOERROR, nothing written, the owner unchanged. **Keep:** `results/w11.txt`.

## W12. Another computer cannot overwrite them

`pc1` takes `srv1`'s address while `srv1` is off, and tries to register:

```powershell
# On srv1:
Stop-Computer
# On pc1, elevated:
$adapter = (Get-NetIPAddress -IPAddress 192.0.2.30).InterfaceAlias
New-NetIPAddress -InterfaceAlias $adapter -IPAddress 192.0.2.20 -PrefixLength 24
ipconfig /registerdns
Start-Sleep -Seconds 30
Get-WinEvent -LogName System -MaxEvents 50 |
  Where-Object { $_.ProviderName -eq 'Microsoft-Windows-DNS-Client' } |
  Format-List TimeCreated, Id, Message
Remove-NetIPAddress -IPAddress 192.0.2.20 -Confirm:$false
```

On the node, and the last `dns.update.refuse` records in the **Audit log**:

```
tenko dns record list 2.0.192.in-addr.arpa --name 20
```

**Expect:** `pc1` adds `192.0.2.20` to its own name, which it owns; its update of the PTR name
`20.2.0.192.in-addr.arpa`, owned by `SRV1$`, is refused (`dns.update.refuse`, the owner named
in the reason), and the PTR record still points at `srv1`; the DNS client logs a
registration failure (event 8012 for the refused PTR record; 8018 or 8020 for a host record).
Start `srv1` again afterwards. **Keep:**
`results/w12.txt`.

## W13. A restart of the Tenko node mid-day

Contexts live in memory: a restart drops them. With every machine registered, restart the
Tenko service on the node, then capture on `pc1` and `dc1` while they register:

```
sudo systemctl restart tenko          # Linux
Restart-Service Tenko                 # a Windows node, elevated
```

```powershell
pktmon filter remove
pktmon filter add -p 53
pktmon start --capture --pkt-size 0 -f C:\lab\w13.etl
ipconfig /registerdns
nltest /dsregdns     # on the controllers only
Start-Sleep -Seconds 60
pktmon stop
pktmon etl2pcap C:\lab\w13.etl -o C:\lab\w13-<machine>.pcapng
```

**Expect:** an update on a context from before the restart is answered REFUSED with BADKEY and
the request's own MAC; the machine negotiates again with TKEY, and the update succeeds; nothing is
refused for ownership (the owners are in the store, not in the contexts). **Keep:**
`captures/w13-dc1.pcapng`, `captures/w13-pc1.pcapng`, `results/w13.txt`.

## W14. The health of the domain

On `dc1` and `dc2`:

```powershell
dcdiag /test:dns /v > C:\lab\w14-dcdiag.txt
dcdiag > C:\lab\w14-dcdiag-all.txt
repadmin /replsummary > C:\lab\w14-repl.txt
```

**Expect:** `dcdiag /test:dns` passes its registration and delegation tests; any failure of a
test that needs the DNS Server role on a controller is listed by name in RESULTS.md as known.
The default tests and the replication summary show no error, two tests apart: `SystemLog`
and `DFSREvent` read the event logs of the last day and fail on what every start of a
controller leaves there, and on the error of dcdiag's own call to a name server that is not
Windows. List what they flag in RESULTS.md, and read the state of SYSVOL instead:

```powershell
(Get-CimInstance -Namespace root\microsoftdfs -ClassName DfsrReplicatedFolderInfo -Filter "ReplicatedFolderName='SYSVOL Share'").State   # 4 is normal
```

The scripted entry first waits, for at most 30 minutes, until `repadmin /showrepl /csv` shows
no failure for any inbound partner, and keeps how long that took in `repl-wait.txt`. A
controller that starts before its partner fails its first replication attempt and retries by
itself at the next replication pass, within 15 minutes; `dcdiag` and `repadmin /replsummary` show the
failed attempt until then. The step does not trigger replication, so a domain that does not
heal by itself still fails.

**Keep:** the three files of each controller in `results/w14/`, and for the scripted entry
`w14-sysvol.txt` and `repl-wait.txt`.

## W15. Optional extensions

- **A child domain** (R134): a child domain `child.corp.example.test` with its own controller
  and its own zone on Tenko (its realm in the zone's Kerberos settings). Not part of the exit;
  record what you see.
- **DNS name scavenging**: Tenko does not scavenge yet (DNS-29); nothing to run.
- **A Windows DHCP server registering for its clients**: not part of this lab; the runbook
  says to give it a dedicated user account for its DNS credentials.

## Afterwards

Copy `C:\lab` of each machine into `results/` (one folder per machine) and the `.pcapng`
files into `captures/`, fill in RESULTS.md, and hand both to the lead. The lab domain is
thrown away afterwards; its keys never leave it, and its captures hold nothing that opens
anything else.

## Running the steps unattended

The directory [steps/](steps/) holds the steps above as scripts, for a job that runs the lab
without a person at a console. The runbook above stays the reference: the scripts run the
same commands, and each script's header names the step it runs, what it expects, what it
leaves, what it keeps, what it checks, and where it departs from the commands above and why.

**The job.** Something outside this repository that can run one script inside one lab machine
through the hypervisor's guest agent (as SYSTEM on the Windows machines, as root on `ns1`),
restart a machine, take and restore a snapshot, run a readiness check, and fetch files from
a machine afterwards. It takes the scripts from its checkout of this repository at one
commit, the commit under test. It reads [steps/steps.json](steps/steps.json) and runs its
entries one at a time, in the order of the file. It snapshots every machine at the baseline
and before each entry marked `one_way`, with all the lab's machines shut down cleanly for the
snapshot: a snapshot of a running Windows machine can report success and still fail when it
is restored. So a script need not undo anything, but it must be safe to run again on a
machine restored to a snapshot before it. A failed entry stops the run, its step directory
is fetched, and every machine is left as it is; the run goes on from the latest snapshot at
or before that entry, running again the entries in between.

After the machines start again, for a snapshot or after a restore, an answering guest agent
is not yet a ready machine. For each machine the job runs the `ready_check` of the latest
entry before the point it continues from that targets that machine and has one, until it
passes: the directory service on a promoted controller, the secure channel on a joined
member, the API on `ns1`.

**The machines as the job hands them over.** The addresses of the names table; each
computer already has its name (`dc1`, `dc2`, `srv1`, `pc1`); every machine's DNS server is
`192.0.2.5`; no machine is promoted or joined; the Windows firewall at its defaults;
`ns1` a plain Ubuntu 24.04 server without Tenko, which the first entry installs from the
release media. There is no route out and no time source but the hypervisor's clock. A local
administrator account that belongs to the job is neither used nor depended on; the first
entry makes the built-in Administrator account of `dc1` (RID 500) the domain's
`CORP\Administrator` by enabling it with the lab's password before the promotion.

**The manifest.** A JSON array of entries in run order; every entry has exactly these keys:

| Key | What it holds |
|---|---|
| `id` | The entry's name, lower case, digits and hyphens: a two-digit sequence, the W step and what it does (`12-w05-dc1-register`). It sorts in run order and names the step directory. |
| `step` | The runbook's step, `W0` to `W14`. |
| `title` | One line of what the entry does. |
| `target` | `dc1`, `dc2`, `srv1`, `pc1` or `ns1`. It decides the account: SYSTEM on Windows, root on `ns1`. |
| `script` | The script, as a path in this repository. The job copies it to `C:\lab\run\<id>.ps1` or `/root/lab/run/<id>.sh` and runs it there (Windows: `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File`); the script takes its id from its own file name, so one script can serve several entries (W5 and W7 share the controller's registration; W9, W13 and W14 run one script on several machines). |
| `timeout_minutes` | The longest the script may run; after a restart, also the longest the job waits for the machine to be ready. |
| `restart` | `true`: the job restarts the machine after the script exits 0. Scripts never restart a machine themselves: they use the no-restart forms (`-NoRebootOnCompletion` on a promotion, no `-Restart` on a join or a role removal). A step that ends in a restart is split there, and the entry after it begins by checking the state it expects. |
| `ready_check` | After a restart: a short script under [steps/checks/](steps/checks/) that exits 0 when the machine is ready (the job first waits for its agent, then runs the check until it passes or the time is up); `null` without a restart. The checks are self-contained: they need no helper. |
| `secrets` | The secret files the entry needs, by name: `{"domain_admin_password": "C:\\lab\\secrets\\domain_admin_password"}`. |
| `needs_files` | What the job copies in before the script, each `{"from", "to"}` with `to` an absolute path on the machine. `from` is `media:<name>` for the release media of the run (`media:linux-binary`, the release's single Linux binary `tenko-<version>-linux-x86_64`, whose version is the run's tag without the `v`; `media:install.sh`; `media:SHA256SUMS`), `<machine>:<path>` for a file an earlier entry left on another machine, or else a path in this repository at the commit under test. Every entry lists the shared helper of its language here. |
| `one_way` | `true` where only the snapshot before the entry goes back: a promotion, a join, the removal of a role, the Kerberos adoption (the account's password changes) and the Hardened profile. |
| `manual` | Always `false`: no entry needs a person (below). |
| `manual_reason` | Always `null`. |

**The shared helpers.** [steps/lab-common.ps1](steps/lab-common.ps1) and
[steps/lab-common.sh](steps/lab-common.sh), copied to `C:\lab\run\` and `/root/lab/run/`.
They give every step strict error handling, its step directory, the log, the verdict, the
reading of secret files and a clear failure; each script stops with a FAIL line when its
helper is missing. The last line a script prints is its verdict, `PASS <id>: ...` or
`FAIL <id>: <reason>`.

**The step directory.** `C:\lab\<id>\` or `/root/lab/<id>/` holds what the runbook keeps for
the step and nothing secret; the job fetches all of it after the entry, passed or failed. It
always has `step.log` (everything the script printed) and `verdict.txt`; after a failure also
`failure.txt` on Windows (the error with its stack, and the warnings and errors of the System
and Application logs since the step began) or `journal-tenko.txt` on `ns1`. A part that runs
as `CORP\Administrator` (below) adds `step-admin.log` and `verdict-admin.txt`. Inputs that
the job copies in go to `C:\lab\in\` and `/root/lab/in/`, outside every step directory.
SYSTEM and `CORP\Administrator` run what is in `C:\lab\run`, so every Windows step first sets
`C:\lab` and `C:\lab\run` to SYSTEM and Administrators only (inheritance removed), reads the
rights back and refuses to run when anyone else has access.
When the files are filed, the step directory of an entry goes to `results/<W step>/<id>/`
(for example `results/w5/12-w05-dc1-register/`), except the captures:

| Entry | File in its step directory | Filed as |
|---|---|---|
| `12-w05-dc1-register` | `dc1.pcapng` | `captures/w5-dc1.pcapng` |
| `19-w07-dc2-register` | `dc2.pcapng` | `captures/w7-dc2.pcapng` |
| `24-w08-dc1-hour` | `dc1.pcapng` | `captures/w8-dc1.pcapng` |
| `31-w10-pc1-join` | `join.pcapng` | `captures/w10-pc1.pcapng` |
| `32-w10-pc1-register` | `after.pcapng` | `captures/w10-pc1-after.pcapng` |
| `39-w13-dc1-renegotiate` | `dc1.pcapng` | `captures/w13-dc1.pcapng` |
| `40-w13-pc1-renegotiate` | `pc1.pcapng` | `captures/w13-pc1.pcapng` |

The runs by hand of 2026-12-28 and 2026-12-30 recorded on `ns1` with tcpdump, so their files are
`.pcap` ([RESULTS.md](RESULTS.md), "The recordings"):

| Filed as | What it is |
|---|---|
| `captures/w9-dc2-cut.pcap` | W9 on `dc2`: a cut, the first TKEY exchange and five signed updates |
| `captures/w10-pc1.pcap` | W10, the join and the first registrations in one file; the client is `pc9`, `192.0.2.130` |
| `captures/w13-pc1.pcap` | W13 on `pc1`, here `192.0.2.130` |
| `captures/w13-srv1.pcap` | W13 on `srv1` |

**Secrets.** The job writes each secret as one file, the value and a newline, before the
entry starts: `C:\lab\secrets\<name>` on Windows (the directory readable by SYSTEM and
Administrators only), `/root/lab/secrets/<name>` on `ns1` (mode 600). The names are the same
on every machine: `domain_admin_password` (`CORP\Administrator`), `dsrm_password` (the
directory services restore password of both controllers), `tenko_admin_password` (Tenko's
`admin`) and `kerberos_onetime_password` (the one-time password of W3, on `dc1` and `ns1`). A
script checks that the files it needs are there and refuses to start without them; a secret
reaches a cmdlet as a SecureString or a credential object, or a program through a pipe or
its standard input, never as an argument or an environment variable. W0 writes more on
`ns1`, in the same directory: `tenko_admin_totp` and `tenko_admin_recovery_codes` (the
administrator's second factor), and the reader's `tenko_reader_client.pem` (its key and
certificate), `tenko_reader_ca.pem` (the root of the integration listener) and
`tenko_reader_token` (below); root's API token goes to
`/root/lab/secrets/tenko-credentials.json`. W9 writes `tenko_unbound_token`, the throwaway
token its check removes. These are made on the node and never leave it, so the manifest does
not list them: its `secrets` are what the job writes.

**Who acts.** Most Windows steps run as SYSTEM: the promotions and the joins take a
credential object built from the secret file, and the registrations, captures and checks
need nothing more. What must act as `CORP\Administrator` (the AD, DNS Server and group policy
cmdlets, which take no credential, the block of section 4.1, and `dcdiag` and `repadmin`)
runs the same script again through a one-shot scheduled task registered for
`CORP\Administrator` with the password from its file, and removed when it ends: from SYSTEM,
`Start-Process -Credential` does not work, and a remote session on the controller itself
cannot reach the directory on the user's behalf. On `ns1`, root does not run the installed
command line, which the service account can write (ADR 0023): it runs its own verified copy
of the release binary, `/root/lab/media/tenko`, against `https://localhost:8443` with its
copy of the node's CA root.

**Signing in to Tenko without a person.** Standard requires a second factor for
administrators (TGL-02), and the routes the later steps need refuse a session without one.
W0 enrolls TOTP for `admin` through the API, as a person does in the web UI, keeps the seed
in the secret file and computes each code from it (RFC 6238, the parameters the node states
at enrollment). The Kerberos adoption (W3), the audit export and the profile (W9) need an
interactive session, which the scripts open with the password and a TOTP code; the other
writes use the API token of `tenko login`. The Hardened profile of W9 then requires a
passkey of an administrator (TGL-03), which no script has, so from W9 on no script acts as
`admin`; and it removes every service-account token that is not bound to a client
certificate (TGL-47). The reads of every step (records, owners, the audit, the metrics) are
therefore those of an integration: a service account `lab-reader` with the `viewer` role,
which W0 enrolls as the runbook's W0 does (an enrollment code from the administrator's session,
the key and the request made with `openssl`, the proof with `python3`), and a token bound to
its certificate with the scopes `metrics` and `audit:read`, sent with the certificate to the
integration listener `https://localhost:8445`. The command line cannot present a client
certificate, so the scripts read through the API where the runbook shows a `tenko` command,
and keep the same content (the zones as `tenko dns zone list` shows them, JSON for the
others). The restart of W13 needs no sign-in. W9 also adds an audit export file sink before
the switch, because Hardened refuses to start without one (TGL-21), and checks the rule of
TGL-47 with a throwaway unbound token: the dry run names it and nothing of `lab-reader`, the
switch removes it with its `auth.token.revoke` record, and it then answers 401. Nothing of
the product's sign-in rules is relaxed for the lab.

**The order.** The entries follow the runbook with one exception: W11 (`srv1` points its DNS
client at Tenko and claims its names) runs right after W5, before W6. Until W11, `srv1` asks
`192.0.2.5` for names, and from W6 on that server no longer serves DNS, so W7 (`nltest
/dsgetdc` on `srv1`) and W9 (group policy on `srv1`) could not find a controller. The claim
of W11 is the same, under Standard instead of Hardened.

**Time.** The hourly registration of W8 is waited for as the runbook does it: a capture of
4,200 seconds on `dc1` between two `ns1` entries that compare the zones' serials and read
the audit (the entry's limit is 90 minutes). The other waits are the runbook's (60 or 120
seconds after a registration) or bounded polls of a stated length. Every step on a machine
other than `dc1` first compares its clock with `dc1`'s (`w32tm /stripchart`, which needs no
account) and stops when they are more than two minutes apart; on `ns1` the Kerberos steps
first require systemd-timesyncd to be synchronized to `dc1`, which W0 configures and W1 makes
a reliable time source (`w32tm /config /reliable:yes`).

**What still needs a person.** No entry: the job runs them all. What a person still does is
what the runbook asks to read rather than check: the captures and the questions of
[RESULTS.md](RESULTS.md) (R120, R121, the dcdiag tests that need the DNS Server role), and the
filling of RESULTS.md from the step directories. Where the runbook says what you should see
and a machine can tell, the script checks it and fails otherwise. W15 has no entry: its child
domain needs a third controller and a person's reading, and its other two points run nothing.
