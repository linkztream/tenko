# Active Directory: taking over DNS and DHCP from the domain controllers

This page is the runbook for moving the DNS zones of an Active Directory domain and the DHCP service off the domain controllers and onto Tenko DDI. It is for an operator who runs a small domain with the DNS Server and DHCP Server roles on the controllers, wants those roles gone from them, and keeps the directory itself where it is. It covers what Active Directory needs from DNS, the `_msdcs` zone, how the controllers and the members register their records with secure dynamic updates (GSS-TSIG) and who owns each name, the steps in order with a check and a way back for each, and the rollback for each phase. Tenko is not joined to the domain and holds no directory data (CON-11); the controllers stay controllers.

The migration pipeline of [MIGRATION.md](MIGRATION.md) (`tenko migrate plan`, `apply` and `verify` over the Windows adapter, MIG-06, MIG-08, MIG-17) ships later in Phase 4. This runbook uses what ships today: the zones exported by the Windows DNS Server and imported in Tenko's Windows dialect, which keeps the difference between the records clients registered and the ones an administrator made; secure dynamic updates with GSS-TSIG from the controllers and the members, signed with Kerberos (DNS-28, DNS-30), through a computer account whose keys Tenko holds; and scopes entered by hand from the Windows export for DHCP. Section 4 says what the secure footing is and when the older footing of unsigned updates from the controllers' addresses still fits. Where the Phase 4 adapter will replace a manual step, the step says so. The commands are for Windows Server 2016 or later on the controllers.

Related: [dns.md](dns.md) (section 6 access lists, section 10.13 the transfer from Windows DNS, section 13 dynamic updates), [dnssec.md](dnssec.md), [dhcp.md](dhcp.md) (section 13 DDNS, section 17 the home cut-over), [SECURITY-PROFILES.md](SECURITY-PROFILES.md) (TGL-09, TGL-29), [dns-resolver.md](dns-resolver.md) (forwarding rules and the recursion access list), [MIGRATION.md](MIGRATION.md).

Contents:

1. [The goal and the end state](#1-the-goal-and-the-end-state)
2. [What Active Directory needs from DNS](#2-what-active-directory-needs-from-dns)
3. [The `_msdcs` zone](#3-the-_msdcs-zone)
4. [Secure dynamic updates and the profiles](#4-secure-dynamic-updates-and-the-profiles)
   - [4.1 The Kerberos account of secure updates: pre-staging it](#41-the-kerberos-account-of-secure-updates-pre-staging-it)
   - [4.2 Variant: unsigned updates from the controllers' addresses](#42-variant-unsigned-updates-from-the-controllers-addresses)
   - [4.3 Variant: static registration](#43-variant-static-registration)
5. [Prerequisites](#5-prerequisites)
6. [The DNS steps](#6-the-dns-steps)
7. [The DHCP steps](#7-the-dhcp-steps)
8. [Rollback by phase](#8-rollback-by-phase)
9. [The two verified answers](#9-the-two-verified-answers)
10. [Sources](#10-sources)

Every name and address below is a placeholder. Put in your own:

| Placeholder | Stands for |
|---|---|
| `corp.example.test` | The AD DNS domain, which is also the forest root (a single-domain forest is assumed), and the name of the zone |
| `_msdcs.corp.example.test` | The forest-wide locator zone (section 3) |
| `dc1.corp.example.test`, `dc2.corp.example.test` | The domain controllers, at `192.0.2.5` and `192.0.2.6`; both run the DNS Server and DHCP Server roles today |
| `tenko1.corp.example.test` | The Tenko node with the `dns` and `dhcp` roles, at `192.0.2.53` (one host for both, so the relay target of section 17 of [dhcp.md](dhcp.md) is `192.0.2.53` here) |
| `2.0.192.in-addr.arpa` | The reverse zone of `192.0.2.0/24` (an AD-integrated zone today) |
| `Default-First-Site-Name` | The AD site name |
| `192.0.2.0/26`, `192.0.2.64/26`, `198.51.100.0/24`, `203.0.113.0/25` | The four networks, as in [dhcp.md](dhcp.md) section 17 |
| `192.0.2.1`, `192.0.2.65`, `198.51.100.1`, `203.0.113.1` | The gateway in each network |

## 1. The goal and the end state

The goal is that nothing in the domain depends on the DNS Server or DHCP Server role of a controller, and that the controllers still do what controllers do: authenticate, replicate and be found.

| Area | End state |
|---|---|
| Zones | Tenko is the primary of `corp.example.test`, of `_msdcs.corp.example.test` (when AD has it as its own zone, section 3) and of the reverse zones. The DNS Server role is removed from both controllers |
| Records of the controllers | The controllers' Netlogon service registers its SRV, CNAME and A records in Tenko by secure dynamic update (GSS-TSIG), as the controllers' computer accounts, which are privileged (section 4) |
| Records of the members | Every member, servers with a static address included, registers its own A and PTR records by secure dynamic update and owns them; another computer cannot change them |
| Clients | Every client and server, the controllers included, resolves through Tenko. Option 6 of every scope names Tenko. No forwarding rule sends the domain to a controller |
| DHCP | Tenko answers on all four networks. The Windows servers answer on none, then the role is removed. Name protection is on (`conflict = protect`) |
| DNSSEC | Off by default in Home; on per zone if you choose, with the DS at the parent (step 6) |
| Left behind | The AD-integrated zone objects in the directory partitions, unless you delete them in step 9 |

The directory partitions `DomainDnsZones` and `ForestDnsZones` remain, because Microsoft does not let a DNS server leave them (section 6, step 9).

Every profile can host an AD zone this way, Hardened included: the zones take secure updates only, and Hardened enforces that and the ownership rules on every zone with Kerberos settings (section 4). The scripted takeover keeps the controllers as secondaries of Tenko's zones until a second Tenko node exists; since Windows DNS cannot sign a transfer, under Hardened those transfers are a named exception for the run's controllers only, shown as the warning `dns.transfer.profile_exception` until you remove the access list the warning names (created as `takeover-<run>`) from the zones ([SECURITY-PROFILES.md](SECURITY-PROFILES.md), TGL-10). Each controller needs an address inside the transfer site, since Windows DNS cannot use XoT.

## 2. What Active Directory needs from DNS

Active Directory needs a DNS server that answers the locator records of its controllers and, preferably, accepts the controllers' dynamic updates of them. It does not need that server to run on a controller, to store its zones in the directory, or to be Microsoft DNS. Microsoft states the minimum as support for the SRV record type and, to save work, for dynamic update (RFC 2136); a server without dynamic update works when the records are added by hand from `Netlogon.dns`. The two Microsoft pages that say this are written for Windows 2000 and 2003 and are archived; the Netlogon behavior they describe is the one the current support articles in the Sources still describe.

The Netlogon service of each controller registers these records. `<site>` is `Default-First-Site-Name` here, `<guid>` is the domain GUID and `<dsa>` the GUID of the controller's directory service agent.

| Record | Type | Used for |
|---|---|---|
| `_ldap._tcp.corp.example.test`, `_ldap._tcp.<site>._sites.corp.example.test` | SRV | An LDAP server of the domain, and in a site |
| `_ldap._tcp.dc._msdcs.corp.example.test`, `_ldap._tcp.<site>._sites.dc._msdcs.corp.example.test` | SRV | A domain controller, and in a site (the DC locator) |
| `_ldap._tcp.pdc._msdcs.corp.example.test` | SRV | The PDC emulator (registered by that controller only) |
| `_ldap._tcp.gc._msdcs.corp.example.test`, `_ldap._tcp.<site>._sites.gc._msdcs.corp.example.test` | SRV | A global catalog server, and in a site |
| `_gc._tcp.corp.example.test`, `_gc._tcp.<site>._sites.corp.example.test` | SRV | A global catalog server (the generic form) |
| `_ldap._tcp.<guid>.domains._msdcs.corp.example.test` | SRV | A controller of a domain found by GUID (after a rename) |
| `_kerberos._tcp.corp.example.test`, `_kerberos._udp.corp.example.test`, `_kerberos._tcp.<site>._sites.corp.example.test` | SRV | A Kerberos KDC |
| `_kerberos._tcp.dc._msdcs.corp.example.test`, `_kerberos._tcp.<site>._sites.dc._msdcs.corp.example.test` | SRV | The Windows KDC of a controller |
| `_kpasswd._tcp.corp.example.test`, `_kpasswd._udp.corp.example.test` | SRV | The Kerberos password change service |
| `_ldap._tcp.DomainDnsZones.corp.example.test`, `_ldap._tcp.<site>._sites.DomainDnsZones.corp.example.test`, `_ldap._tcp.ForestDnsZones.corp.example.test` | SRV | A controller that holds a replica of an application partition (the DNS partitions) |
| `<dsa>._msdcs.corp.example.test` | CNAME | A controller by the GUID of its directory service agent, for replication |
| `corp.example.test`, `gc._msdcs.corp.example.test` | A | Clients that do not read SRV records |

Rows 1 to 9, the CNAME and the A records come from Microsoft's description of the records Netlogon registers; the partition row from its description of how a client finds the host of an application partition, which says that Netlogon registers `_ldap._tcp.<partition name>` and the site form. If your export holds A records at `DomainDnsZones.corp.example.test` and `ForestDnsZones.corp.example.test`, they came with the import; the pages read do not list them among the records Netlogon registers, so treat them as data of the DNS Server role and delete them in step 9 if nothing uses them. The host records of the controllers themselves (`dc1.corp.example.test`, A and PTR) are registered by the DNS client, not by Netlogon, in the same way as any client's.

What is not needed: a DNS Server role on any controller; zones stored in `DomainDnsZones` or `ForestDnsZones`; secure dynamic update as such; WINS (CON-12). What is needed from the neighboring DNS: a delegation of `corp.example.test` in its parent zone when a parent exists that is not Tenko, and forwarders or recursion for names outside the domain, which Tenko's resolver provides ([dns-resolver.md](dns-resolver.md)).

## 3. The `_msdcs` zone

Since Windows Server 2003 the forest-wide locator records live in a zone of their own, `_msdcs.<forest root>`, created beside the domain zone when the first controller of a forest is promoted with DNS. It is stored in the forest-wide partition `ForestDnsZones`, which replicates to every DNS server in the forest, while the domain zone replicates only to the DNS servers of its domain. Microsoft gives the reason: the locator records let replication partners find each other and let clients find global catalog servers, so they must be available forest-wide. Microsoft says that the promotion creates and delegates the zone; the delegation is an NS set at the name `_msdcs` in the domain zone that names the DNS servers of the `_msdcs` zone (the check below shows yours). In a forest created on Windows 2000 and upgraded, `_msdcs` can still be a plain subdomain inside the domain zone without a zone of its own; the check below tells which you have.

Check on a controller:

```powershell
Get-DnsServerZone | Where-Object { $_.ZoneName -like "_msdcs.*" }
Get-DnsServerResourceRecord -ZoneName corp.example.test -Name _msdcs -RRType NS
```

A zone in the first list and NS records in the second mean the split design. An empty first list means `_msdcs` is inside the domain zone.

What this means for Tenko:

| Question | Answer |
|---|---|
| One zone or two | Mirror what AD has today. Split design: two primary zones, `corp.example.test` and `_msdcs.corp.example.test`. Unsplit design: one zone, and do not split during the migration |
| The delegation | In `corp.example.test`, the NS set at `_msdcs` names Tenko's name servers (`tenko1.corp.example.test`), and `tenko1.corp.example.test` has an A record in the domain zone. Only NS and glue may stand at a delegation point ([dns.md](dns.md) section 2). Tenko serves both zones itself, and a query is answered from the zone with the longest matching apex (check it, step 3), so the delegation is for other resolvers and for the structure AD expects |
| SOA of each | Each zone has its own SOA. `mname` is `tenko1.corp.example.test` in both, because a Windows client finds the server to update by asking for the SOA of its name and sending the update to the `mname`. Serial policy `date_counter` |
| NS of each | The apex NS set of both zones names Tenko's name server or servers and no controller. The import brings the controllers' NS records; step 3 replaces them |
| Updates | Both zones need the update policy of step 4: the controllers register their SRV, CNAME and A records in `_msdcs`, and their locator A record and the `_ldap`, `_kerberos` and `_kpasswd` records in the domain zone. Every name of the `_msdcs` zone is a locator name: only privileged principals (the controllers) change it. That holds by the zone's own settings: in an `_msdcs` zone without Kerberos settings a program with a TSIG key that the lists let in writes the forest's locator records |
| Child domains | A child domain's own `_msdcs.<child domain>` records live in the child's zone; the rest of this page assumes a single domain |

## 4. Secure dynamic updates and the profiles

Windows secures a dynamic update with GSS-TSIG (RFC 3645): the client negotiates a security context with the DNS server through TKEY (RFC 2930), with a Kerberos ticket for the server's service principal name, and signs each update on that context. A zone in Active Directory defaults to accepting secure updates only, and each name then belongs to the account that created it. Tenko does the same ([dns.md](dns.md) sections 13.10 to 13.12); a static TSIG key cannot stand in for it, since a Windows dynamic update client cannot sign with one.

**The account.** Tenko holds the keys of one Active Directory computer account (`TENKO-DNS$` here) whose service principal name, `DNS/tenko1.corp.example.test`, is the name clients ask a ticket for: the `mname` of the zones' SOA. A domain administrator creates it once with the block of section 4.1 and a one-time password; Tenko changes the password at once, so that only Tenko knows it, keeps the AES keys in its vault, rotates the password every 30 days and tests the account every day ([dns.md](dns.md) section 13.10). Tenko joins nothing, holds no directory data and asks no controller while it takes an update: it decrypts the client's ticket with its keys, and the client's groups come from the ticket's PAC. Step 3a sets the account up.

**The zone's policy.** A zone takes secure updates with one access list holding a Kerberos entry for the realm, a signature required, and the zone's Kerberos settings: the realm, the ownership rules, the privileged groups and the DnsUpdateProxy group. The Windows zone modes map onto it:

| Windows (`DynamicUpdate`) | Tenko's update policy |
|---|---|
| None | `allowed` empty |
| Nonsecure and secure | A Kerberos entry and an entry of the controllers' addresses, `require_tsig` off (section 4.2) |
| Secure only | A Kerberos entry for the realm, `require_tsig` on, the Kerberos settings with ownership `windows` |

**Ownership.** In a zone with ownership on, Tenko keeps the owner of each name, as Windows keeps the owner of each `dnsNode` ([dns.md](dns.md) sections 13.11 and 13.12):

| The name | Who may change it |
|---|---|
| A locator name (every name of the `_msdcs` zone, the `_ldap`, `_kerberos`, `_kpasswd` and `_gc` names, `DomainDnsZones`, `ForestDnsZones`, the domain's apex) or a wildcard | Privileged principals only: no other account, and no program with a TSIG key; it keeps no owner. Where the zone asks for no signature, an unsigned update from a listed address changes a locator name too (section 4.2) |
| A protected name without an owner: a well-known service name (`wpad`, `isatap`, `autodiscover` and the others of [dns.md](dns.md) section 13.2), which clients look up to find their web proxy settings, ISATAP router, mail server or device registration, or a name the zone adds under Protected names | Privileged principals only; it becomes the owner. To let another computer serve it, assign it the name in the **Owners** tab |
| A new name | Any principal of the realm; it becomes the owner (a member of DnsUpdateProxy leaves it without one). An NS, DNAME or DS record, there or at any other name, only privileged principals ([dns.md](dns.md) section 13.2) |
| An owned name | The owner and privileged principals |
| A name imported from the Windows export with an aging timestamp (a record a client registered) that the import approved as claimable (origin `ad`) | The computer it names, which claims it (`PC01$` claims `pc01.corp.example.test` and the PTR names that point at it), and privileged principals |
| A static record (an administrator's, imported without a timestamp, or written in Tenko) | Privileged principals only; the owner of the name beside it does not change it |

Privileged principals are the members of the groups the zone names by SID: Domain Admins (RID 512), Domain Controllers (516), Enterprise Admins (519) and DnsAdmins. A privileged principal that writes a name without an owner becomes its owner, as on Windows, so the controllers own their host records. The zone's **Owners** tab lists every owner, since when and how the name was taken, and lets an administrator release a name (it becomes claimable again by the computer it names) or give it to another account, for example after a computer was rebuilt under a new account.

**What it protects against.** An update is signed with a key only the client and Tenko share for the context, so an address cannot be forged into an update, and a captured update is not accepted twice. A workstation's account cannot change a controller's record, a locator record, a server's record or another workstation's record, cannot create `wpad` or `isatap`, and cannot delegate or redirect a name above any of them. A program with a TSIG key cannot change a locator record, a wildcard or a name that an account owns, and cannot delegate or redirect either. What it does not protect against: a compromised controller or administrator account, which is privileged on Windows too; a DHCP server that signs as a controller and writes the name that a device gives itself, `wpad` for example ([dns.md](dns.md) section 13.2); a member's own names, which its computer account may change; and, where a program has a key in the zone, the names that no account owns, a controller's own address among them until the controller has registered it itself.

**A program in the domain's zone.** Windows takes signed updates from accounts only, so a zone that comes from there has no program with a TSIG key. Before you give one a key:

- The key writes ordinary names only, and it owns none of them: any account that the lists let in can take a name that it wrote.
- See in the **Owners** tab that every controller owns its own name. If one does not, put its label (`dc01`) among **Protected names** in the zone's settings, but only when it signs its updates and is in a privileged group: Tenko refuses a protected name without an owner to every other server, a read-only domain controller among them.
- A program that writes a wildcard or a DNAME, such as the ingress program of a cluster with `*.apps`, or delegations below a name that it has for itself, gets a zone of its own, `apps.corp.example.test`, without Kerberos settings; every other program that writes at `apps` or below, such as a certificate tool, must then update that zone too ([dns.md](dns.md) section 13.9). The NS and DS records of a delegation in the domain's zone you write yourself: a zone with the name of the delegation takes the names below it off the air. Do not put a program's account, or a group of its own, among the privileged groups: it could then change every name of the domain.

**The profiles** (TGL-09, [SECURITY-PROFILES.md](SECURITY-PROFILES.md)):

| Profile | AD zones |
|---|---|
| Home | Any mode per zone; nothing is set for you |
| Standard | Secure only is the expected setting; "nonsecure and secure" is allowed per zone and shown as a deviation |
| Hardened | Secure only on every zone that has Kerberos settings, with ownership on whatever the zone says; unsigned updates are refused everywhere |
| Lab | Everything is allowed |

### 4.1 The Kerberos account of secure updates: pre-staging it

GSS-TSIG needs one AD computer account whose keys Tenko holds (identity plan section 3.1, ADR 0026 point 4). A domain administrator creates it once with the block below; Tenko then changes its password with the change-password protocol (RFC 3244), so that from then on only Tenko knows it, derives the AES keys and keeps them in its vault. No administrator credential is ever entered into Tenko: the administrator types a one-time password here and the same password once into Tenko's wizard (**DNS, Kerberos**) or `tenko dns kerberos adopt`, and Tenko replaces it at once.

The block is static: it is printed here and versioned with the release, Tenko never generates it, and it takes no input that Tenko wrote. It runs as a domain administrator, so it must not run anything a less privileged system could have shaped: every value is typed at its prompt, checked against a strict pattern, and passed to a cmdlet as a parameter, never into a command line or `Invoke-Expression`. The wizard shows the values to type (the account name, the organizational unit to choose, the SPNs of the nodes) as text, never as code, and offers no copy.

Save the block as a file (for example `New-TenkoAccount.ps1`) from this page of the release's documentation, read it line by line, and run it with `powershell -File New-TenkoAccount.ps1` on a management host with the RSAT Active Directory module, rather than on a domain controller. Type each value at its prompt; do not paste them. The block discards whatever arrives beyond the one line a prompt reads, and the console's input at the end, so that nothing pasted can run as a command of the administrator's session.

It runs as a member of Domain Admins, or as an account delegated these rights on the chosen organizational unit: create computer objects; write `servicePrincipalName` and `msDS-SupportedEncryptionTypes` of the objects it creates (the creator owns them, which usually covers it; check it in your domain); and modify permissions, which `ProtectedFromAccidentalDeletion` needs because it writes a deny entry on the organizational unit. Without the last right the block warns and leaves the protection to you.

```powershell
# Tenko DDI: pre-stage the computer account of secure dynamic updates (GSS-TSIG).
# Static block from docs/active-directory.md section 4.1; it takes no input from Tenko.
# Save it as a file, read it, and run it with powershell -File. Type every value.
Import-Module ActiveDirectory
$ErrorActionPreference = 'Stop'

# Anything waiting in the console's input (the rest of a paste) is thrown away, so that it
# cannot run as a command; also when the block stops with an error.
function Clear-Input { try { $Host.UI.RawUI.FlushInputBuffer() } catch { } }
trap { Clear-Input; break }
# One line at a prompt; whatever came with it is discarded.
function Read-Value([string] $prompt) {
    $value = Read-Host $prompt
    Clear-Input
    return $value
}

# 1. The account name: 1 to 15 letters, digits or hyphens; the `$` is added here.
$name = Read-Value 'Account name (for example TENKO-DNS)'
if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,14}$') { throw 'The name is 1 to 15 letters, digits or hyphens.' }

# 2. The organizational unit, as a distinguished name; it must exist.
$ou = Read-Value 'Organizational unit (for example OU=Service Accounts,DC=corp,DC=example,DC=test)'
$ouObject = Get-ADOrganizationalUnit -Identity $ou

# 3. The service principal names: DNS/<fqdn> for each Tenko node that is the primary of an
#    AD zone, HTTP/<fqdn> for Kerberos sign-in to the web UI. One per prompt; empty ends.
$spns = @()
while ($true) {
    $spn = Read-Value 'SPN (DNS/host.corp.example.test or HTTP/host.corp.example.test; empty to finish)'
    if ($spn -eq '') { break }
    if ($spn -notmatch '^(DNS|HTTP)/[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)+$') { throw "Not an SPN of the form DNS/<fqdn> or HTTP/<fqdn>: $spn" }
    $fqdn = $spn.Split('/')[1]
    # An SPN must be unique, and the host must not be another computer's: Active Directory
    # maps DNS/ and HTTP/ to HOST/, so a computer named like the host holds them already.
    # The pattern above keeps the filters to letters, digits, dots, hyphens and one slash.
    $holder = Get-ADObject -LDAPFilter "(|(servicePrincipalName=$spn)(servicePrincipalName=HOST/$fqdn)(dNSHostName=$fqdn))"
    if ($holder) { throw "The host $fqdn or the SPN $spn belongs to $($holder.DistinguishedName) already." }
    $spns += $spn
}
if ($spns.Count -eq 0) { throw 'At least one SPN is needed.' }

# 4. The one-time password, typed twice and never shown; Tenko replaces it at once.
$password = Read-Host 'One-time password' -AsSecureString
Clear-Input
$again = Read-Host 'The same password again' -AsSecureString
Clear-Input
$same = [System.Net.NetworkCredential]::new('', $password).Password -ceq [System.Net.NetworkCredential]::new('', $again).Password
if (-not $same) { throw 'The two passwords differ.' }

# 5. The account: AES only (msDS-SupportedEncryptionTypes = 24), the SPNs, no delegation,
#    no group membership beyond Domain Computers.
New-ADComputer -Name $name -SamAccountName "$name`$" -Path $ouObject.DistinguishedName `
    -ServicePrincipalNames $spns -KerberosEncryptionType AES128,AES256 `
    -AccountPassword $password -Enabled $true -TrustedForDelegation $false `
    -Description 'Tenko DDI secure dynamic updates; Tenko rotates the password'
$account = Get-ADComputer -Identity "$name`$" -Properties msDS-SupportedEncryptionTypes, servicePrincipalName
try {
    Set-ADObject -Identity $account.DistinguishedName -ProtectedFromAccidentalDeletion $true
} catch {
    Write-Warning "The account exists, but protecting it from accidental deletion failed: $($_.Exception.Message)"
}
$password = $null; $again = $null

# 6. What to type into Tenko's wizard, and the checks.
"Realm:        $((Get-ADDomain).DNSRoot.ToUpper())"
"Account name: $($account.SamAccountName)"
"SPNs:         $($account.servicePrincipalName -join ', ')"
"Encryption:   $($account.'msDS-SupportedEncryptionTypes') (24 is AES128 and AES256 only)"
Clear-Input
```

What each step is for:

| Step | What it does | Why |
|---|---|---|
| `Clear-Input`, `Read-Value` | Discard what the console holds beyond the line a prompt read, after every prompt, at the end and when the block stops | A paste of several lines, from a page a compromised system served, cannot run as the administrator (R130) |
| 1, 2, 3 | Reads the name, the OU and the SPNs at the prompt and checks each against a pattern or the directory | Nothing typed can become code: each value only ever fills a cmdlet parameter |
| 3 | Refuses an SPN another account of the domain holds, and a host another computer owns (its `HOST/` SPN or its `dNSHostName`) | A duplicate SPN gives clients a ticket Tenko cannot read (`dns.gss.spn_duplicate`), and an SPN of another computer's host would take that host's service over |
| 4 | Reads the one-time password twice as a secure string and compares the two | The password is not echoed, logged or kept in the session's history; the plain text exists only inside the comparison, as a managed string the block cannot wipe |
| 5 | Creates the computer account with AES only, the SPNs and no delegation, and protects it from deletion (with a warning when the right is missing) | RC4, DES and 3DES are never accepted (ADR 0026 point 3); the account has no right beyond its own password |
| 6 | Prints the realm, the account name and the SPNs, and the encryption types | The values the wizard asks for, and a check that the attribute is 24 |

Then, in Tenko: **DNS, Kerberos**, *Adopt a pre-staged account*, with the realm, the account name, the SPNs and the one-time password; or `tenko dns kerberos adopt CORP.EXAMPLE.TEST 'TENKO-DNS$' --spn DNS/tenko1.corp.example.test`, which asks for the password on the terminal. Tenko changes the password, stores the keys, runs the self-test and shows its findings. Its check: `tenko dns kerberos status` lists the key versions and the SPNs, and the audit log has `dns.krb.account.adopt`. Its way back: `tenko dns kerberos delete` removes the keys from Tenko; delete the computer account in the directory yourself (`Set-ADObject -ProtectedFromAccidentalDeletion $false`, then `Remove-ADComputer`).

Keep the account out of clean-up scripts that disable inactive computer accounts: Tenko's rotation (every 30 days by default) and its daily self-test keep `lastLogonTimestamp` moving, but a script that keys on `pwdLastSet` or on the operating system attribute may still pick it; exclude its OU. An administrator who resets its password breaks it on purpose: the daily self-test reports `dns.gss.self_test_failed` with the reason `keys_refused`, and the fix is to set a new one-time password and adopt it again.

**Variant: a keytab.** When the password should stay with the administrator, create the account (or a user account) and a keytab with `ktpass /out tenko.keytab /princ DNS/tenko1.corp.example.test@CORP.EXAMPLE.TEST /mapuser CORP\TENKO-DNS$ /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL /pass *`, and import it in the wizard or with `tenko dns kerberos import CORP.EXAMPLE.TEST tenko.keytab --spn DNS/tenko1.corp.example.test --name 'TENKO-DNS$'`. Tenko keeps the AES entries, refuses RC4 and DES entries, does not keep the file and does not rotate the password; a reset in AD needs a new keytab. Delete the keytab file after the import.

### 4.2 Variant: unsigned updates from the controllers' addresses

For a site that does not want a Tenko account in its directory, under Home or Standard, the AD zone can take unsigned updates from the controllers' addresses instead. Hardened refuses an unsigned update whatever the zone says (TGL-09), so this variant is not available there.

| Setting | Value for the AD zones |
|---|---|
| `allowed` | One access list that holds the controllers' addresses as `/32` prefixes (and the `/128` of any IPv6 address a controller registers from) |
| `require_tsig` | `false` |
| `may_replace_ipam` | `false`, unless IPAM manages a name a controller registers (then an update of that name is refused with `dns.update.refused`) |

What the access list protects against, and what it does not:

- It protects the zone from updates sent from any other address. A workstation, a phone or an IoT device cannot register a name or overwrite a locator record; its update is REFUSED and audited as `dns.update.refuse`.
- It does not authenticate the sender. An update is accepted because of its source address, so a host on the same segment that sends from a controller's address (UDP is easy to forge) is accepted. GSS-TSIG signs each message with a Kerberos session key and does not have this weakness.
- It does not bind a name to its creator: from an allowed address an update can change any RRset except the ones owned by IPAM (unless `may_replace_ipam`), a transfer or the signer, and except protected names, wildcards, NS, DNAME and DS, which no unsigned update changes ([dns.md](dns.md) section 13.2). A Samba controller that serves DNS itself registers an NS record at the apex of the domain and of the forest and at `_msdcs`; unsigned that update is REFUSED, so write those NS sets by hand.
- It does not stop a replay of a captured update, or a compromised controller.

Compensate by keeping the controllers on a network segment where source addresses cannot be forged (a VLAN with the gateway's anti-spoofing enabled), by keeping the list to the controllers, by not adding client networks to it, and by watching `dns.update.refuse` and `dns.update.apply` in the audit log ([dns.md](dns.md) section 13.7).

Member computers and servers with a static address cannot register themselves on this footing: their unsigned update is refused and their secure update cannot be negotiated. Tenko DHCP writes the names of DHCP clients itself, by the internal path that TGL-09 does not govern (TGL-29, [dhcp.md](dhcp.md) section 13), so those clients need nothing. Hosts with static addresses get their records by hand or from IPAM. Opening the list to the client networks would let every host in those networks overwrite any record of the zone, the locator records included; do not. With this variant, step 3a is skipped and step 4 sets the list above instead of the Kerberos policy.

### 4.3 Variant: static registration

When no dynamic update is wanted at all, switch the dynamic registration of the controllers off and keep the records in Tenko by hand. Setting `UseDynamicDns` to 0 in `HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` makes Netlogon stop registering, and Microsoft says the records in `%SystemRoot%\System32\Config\Netlogon.dns` must then be registered manually; that file lists the records a controller needs, in zone file format, and `tenko dns import` reads it. Delete `Netlogon.dnb` and restart Netlogon for the setting to take effect. Cost: nothing re-registers by itself, so a changed controller address, a new controller or a moved global catalog needs a new import, and `dcdiag /test:dns` may report the missing dynamic registration.

## 5. Prerequisites

| What | How | Checked by |
|---|---|---|
| The profile | Any; under Hardened only the secure footing (section 4.2 is refused there). Settings, Security profile | The settings page names the profile |
| Tenko node | `roles = "controller,dns,dhcp"` (the `dhcp` role in relay mode, [dhcp.md](dhcp.md) section 17.1); a fixed address, `192.0.2.53`; UDP and TCP 53 and UDP 67 open from the networks that use it | `GET /api/v1/nodes/{id}/dns` and `/dhcp` report `serving` |
| Time | The node's clock is synchronized (OPS-09), best with the controllers as its time source: Kerberos refuses a ticket or an authenticator more than five minutes off | `w32tm /stripchart /computer:192.0.2.5` against the controllers; the account's self-test reports `dns.gss.clock_skew` |
| Kerberos | The node reaches the controllers on TCP and UDP 88 and 464 (the account's adoption, rotation and daily self-test); a domain administrator, or an account delegated the rights of section 4.1, to run the block once | `Test-NetConnection 192.0.2.5 -Port 88` from a host on the node's network |
| The controllers' addresses | Every address a controller can send an update from: its IPv4 address on the network that reaches Tenko, and any IPv6 address it registers. A multi-homed controller sends from the address of the interface that routes to Tenko | `Get-NetIPAddress` on each controller |
| The state of AD DNS | The zones and their storage and replication scope, the forwarders, the aging settings, whether `_msdcs` is a zone of its own (section 3) | Output of the commands in step 1, saved |
| A health baseline | `dcdiag /test:dns /v` and `repadmin /replsummary` pass before you start, so that a failure afterwards is yours | The saved output |
| Backups | The exports of step 1, and a system state backup of one controller | The files exist and are not empty |
| Recursion access | Tenko's resolver answers the clients' networks: under Home the default is the prefixes known to IPAM (TGL-22), so each network must be an IPAM prefix | `dig @192.0.2.53 www.example.net` from a client network |
| A quiet window | No domain join, no controller promotion and no network change while steps 2 to 7 run | |

## 6. The DNS steps

Each step has what to do, how to check it, and the way back. Steps 2 to 4 change nothing the domain uses; step 5 is the first step that does.

### Step 1. Record the starting state and take the backups

On a controller:

```powershell
Get-DnsServerZone | Format-Table ZoneName, ZoneType, IsDsIntegrated, ReplicationScope, DynamicUpdate, SecureSecondaries
Get-DnsServerForwarder
foreach ($z in 'corp.example.test','_msdcs.corp.example.test','2.0.192.in-addr.arpa') {
  Get-DnsServerZoneAging -Name $z
  Export-DnsServerZone -Name $z -FileName "$z.bak"
}
Export-DhcpServer -ComputerName dc1.corp.example.test -File C:\export\dhcp.xml -Leases
Get-DhcpServerv4Scope | Get-DhcpServerv4DnsSetting
```

`Export-DnsServerZone` writes into `%SystemRoot%\System32\dns` on the server and takes a file name, not a path; keep these files as the backup and as the way back. Step 2 exports the zones once more, in the form Tenko imports. Copy the files off the controller. Keep `dhcp.xml`: it holds the scopes, options, reservations and leases that step 10 reads. List every zone that is AD-integrated; reverse zones are zones too.

Check: the files exist and the `Get-DhcpServerv4DnsSetting` output shows `NameProtection` per scope, which step 10 needs. `Get-DnsServerZoneAging` shows whether aging is on for each zone: step 2 needs it on (see there).

Way back: none needed; nothing was changed.

### Step 2. Bring the zones into Tenko, and build the scopes without serving them

Tenko imports the zones from the files the Windows DNS Server exports, in its Windows dialect ([dns.md](dns.md) section 4). Those files mark each record that carries an aging timestamp, the records a client or a controller registered, with `[AGE:n]`; Tenko offers their A, AAAA and PTR records (the ones a client registers for itself) as candidates: the names you approve are imported with the origin `ad` and without an owner, so that each computer claims its own names at its next registration (section 4), and the records without a timestamp, an administrator's static records, are imported as `manual`, which only privileged principals change. Nothing becomes claimable unless you read the list of names and approve it, as below. (A zone transfer carries no timestamps, so everything that it and a flip to primary bring is static, and no member could refresh its own name. Where computers register themselves, use the export and the import, not a flip. Do not import the export into a zone that a flip brought already: it writes old data over what you changed since. For the computers in such a zone, [dns.md](dns.md) section 10.15 says how to give a name back.)

Windows sets a timestamp only on records registered while aging is on for the zone. If step 1 showed aging off, turn it on and let the clients and the controllers register once more before the export (the controllers do every hour and at `nltest /dsregdns`; members at their next refresh, every 24 hours, or at `ipconfig /registerdns`):

```powershell
foreach ($z in 'corp.example.test','_msdcs.corp.example.test','2.0.192.in-addr.arpa') {
  Set-DnsServerZoneAging -Name $z -Aging $true
}
Get-DnsServerResourceRecord -ZoneName corp.example.test | Where-Object { -not $_.Timestamp } |
  Format-Table HostName, RecordType
```

The last command lists the records without a timestamp: they will be static in Tenko. A member's name in that list will not be claimable by the member; register it again first, or delete its record in Tenko after the import, so that the member registers it anew and owns it. Then export each zone; `dnscmd /ZoneExport` writes into `%SystemRoot%\System32\dns`:

```powershell
foreach ($z in 'corp.example.test','_msdcs.corp.example.test','2.0.192.in-addr.arpa') {
  dnscmd /ZoneExport $z "$z.dns"
}
Select-String -Path "$env:SystemRoot\System32\dns\*.dns" -Pattern '\[AGE:' | Measure-Object
```

Copy the files to a host that reaches the node. On the node, one primary zone per file, a dry run, then the import:

```
tenko dns zone create corp.example.test --kind primary --ns tenko1.corp.example.test \
  --mname tenko1.corp.example.test --rname hostmaster.corp.example.test --serial date_counter
tenko dns import corp.example.test corp.example.test.dns --windows --dry-run
```

Read the dry run before you import. Besides the records per type and the losses, it prints the names that would become claimable, one line per RRset with the computer account that may claim it:

```
would become claimable by their hosts (origin ad): 2 RRset(s)
  pc01.corp.example.test A by PC01$: 192.0.2.101 (line 41)
  srv1.corp.example.test A by SRV1$: 192.0.2.20 (line 57)
approve exactly these with: --approve-claimable <digest>
kept static (records with an aging mark that stay manual): 1 RRset(s)
  dc1.corp.example.test A: a name server of the zone (line 12)
```

Check each name in the first list: it should be a computer you expect, whose own account will register it. Compare the list with the computer accounts of the domain:

```powershell
Get-ADComputer -Filter * -Properties whenCreated | Sort-Object Name | Format-Table Name, whenCreated
```

Put each name without an account in `--claimable-except`: whoever makes an account of that name could take it. An account that is newer than its record may be a taker's: find out who made it before you approve its name. The second list holds the aged records that Tenko keeps static whatever the file says, each with its reason in words: the apex, the locator names, wildcards and names with a `_` label, the protected names (`wpad`, `autodiscover` and the other well-known service names, and those the zone lists; [dns.md](dns.md) section 13.2), the zone's name servers (the controllers, if they are the NS hosts of the zone: they are privileged and still change their records), the host names of the Tenko nodes, the targets of MX, SRV, CNAME and DNAME records, names that are not directly below the apex, names that hold any other record, and PTR records that point at a name with a DHCID record, which a DHCP server writes. Section 4 of [dns.md](dns.md) has the list with the reason codes. If a name should not be claimable, narrow the set and run the dry run again: `--claimable-under NAME` takes only names at or below NAME (for a PTR record, its targets), `--claimable-within PREFIX` only addresses inside PREFIX (for a PTR record, the address its name stands for) and `--claimable-except NAME` never NAME; each can be repeated. Then import with the digest the dry run printed, with the same `--claimable-*` options:

```
tenko dns import corp.example.test corp.example.test.dns --windows --approve-claimable <digest>
```

The import computes the list again and refuses with `dns.import.claimable_changed` when the file, the zone, its records or a DHCID at a pointer's target now give another list; run the dry run again and read it. A script takes the digest from the dry run's JSON (`--json` goes after the subcommand) and passes it on, which is safe only after you have read the list once:

```
digest=$(tenko dns import corp.example.test corp.example.test.dns --windows --dry-run --json | jq -r .claimable_digest)
tenko dns import corp.example.test corp.example.test.dns --windows --approve-claimable "$digest"
```

Without the approval the import still works but brings every aged record in static (`manual`). That is safe, and its cost is that a computer whose record came in static cannot refresh it: its name stays as it is until you delete the record in Tenko, so that the computer registers the name anew and owns it. A file with more than 250,000 aged records cannot be approved at all (`dns.import.claimable_too_many`): import it in parts.

Bring the reverse zones over in this step too, before the first computer asks Tenko for names. A computer sends its address record and its PTR record each to the primary of that record's zone, so while Tenko holds the domain's zone and not the reverse zone, it gets the address and not the PTR record. In the Windows lab two of three computers that got another DNS server also deleted their own PTR record from the Windows zone within 13 seconds, so an export made after that lacks it.

Repeat for `_msdcs.corp.example.test` and each reverse zone (the same dry run, the same reading of the lists). Import the forward zones first, and start with a reverse zone when their jobs have ended: the import of a reverse zone reads in the forward zone which names a DHCP server holds, and keeps the PTR records that point at them static. The dry run also reports the records per type and the losses. Records of a class other than IN, records outside the zone and names the model refuses (`dns.zonefile.class`, `.outside_zone`, `.data`) are listed and not imported; an AD zone should have none. WINS and WINS-R records, if the zone has them, are not served (CON-12) and are listed as `dns.zonefile.wins`. The SOA of the file becomes the zone's SOA (its `mname` is still `dc1` until step 3), and the NS set of the file replaces the zone's, so the apex NS names the controllers until step 3. An RRset that mixes records with and without a timestamp is imported as static.

**Variant: by zone transfer.** For the address-list footing of section 4.2, where no name has an owner, the zones can also come by transfer: Tenko takes them by AXFR as secondary zones, exports them as zone files, and creates primary zones from the files. Every record is then `manual`. The transfer has the access path and the limits of [dns.md](dns.md) section 10.13; Windows DNS does not sign transfers, so the access rests on the address restriction on both sides. On a controller, allow the transfer of each zone to the node and nothing else:

```powershell
foreach ($z in 'corp.example.test','_msdcs.corp.example.test','2.0.192.in-addr.arpa') {
  Set-DnsServerPrimaryZone -Name $z -SecureSecondaries TransferToSecureServers `
    -SecondaryServers 192.0.2.53 -Notify NotifyServers -NotifyServers 192.0.2.53
}
```

TCP 53 from the node to the controller must be open. Under the Hardened profile Tenko refuses the controllers' NOTIFY messages, which they cannot sign: the zones are then refreshed on their SOA timers, so check the serial with `tenko dns transfer status` and use `tenko dns transfer now` before the export. On the Tenko node, one secondary zone per zone, with the controller as primary (the command line creates primary zones only):

```
POST /api/v1/dns/zones
{"name": "corp.example.test", "kind": "secondary",
 "soa": {"mname": "dc1.corp.example.test", "rname": "hostmaster.corp.example.test"},
 "source": {"primaries": [{"address": "192.0.2.5", "port": 53}]}}
```

Then, for each zone, compare the serials, export, remove the secondary zone, create the primary zone and import without `--windows`:

```
tenko dns transfer status corp.example.test
dig @192.0.2.5 corp.example.test SOA +short
tenko dns export corp.example.test --file corp.example.test.zone
tenko dns zone delete corp.example.test
tenko dns zone create corp.example.test --kind primary --ns tenko1.corp.example.test \
  --mname tenko1.corp.example.test --rname hostmaster.corp.example.test --serial date_counter
tenko dns import corp.example.test corp.example.test.zone
```

and remove the transfer permission afterwards (`Set-DnsServerPrimaryZone -Name $z -SecureSecondaries NoTransfer -Notify NoNotify`).

Build the scopes now, so that step 10 is a switch and not an afternoon. A scope per network, its pool as an IPAM range of role `dhcp_pool` covering the same addresses as the Windows scope, the exclusions, the reservations as IPAM hosts of mode `reserved`, and the options of the Windows scope, exactly as in [dhcp.md](dhcp.md) section 17.1 (`Get-DhcpServerv4OptionValue -ScopeId 192.0.2.0 -All` lists them). The Windows adapter of Phase 4 (MIG-08) reads `dhcp.xml` and does this; until then it is manual. Option 6 is `192.0.2.53` and option 15 is `corp.example.test`:

```
tenko dhcp scope create <prefix-id> --disabled
tenko dhcp option set scope:<prefix-id> 3=c0000201 6=c0000235 15=636f72702e6578616d706c652e74657374
tenko dhcp scope set <prefix-id> --enabled
```

(`c0000201` is `192.0.2.1`, `c0000235` is `192.0.2.53`, the third value is `corp.example.test`.) A scope does not answer until the gateway relays to the node, so building them changes nothing on the networks. Leave DDNS for step 10.

Check: `tenko dns zone list` shows the primary zones with their record counts; `tenko dns record list corp.example.test --origin ad` lists the approved names and `--origin manual` the static ones, among them the names held back; for a few names, `dig @192.0.2.53 <name>` and `dig @192.0.2.5 <name>` give the same answer; the audit log has `dns.record.import` for each import.

Way back: delete the Tenko zones (`tenko dns zone delete`) (and with the transfer variant, on the controllers set `-SecureSecondaries NoTransfer -Notify NoNotify`). The controllers' zones were never changed.

### Step 3. Make Tenko a correct primary of the AD zones

The imported zone still names the controllers as its servers. Set the SOA and replace the NS sets, give the name server an address, and make the delegation point at Tenko. Through the batch route (`POST /api/v1/dns/zones/{id}/records/batch`, [dns.md](dns.md) section 3), for the domain zone:

```
{"changes": [
  {"op": "set", "name": "corp.example.test", "type": "NS",
   "records": [{"type": "NS", "host": "tenko1.corp.example.test"}]},
  {"op": "set", "name": "tenko1.corp.example.test", "type": "A",
   "records": [{"type": "A", "address": "192.0.2.53"}]},
  {"op": "set", "name": "_msdcs.corp.example.test", "type": "NS",
   "records": [{"type": "NS", "host": "tenko1.corp.example.test"}]}]}
```

and for the `_msdcs` zone only the apex NS set. Leave the `_msdcs` change out of the domain zone's batch when AD has no zone of its own for it (section 3). Change the SOA `mname` of each zone to `tenko1.corp.example.test` with `PATCH /api/v1/dns/zones/{id}` (`{"soa": {"mname": "tenko1.corp.example.test", "rname": "hostmaster.corp.example.test"}}`). Leave the controllers' own A records (`dc1`, `dc2`) in the zone; they are ordinary hosts now. The aging timestamps of the Windows records decide their origin at the import and are not kept beyond it: Tenko does not scavenge yet (DNS-29), and the stale records of the old zone stay until you delete them.

Check, from a client or the node:

```
dig @192.0.2.53 corp.example.test SOA +short
dig @192.0.2.53 corp.example.test NS +short
dig @192.0.2.53 _msdcs.corp.example.test SOA +short
dig @192.0.2.53 _ldap._tcp.dc._msdcs.corp.example.test SRV +short
dig @192.0.2.53 _msdcs.corp.example.test NS +short
```

The SOA of `_msdcs.corp.example.test` must come from the `_msdcs` zone, not from the domain zone; if the domain zone answers, the zone does not exist or the name is wrong. The SRV query must list both controllers, as it did on the controllers.

Way back: the zones are not used yet; repeat step 2 for a fresh copy.

### Step 3a. Tenko's Kerberos account

The account of section 4: run the block of section 4.1 once as a domain administrator, with the account name `TENKO-DNS`, the organizational unit of your service accounts, the SPN `DNS/tenko1.corp.example.test` (one `DNS/` SPN per Tenko node that is the primary of an AD zone) and a one-time password. Then, in Tenko, **DNS, Kerberos**, *Adopt a pre-staged account*, with the realm, the account name, the SPN, the controllers as KDCs and the one-time password; or:

```
tenko dns kerberos adopt CORP.EXAMPLE.TEST 'TENKO-DNS$' --spn DNS/tenko1.corp.example.test \
  --kdc 192.0.2.5 --kdc 192.0.2.6
```

which asks for the password on the terminal. List the KDCs rather than leaving Tenko to find them through `_kerberos._tcp`: the zones are Tenko's own from step 2, and the adoption must not depend on records in them.

Check: `tenko dns kerberos status` lists the account, its key version (equal to `msDS-KeyVersionNumber` of `Get-ADComputer TENKO-DNS -Properties msDS-KeyVersionNumber`), the SPN, and no finding; the audit log has `dns.krb.account.adopt`. A finding names its cause ([dns.md](dns.md) section 13.10): `dns.gss.spn_missing` (the SPN is not on the account), `dns.gss.weak_etype` (the account is not AES only), `dns.gss.clock_skew`.

Way back: `tenko dns kerberos delete` removes the keys from Tenko; the zones then refuse secure updates (a zone that still has the address list of section 4.2 falls back to it). Delete the computer account in the directory yourself (`Set-ADObject -ProtectedFromAccidentalDeletion $false`, then `Remove-ADComputer`).

### Step 4. The update policy: secure only

Create the access list of the realm and switch the update policy of the domain zone, the `_msdcs` zone and the reverse zones to secure only with the Windows ownership rules ([dns.md](dns.md) sections 6, 13.2 and 13.11). If 0.0.12 (from rc.8) or 0.0.13 flipped a zone to primary, the flip left names open that an account takes as soon as the zone takes secure updates. Set the policy below there first with `"allowed": []`, and put the list in when signs 2 to 5 of [dns.md](dns.md) section 10.15 are true.

The SIDs of the privileged groups and of DnsUpdateProxy, on a controller:

```powershell
(Get-ADDomain).DomainSID.Value                # Domain Admins is <this>-512, Domain Controllers -516, Enterprise Admins -519
(Get-ADGroup DnsAdmins).SID.Value
(Get-ADGroup DnsUpdateProxy).SID.Value
```

```
POST /api/v1/dns/acls
{"name": "ad-corp", "entries": [{"kind": "kerberos", "realm": "CORP.EXAMPLE.TEST"}]}

PATCH /api/v1/dns/zones/{id}
{"update": {"allowed": ["<id of ad-corp>"], "require_tsig": true, "may_replace_ipam": false,
  "kerberos": {"realms": ["CORP.EXAMPLE.TEST"], "ownership": "windows", "owner_hold_days": 14,
    "privileged": ["<domain SID>-512", "<domain SID>-516", "<domain SID>-519", "<DnsAdmins SID>"],
    "update_proxy": "<DnsUpdateProxy SID>"}}}
```

The settings tab of a primary zone has the same fields in **Dynamic updates** and **Secure updates (Kerberos)** (its *Domain SID* button adds the three groups with fixed RIDs), and shows the profile's rule beside them. In a forest of several domains the Enterprise Admins SID is the forest root domain's; a child domain is its own realm (R134), with its own zone and settings. No address list is needed: a controller's update is accepted for its principal, not its address. A list of the controllers' addresses can still be kept as an extra condition, with `from` on the Kerberos entry (`{"kind": "kerberos", "realm": "CORP.EXAMPLE.TEST", "from": "192.0.2.0/26"}`). Leave `update.dhcp` unset: under Home it follows the profile and lets Tenko DHCP write into the zone, and under Standard set it to `true` on the forward zone and the reverse zones when step 10 turns DDNS on.

Check: from a host with `nsupdate` (BIND's tool, on Linux or WSL), an unsigned update of a test name is REFUSED and `dns.update.refuse` appears in the audit log; that the controllers' secure updates are accepted is checked in step 5. The zone's **Owners** tab is empty: no name has an owner until a secure update creates or claims it.

```
nsupdate
> server 192.0.2.53 53
> zone corp.example.test
> update add updatetest.corp.example.test 60 IN A 192.0.2.250
> send
```

Way back: `PATCH` the zones' `update` to `{"allowed": [], "require_tsig": true}`; the list can then be deleted (`tenko dns acl delete`).

### Step 5. Point the controllers at Tenko and have them register

A Windows client sends its update to the primary server named in the SOA it gets from its own configured DNS server. Today that is the controller's own DNS Server, which answers with itself, so nothing reaches Tenko until the controller asks Tenko. First see that each controller's address lies in a prefix that IPAM knows, or in `[dns.limits] exempt` ([dns-resolver.md](dns-resolver.md) section 6.1), so that the rate limit does not slow its registration. Then, on each controller, one at a time, set Tenko as the preferred DNS server and keep the controller's own address as the alternate:

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 192.0.2.53,192.0.2.5   # dc1; on dc2 the alternate is 192.0.2.6
Clear-DnsClientCache
nltest /dsregdns
ipconfig /registerdns
```

(`ipconfig /registerdns` is right here: a controller has a static address and no DHCP server to negotiate with.) `nltest /dsregdns` refreshes the registration of all DNS records that are specific to the controller; restarting the Netlogon service does the same. The records are also re-registered when the service starts and, Microsoft documents, every hour. The controller negotiates a context with Tenko through TKEY over TCP, with a ticket for `DNS/tenko1.corp.example.test`, and signs its updates on it; with the default `UpdateSecurityLevel` it tries an unsigned update first, gets REFUSED, and sends the secure one (section 9). Check what the service thinks happened:

```powershell
nltest /dsquerydns
```

Check in Tenko that the controllers' records arrived and who wrote them:

```
dig @192.0.2.53 _ldap._tcp.dc._msdcs.corp.example.test SRV +short
dig @192.0.2.53 _ldap._tcp.gc._msdcs.corp.example.test SRV +short
dig @192.0.2.53 _gc._tcp.corp.example.test SRV +short
dig @192.0.2.53 _kerberos._tcp.corp.example.test SRV +short
dig @192.0.2.53 _kpasswd._tcp.corp.example.test SRV +short
dig @192.0.2.53 gc._msdcs.corp.example.test A +short
dig @192.0.2.53 _ldap._tcp.DomainDnsZones.corp.example.test SRV +short
```

or the same with `Resolve-DnsName -Type SRV -Server 192.0.2.53 <name>`. Every query lists both controllers (the global catalog queries list the ones that are global catalog servers). The audit log has `dns.update.apply` with the principal `DC1$@CORP.EXAMPLE.TEST`, its SID and the ownership decision `privileged`; `tenko_dns_updates_total{auth="gss",outcome="ok"}` rises; the zone's **Owners** tab lists `dc1.corp.example.test` owned by `DC1$`, and no locator name. Then `nltest /dsgetdc:corp.example.test /force` and `nltest /dnsgetdc:corp.example.test /force` on a controller return a controller found through Tenko.

If the updates are refused or never arrive: `dns.gss.refuse` names why a negotiation failed (a ticket under a key version Tenko does not hold, an RC4 ticket, a clock off by more than five minutes), `dns.update.refuse` why an update was refused (the realm not in the zone's settings, a name owned by another principal, a locator name written by a principal that is not privileged: check the SIDs of step 4), and the DC's `Netlogon.log` in `%SystemRoot%\Debug` and event 5774 of the NETLOGON source say that a record could not be registered. The account's findings (`tenko dns kerberos status`) cover the account's side.

Do the second controller after the first checks out.

**Secure only on the clients, too.** Once both controllers register, the update security level of the DNS client may be set to secure only by group policy (Computer Configuration, Administrative Templates, Network, DNS Client, *Update security level*: *Only secure*, `UpdateSecurityLevel` = 256), which saves the refused unsigned attempt; check with `nltest /dsregdns` and `nltest /dsquerydns` again.

**The members register themselves.** Every member, servers with a static address included, registers its A and PTR records with a secure update at its start, every 24 hours and at `ipconfig /registerdns`, once its DNS server is Tenko (step 7): a name imported in step 2 with a timestamp and approved in the dry run's list is claimed by its computer at that registration, and a new name is owned by the computer that creates it. Nothing is added by hand. A member's static record that came over without a timestamp, or with a timestamp but not approved, stays an administrator's, and a name holding one is given to no computer: delete the record in Tenko if the member should register it, and the member owns the name it registers next.

Way back: set each controller's DNS list back to its own address (`Set-DnsClientServerAddress ... -ServerAddresses 192.0.2.5`) and run `nltest /dsregdns` again; the controller's own DNS Server answers the SOA with itself again and registers in its own zone. The records the controllers wrote into Tenko are harmless and go with the zone.

### Step 6. DNSSEC on the AD zones (optional)

Windows clients are not validating resolvers by default, and an AD zone usually has a private name, so there is usually nothing to gain: the Home profile leaves new zones unsigned (TGL-13) and so should you. Sign the zones only when the domain name is a delegated public name whose parent you control and a validating resolver will ask for it, or because you want the practice.

If the Windows zones were signed, the private keys do not come over ([MIGRATION.md](MIGRATION.md) Known non-exportable data): Tenko signs with new keys, and the DS at the parent must be replaced. Remove the old DS first and wait out its TTL.

To sign:

```
tenko dns dnssec enable corp.example.test
tenko dns dnssec enable _msdcs.corp.example.test
tenko dns dnssec status corp.example.test
```

Then the chain, from the bottom: the DS of `_msdcs.corp.example.test` goes into the domain zone as an RRset at the delegation (a `set` change of type DS at `_msdcs.corp.example.test`, [dnssec.md](dnssec.md) section 3), and the DS of `corp.example.test` goes to its parent: your registrar when the name is public, the parent zone when Tenko serves it, or the trust anchor of the validating resolvers (`tenko dns trust-anchor add`) for a private name. Until the parent holds the DS the zone validates as insecure, which is the same as unsigned.

The controllers' updates keep working: Tenko signs every change again after it is written (an incremental pass over the changed RRsets, so a change shows as two serial steps on a secondary: the change and the signer's pass), and the types the signer writes (DNSKEY, RRSIG, NSEC, NSEC3, CDS and CDNSKEY) are the only ones refused from a client. The records of a controller (SRV, CNAME, A) are not among them. A signed answer with the locator SRV sets is larger and may be truncated to TCP, to which the resolver on the client falls back. Netlogon repeats its registration every hour: watch the zone's serial for a few hours after the first signing. A serial that moves every hour on an unchanged zone means each re-registration is written and signed again; report it if you see it.

Check: `tenko dns dnssec status` shows the keys and the DS; `dig @192.0.2.53 corp.example.test DNSKEY +dnssec` answers; with the DS at the parent, a validating resolver returns the AD flag.

Way back: remove the DS at the parent first, wait its TTL, then `tenko dns dnssec disable corp.example.test`. Turning signing off while the parent still holds a DS makes the zone fail validation (bogus) at validating resolvers.

### Step 7. Repoint the clients and remove the forwarding rule

Do this in one window with step 5, so that the old and the new copy of the zone do not drift apart, and change nothing in the old zones from step 2 on. If records were registered or edited there since the export, list them and add them in Tenko before clients move (dynamic records carry a timestamp: `Get-DnsServerResourceRecord -ZoneName corp.example.test | Where-Object { $_.Timestamp -gt (Get-Date "<time of the export>") }`).

1. **The scopes that still answer.** The Windows scopes serve DHCP until step 10, so set their DNS server option to Tenko; clients take it at their next renewal (shorten the lease time first, as in the preparation of step 10, or renew by hand with `ipconfig /renew`):

   ```powershell
   Set-DhcpServerv4OptionValue -ComputerName dc1.corp.example.test -DnsServer 192.0.2.53
   Set-DhcpServerv4OptionValue -ComputerName dc1.corp.example.test -ScopeId 192.0.2.0 -DnsServer 192.0.2.53
   ```

   The Tenko scopes already carry option 6 (step 2).
2. **Hosts with static DNS settings.** Servers, printers and the like, by hand or by group policy, one network at a time. The controllers' own adapters last: when every other client has moved, set each controller's list to Tenko only, one controller at a time: `Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 192.0.2.53`. A second Tenko node, when you run one, goes in the list beside the first.
3. **The forwarding rule for the domain.** Remove the rule that sends `corp.example.test` to a controller wherever it exists: on the gateway or another resolver (a conditional forward or a `server=/corp.example.test/` line), on Tenko if the parallel period used Forward mode (`tenko dns forwarder delete corp.example.test`), and the conditional forwarders on the controllers. A zone Tenko serves is answered before any rule ([dns-resolver.md](dns-resolver.md) section 1), so the rule on Tenko is harmless but misleading. If a parent zone delegates `corp.example.test` to the controllers' names, change that delegation to Tenko's name server and glue (Microsoft calls these the delegation records in the parent zone).
4. **Freeze the old copy.** Set the zones on the controllers to refuse updates, so a client that still points at a controller fails loudly instead of registering in a copy nobody reads:

   ```powershell
   foreach ($z in 'corp.example.test','_msdcs.corp.example.test','2.0.192.in-addr.arpa') {
     Set-DnsServerPrimaryZone -Name $z -DynamicUpdate None
   }
   ```

Check: `ipconfig /all` on a client shows `192.0.2.53` as its DNS server; the query log of Tenko (on for the parallel period, step 8) shows the clients' addresses and not the controllers' only; `nslookup corp.example.test` and `nltest /dsgetdc:corp.example.test /force` on a member server work.

Way back: option 6 back to the controllers on the Windows scopes, the static settings back, the controllers' own lists to their own addresses, the forwarding rule back, and `-DynamicUpdate Secure` on the zones.

### Step 8. The parallel period

Keep both servers for a week: the controllers' DNS Server roles are installed and answer, with their frozen zones, for any client you missed; Tenko is what everything uses. A week covers the hourly Netlogon registration, the refresh of the clients' host records (24 hours by default on one Microsoft page, seven days on another) and the lease time of the DHCP scopes several times over. What to watch:

| What | Where | Healthy |
|---|---|---|
| Who still asks the controllers | The query counters of the DNS Server service (Performance Monitor), or a packet capture on port 53 at a controller | Nothing from clients, only the controllers' own queries |
| Who asks Tenko | Switch the query log on for the period (TGL-15, `[dns]` settings, [dns.md](dns.md) section 8) and read the clients' addresses | Every network |
| Update refusals | The audit actions `dns.update.refuse` and `dns.gss.refuse`, the metric `tenko_dns_updates_total{outcome="refused"}` | Unsigned attempts that a secure update follows, from hosts whose `UpdateSecurityLevel` is the default; nothing else. A refusal for ownership names the owner: a computer rebuilt under a new account needs its name released or given to it in the Owners tab |
| The account | `tenko dns kerberos status`, the health findings `dns.gss.*` | No finding; the daily self-test passes |
| Updates written | `dns.update.apply`, `outcome="ok"` | The controllers' hourly registration and the members' daily refresh; a refresh that changes nothing writes nothing |
| The locator | `nltest /dsgetdc:corp.example.test /force` and `nltest /dnsgetdc:corp.example.test /force` from a controller and a member | A controller is found |
| The health test | `dcdiag /test:dns /v` on each controller | The tests that read the zone data pass (see below) |
| Replication | `repadmin /replsummary` | No errors; DNS does not carry AD replication, but a failed SRV lookup would show here first |
| Event logs | NETLOGON events 5774 on the controllers; the Tenko system status | None |

`dcdiag /test:dns` runs its checks with DNS, RPC and WMI against the DNS server it finds. The record-registration and delegation tests read Tenko's data through DNS and should pass; the tests that ask the Windows DNS Server service itself (its configuration, its forwarders, whether the zone is AD-integrated) cannot pass once the role is gone and, because Tenko is not a Windows service, expect findings there that are not faults. Each run also logs DCOM event 10028 about the Tenko node on the controller, because the test looks for a Windows DNS server there. Run the test before step 5 and keep the output, so that you know which findings were there already.

Way back: as step 7.

### Step 9. Remove the DNS Server role from the controllers

When the parallel period is clean and no client asks a controller for DNS:

1. Take a last export from Tenko of each zone (`tenko dns export`) and store it with the Windows exports of step 1.
2. Delete the AD-integrated zones, or leave them (see below).
3. On each controller, one at a time: `Uninstall-WindowsFeature -Name DNS`, restart if asked. Then set the controller's adapters to Tenko only (step 7, item 2, if you left the alternate in place until now).
4. Re-run `nltest /dsregdns` on both controllers and the checks of step 5.

The zone data the role leaves in the directory. The zones are objects in the directory partitions `DomainDnsZones` and `ForestDnsZones`. Microsoft documents that a DNS server cannot be removed from those two partitions, and the pages read for this page say that removing the role removes the service; none of them says that it deletes the zone objects, so expect them to stay and to go on replicating. They are inert without a DNS Server service, with one hazard to expect: a controller that later gets the role installed would load those zones and could serve them as authoritative, with a stale copy of your data. Two ways to deal with that:

- **Leave them.** Nothing breaks; write down that the stale zones exist, and check `Get-DnsServerZone` before the role is ever installed on a controller again.
- **Delete them first.** Before the uninstall and when the rollback window is over, run `Remove-DnsServerZone -Name corp.example.test -Force` on a controller that still has the role, for each zone including `_msdcs.corp.example.test` and the reverse zones. This deletes the zone's objects from the directory and the deletion replicates, so do it only with the exports stored and Tenko verified. Prefer the cmdlet to a directory editor.

Check: `Get-Service DNS` on the controllers says the service does not exist; the default tests of `dcdiag` pass; clients still log on, join and fetch group policy; the SRV queries of step 5 still answer.

Way back: reinstall the role (`Install-WindowsFeature DNS`). Zones that were not deleted come back with it, stale by the length of the parallel period. Zones that were deleted: load a stored Tenko export as a file-backed zone (`Add-DnsServerPrimaryZone -Name corp.example.test -ZoneFile corp.example.test.zone -LoadExisting`, with the file in `%SystemRoot%\System32\dns`) and convert it (`ConvertTo-DnsServerPrimaryZone -ReplicationScope Domain`), or restore the system state backup of step 1. Confirm both cmdlets with `Get-Help` on your version.

## 7. The DHCP steps

This part follows section 17 of [dhcp.md](dhcp.md), the home cut-over, step for step; read it first. What is particular to a Windows DHCP server on a domain controller is below. Windows DHCP failover between the controllers is not interoperable (CON-05): the mirror exporter of `deploy/windows/mirror/` reports the relationship as a loss (the server side that reads the mirror is not built yet), and the cut-over switches off both servers' scopes.

### Step 10. Switch the networks

**Do nothing in this step now, least of all the deletion of records: the procedure is being rewritten (the head of section 17 of [dhcp.md](dhcp.md)).** If you have already switched a network, only "Way back" at the end of this step is for you.

**Prepare.** Step 2 built the scopes and switched them on: the scope list shows each scope **Active**. Per section 17.1: shorten the lease time on the Windows scopes to an hour a lease time ahead (`Set-DhcpServerv4Scope -ScopeId 192.0.2.0 -LeaseDuration 01:00:00`), and know where each network's relay is set on the gateway.

**Name protection.** A Windows scope with Name Protection stores a DHCID record beside the name (RFC 4701) and refuses a registration from a client with another identifier (RFC 4703). The mirror exporter maps the flag, but the server side that imports the mirror is not built yet; until it is, read it in the step 1 output (`NameProtection`, `DynamicUpdates`) and set the same on the scope's DDNS tab, or with `PATCH /api/v1/dhcp/scopes/{prefix}` and its `ddns` object. The mapping the import uses ([dhcp-contracts.md](dhcp-contracts.md)):

| Windows (`Get-DhcpServerv4DnsSetting`) | Tenko (`ddns` of the scope) |
|---|---|
| `NameProtection` true | `conflict = protect` (the default; Hardened forces it) |
| `DynamicUpdates` Always | `enabled`, `client_may_update_a = false`: the server writes A and PTR |
| `DynamicUpdates` OnClientRequest | `enabled`, `client_may_update_a = true`: the client writes its A record and the server the PTR |
| `DynamicUpdates` Never | not `enabled` |
| `UpdateDnsRRForOlderClients`, or `NameProtection` true | `legacy_clients`: Windows registers the names of clients that send no FQDN option under name protection too |
| `DisableDnsPtrRRUpdate` | `reverse = false` |

Windows keeps its DNS credential for DHCP in the server, and its password is not carried; Tenko's DHCP writes through the zone service and needs none (TGL-29). During a coexistence period, a Windows DHCP server on a controller registers its clients' names in the secure-only zones as the controller's computer account, which is privileged and owns each name that it wrote first, unless the server has a DNS credential of its own (`Set-DhcpServerDnsCredential`), a dedicated user account by Microsoft's guidance. For Tenko that is an ordinary account: it is refused at each name that another account owns, the controller and the client's own computer among them, and at each record that the import brought or a person wrote. So do not change the credential while the server writes in Tenko's zones. Names it writes as a member of DnsUpdateProxy stay without an owner, so the client can take them over later. The forward zone is the scope's domain name (option 15), which is `corp.example.test`. A zone takes DHCP updates by the zone's `update.dhcp`: unset follows the profile (Home yes, Standard no, [dhcp.md](dhcp.md) section 13.1).

**The records Windows DHCP wrote.** Tenko DHCP replaces only records it wrote itself: the origin rules ([dhcp.md](dhcp.md) section 13.4) refuse a name whose A record has the origin `manual`, `ad` or `dynamic`. A name that holds a DHCID is never claimable, so the import brought its DHCID and the address or PTR record beside it as `manual`, timestamp or not; an A, AAAA or PTR record at a name without one is `ad` where you approved it, else `manual`. The ones Windows DHCP wrote during the parallel period are `dynamic`. For the names that a Windows DHCP server wrote this means that they stay as they are, and Tenko's DHCP does not take them over: the first renewal of such a client would be refused. Before the first network is switched, delete them, so that Tenko writes them anew at the first renewal:

```
GET /api/v1/dns/zones/{id}/records?type=DHCID
POST /api/v1/dns/zones/{id}/records/batch
{"changes": [
  {"op": "delete", "name": "laptop.corp.example.test", "type": "A"},
  {"op": "delete", "name": "laptop.corp.example.test", "type": "DHCID"}]}
```

and the PTR records of the leased addresses in the reverse zones (`tenko dns record delete 2.0.192.in-addr.arpa 40 PTR` for `192.0.2.40`). Names without a DHCID stay. A client is without a name until it renews; `ipconfig /renew` on the ones you care about. Reserved hosts whose names IPAM holds get their records from IPAM's DNS actuator with the origin `ipam`; a `manual` record of the same name left from the import is listed by the reconciler (`ipam.reconcile.*`), delete it there.

**Switch.** Per network, one at a time, the node's own network last, as in section 17.3: deactivate the Windows scope of the network on both controllers (`Set-DhcpServerv4Scope -ScopeId 192.0.2.0 -State InActive`), then set the gateway's DHCP for the network to relay to `192.0.2.53`. Two servers answering the same network give clients conflicting offers.

Check, per network, as in section 17.4: `ipconfig /release` and `/renew`, the address, `DHCP Server . . . : 192.0.2.53`, option 6 `192.0.2.53`; `dig @192.0.2.53 laptop.corp.example.test` for a client whose name DDNS writes, and the lease row's DDNS state in `GET /dhcp/leases/{addr}`; a second client that asks for the first one's name is refused, and the lease row says so. The DDNS tile of the start page counts names written.

Way back: section 17.6 of [dhcp.md](dhcp.md), in its order; the gateway's setting alone is not enough. The node is `192.0.2.53` here, and the old server is either controller, `192.0.2.5` or `192.0.2.6`.

### Step 11. Remove the DHCP Server role

When the cut-over has held for a few days (E23's rows, [dhcp.md](dhcp.md) section 17.7): export the Windows configuration once more (`Export-DhcpServer`) and store it. Remove the authorization of each Windows DHCP server in the directory (`Get-DhcpServerInDC` lists them; `Remove-DhcpServerInDC` removes one), so that a reinstalled role does not start answering by itself; confirm the cmdlet names against `Get-Help` on your version. Then, one controller at a time: read the database folder from the service's registry parameters (`(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\DHCPServer\Parameters').DatabasePath`), `Uninstall-WindowsFeature -Name DHCP`, and restart the controller: the role is gone only after the restart, although `Get-WindowsFeature` reads it as not installed at once. After the restart move the database folder away or delete it, since a role installed later over it loads the old scopes and leases again. The takeover script's finish leaves the role installed and never restarts a server; its README has the same steps ([`deploy/windows/takeover/README.md`](../deploy/windows/takeover/README.md), "Removing the DHCP Server role yourself").

Way back: none that brings the old server back as it was. A reinstall over a database folder left in place loads that database; `Import-DhcpServer -File dhcp.xml -Leases` of the export of step 1 restores the configuration only into a newly installed role whose database folder was cleared (over an existing scope it changes nothing and only warns); and neither brings back the DNS credential, which is set again with `Set-DhcpServerDnsCredential` while the service runs unauthorized, before the server is authorized (`Add-DhcpServerInDC`). Neither the old database nor the export knows the addresses that Tenko has given out since, and an authorized server can give them to other devices. So do steps 1 to 4 of section 17.6 of [dhcp.md](dhcp.md) first, for every network the server serves, then enter what its step 5 lists, authorize the server, and go on with steps 5 to 7 there.

## 8. Rollback by phase

Each phase can be undone alone until the one after it has begun; the later ones are listed first because they are the ones that end the rollback window.

| Phase | Changed | To roll back |
|---|---|---|
| Zones flipped to primary in Tenko ([dns.md](dns.md) section 10.6) | The zones' kind in Tenko; the controllers hold secondary copies | On the controllers, make the zones AD-integrated primaries again. In Tenko, first remove `update.kerberos` from each zone's update policy (a secondary takes no secure updates, and the flip back refuses a zone that has it), then `tenko dns zone flip <zone> --to secondary --primary <controller address>`; the next transfer brings the records back |
| Role removal (steps 9 and 11) | The DNS Server and DHCP Server roles are gone; the AD-integrated zones are perhaps deleted | Reinstall the roles. Zones not deleted come back stale. Zones deleted: recreate them from the exports of step 1 or restore the system state. DHCP: a reinstall over a database folder left in place loads the old database; the export of step 1 imports only into a role whose database folder was cleared, and the DNS credential is set again by hand before the server is authorized (step 11). Neither knows the addresses that Tenko has given out since: authorize the server only when step 11 says so, or two devices can get one address. This is why the roles stay installed through steps 7 to 8 and 10 |
| DHCP switch (step 10) | The gateways relay to Tenko (how the Windows servers go silent is being rewritten, step 10) | Per network, by section 17.6 of [dhcp.md](dhcp.md) and in its order: Tenko's leases made short, its scope switched off, its last lease ended, and only then step 5 there on both controllers, and the gateway's DHCP back to the old server. With the gateway alone the clients do not follow: a client of Tenko's renews straight with the node, and the Windows servers can give its address to another. Tenko removes the names it wrote as their leases end. A name that is left has the origin `dhcp`, and the Windows server's updates may change it, since an update of the origin `dynamic` may replace `dhcp` ([dns.md](dns.md) section 13.4) |
| Clients repointed (step 7) | Option 6 on the scopes, static DNS settings, the controllers' lists, forwarding rules, the frozen zones on the controllers | Reverse each item in the order of its list: the frozen zones first (`-DynamicUpdate Secure`), then the controllers' lists back to their own address, the static settings, option 6 and the forwarding rules. Records registered in Tenko since are lost to the old copy: a client re-registers into the controller's zone at its next refresh or with `ipconfig /registerdns` |
| Controllers registering in Tenko (step 5) | The controllers' DNS lists, and the records in Tenko | The controllers' own address back as the preferred server, then `nltest /dsregdns`. Nothing in the controllers' zones changed |
| DNSSEC (step 6) | Keys, DS at the parent | Remove the DS, wait its TTL, `tenko dns dnssec disable` |
| Kerberos account (step 3a) | A computer account in the directory; its keys in Tenko | `tenko dns kerberos delete`, then delete the computer account in the directory. The zones refuse secure updates from then on |
| Zones and policy in Tenko (steps 2 to 4) | Only Tenko | Delete the zones in Tenko, delete the access list (and with the transfer variant, remove the transfer permission on the controllers) |

If the whole project is abandoned at any point before step 9, nothing is left to undo on the controllers but the settings above; their DNS zones were frozen and can be unfrozen in one command.

## 9. The two verified answers

These two were checked against Microsoft's pages (the Sources) because the steps depend on them. The pages for Windows 2000, 2003 and 2008 are archived, and where a statement rests on one of them alone, it says so.

### How the controllers register their records, and which setting governs the fallback

Netlogon registers the records of section 2 by dynamic update when the controller starts, when the Netlogon service starts and once an hour, and lists what it tries in `%SystemRoot%\System32\Config\Netlogon.dns`, which is also the list to register by hand after `UseDynamicDns` is set to 0; `nltest /dsregdns` refreshes the registration at once, `RegisterDnsARecords` and `DnsAvoidRegisterRecords` (or the group policy "Specify DC Locator DNS records not registered by the DCs") narrow it. After a registration by hand the hour is not reached at once: in the Windows lab Netlogon came back after 5, 10, 20 and 40 minutes, and the pauses after that were not observed. The fallback from unsecured to secure update is the `UpdateSecurityLevel` value under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` (group policy "Update Security Level", one of the DNS Client policies): 0, the default, sends an unsecured update first and a secure one when it is refused, 16 sends unsecured only, 256 secure only. Microsoft documents that value as a setting of the DNS client, lists the Netlogon service's switches separately, and no page found says that Netlogon follows `UpdateSecurityLevel` or has a security level of its own, so this page does not rely on either: with the default the unsigned attempt is refused and the secure one accepted, with 256 only the secure one is sent, and step 5 checks the registration either way. The owner-run Windows lab records which of the two Netlogon sends ([deploy/compose/lab-ad/windows/](../deploy/compose/lab-ad/windows/README.md), E44).

What happens when the zone's server is not Microsoft DNS: it must support SRV records and should support dynamic update, and Microsoft says a server without dynamic update works when the records of `Netlogon.dns` are added by hand. Microsoft also says that with a third-party server you lose the DNS console, Active Directory integration, secure dynamic update and aging and scavenging. Tenko supports secure dynamic update (GSS-TSIG) itself, so of that list only the console, the directory integration and aging and scavenging are lost; where an update is refused, Netlogon logs event 5774 and retries at its next hourly registration.

### The `_msdcs.<forest root>` zone

Since Windows Server 2003 the first controller of a forest, promoted with DNS, creates `_msdcs.<forest root>` as a zone of its own in the forest-wide partition `ForestDnsZones`, so that the locator records that replication partners and global catalog clients need replicate to every DNS server of the forest and not only of the domain, and the domain zone is delegated to it with NS records at `_msdcs` (a forest upgraded from Windows 2000 may still keep `_msdcs` as a subdomain inside the domain zone). The zone holds the SRV records `_ldap._tcp.dc`, `_ldap._tcp.pdc`, `_ldap._tcp.gc`, `_kerberos._tcp.dc` and the `domains` GUID records under `_msdcs` (and their `_sites` forms), the `<dsa>` CNAME records and the `gc` A record. For Tenko that is two primary zones with their own SOA and NS (`mname` and NS naming Tenko), an NS delegation at `_msdcs` in the domain zone, the same update list on both, and one zone only when AD has only one.

## 10. Sources

Microsoft Learn pages, read for this page. The pages marked archived describe Windows 2000, 2003 or 2008 and are no longer updated; the current pages that say the same are listed beside them where they exist.

1. How DNS Support for Active Directory Works (Windows Server 2003, archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc759550(v=ws.10)
2. Configuring Non-Windows 2000 DNS Servers to Support Active Directory (archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-2000-server/cc959323(v=technet.10)
3. Dynamic Update and Secure Dynamic Update (Windows 2000 Server, archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-2000-server/cc959275(v=technet.10)
4. Enable or disable DNS updates - Windows Server: https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/enable-disable-dns-dynamic-registration
5. Prevent domain controllers from dynamically registering DNS names - Windows Server: https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/prevent-domain-controllers-dns-names
6. Problems occur with DCs in AD integrated DNS zones - Windows Server: https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/problems-with-dc-ad-integrated-dns-zones
7. Verify that SRV Domain Name System (DNS) records have been created - Windows Server: https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/verify-srv-dns-records-have-been-created
8. DNS Group Policy Settings (Windows Server 2008, archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd197486(v=ws.10)
9. Dynamic DNS Update in Windows and Windows Server: https://learn.microsoft.com/en-us/windows-server/networking/dns/dynamic-update
10. Configuring DNS for the Forest Root Domain (Windows Server 2008 R2, archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc771849(v=ws.10)
11. Locating an Application Directory Partition Host Server: https://learn.microsoft.com/en-us/windows/win32/ad/locating-an-application-directory-partition-host-server
12. Remove a DNS Server from a DNS Application Directory Partition (archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc772361(v=ws.11)
13. Remove Active Directory Domain Services (Level 100) (Windows Server 2012, archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh472163(v=ws.11)
14. Nltest (Windows Server 2008 R2, archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc731935(v=ws.10)
15. Event 5774, NETLOGON Error (Microsoft Q&A): https://learn.microsoft.com/en-us/answers/a/1976417
16. dcdiag: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/dcdiag
17. Export-DnsServerZone: https://learn.microsoft.com/en-us/powershell/module/dnsserver/export-dnsserverzone
18. Back up a Zone File (`dnscmd /ZoneExport`, archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/ee649198(v=ws.10)
19. Export-DhcpServer: https://learn.microsoft.com/en-us/powershell/module/dhcpserver/export-dhcpserver
20. Configuring Name Protection (Windows Server 2008 R2, archived): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd759188(v=ws.11)

Not Microsoft, used only for the Windows 2000 layout of `_msdcs` and the commands that tell which layout a forest has:

21. DNS `_msdcs` zone modernization (AWS Directory Service Administration Guide): https://docs.aws.amazon.com/directoryservice/latest/admin-guide/hybrid_directory_msdcs.html

RFCs: 2136 (dynamic update), 3645 (GSS-TSIG), 4701 and 4703 (DHCID and name conflict resolution), 8945 (TSIG).
