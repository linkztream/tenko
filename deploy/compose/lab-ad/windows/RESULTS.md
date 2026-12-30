# Results of the Windows interop lab (E44)

Four runs on the same lab domain: 2026-12-07 on 0.0.12-rc.8 (the first table),
[2026-12-28 on 0.0.15](#the-run-of-2026-12-28-0015),
[2026-12-30 on 0.0.16](#the-run-of-2026-12-30-0016) and, later that day,
[on 0.0.17](#the-run-of-2026-12-30-0017); and [one row on 0.0.14](#one-row-on-0014).
A row that a later run replaces stays, and says so. The files that the rows of 2026-12-07 name under Kept are not in the repository; the
recordings that are here have [a section of their own](#the-recordings).

## The run of 2026-12-07 (0.0.12-rc.8)

Run on the existing lab domain, not the README's throwaway domain: the takeover topology (both
controllers keep the DNS Server role and become secondaries of Tenko), the hand path with the
README account model (`TENKO-DNS$`). The takeover script's own path (phases 0-4, `NS1$` created
and adopted by the script) stays unproven: rc.8's script refuses phase 2 (F-1). Steps W1, W2
(as written), W4 (import), W6 and W7 do not apply to this topology and were not run.

- Date of the run: 2026-12-07, 07:00-10:40Z (DC clocks; adm1 runs about 25 s behind them)
- Tenko commit and version (`tenko --version`): v0.0.12-rc.8, commit 5403c148c63c56145eb92b65d844bb1232c7f1d7, binary SHA-256 fcc806d8a315db857f7c7208244cb86cabef870438c84f67eb653b7ae84de346 (upgraded from rc.7 at 07:33Z by the operator)
- Tenko node's platform: Ubuntu 24.04 (ns1, 192.0.2.53), roles controller,dns
- Windows Server version of `dc1` and `dc2`: Windows Server 2025 Datacenter Evaluation 24H2, build 26100.1742
- Windows 11 version of `pc1`: Windows 11 Pro 26H2, build 26300.9457
- SHA-256 of the saved block of section 4.1 (W3): not run; TENKO-DNS$ was pre-staged in the tk-start build (created 2026-11-21) and reset with a one-time password at 08:22:11Z

| Step | What it shows | Pass or fail | Kept | Notes |
|---|---|---|---|---|
| W0 | The node | Not run as written | | Version read by the operator; the reader enrollment is the operator's (reads went through the lab reader on 8445) |
| W1 | The domain | N/A | `results/w2-start-state.txt` | Existing lab domain; dc1 and dc2 both with DNS and DHCP; srv1 joined; pc1 joined 07:10:53Z (before the flip, through Windows DNS) |
| W2 | The starting state | Partial | `results/w2-start-state.txt` | Zones, records, netlogon.dns of both DCs at 08:15Z; TombstoneInterval 14 days, PollingInterval 180 s; no zone export (W4 import not used) |
| W3 | Tenko adopts `TENKO-DNS$`; versions agree | **Pass** | `results/w3-account.txt` | kvno 3 -> 4 (N+1), pwdLastSet 08:23:29Z = adopt minute, enc 24, SPN DNS/ns1.corp.example.test; 4768 x4 for TENKO-DNS$ from 192.0.2.53, 4723 (Tenko changes its own password), 4769 at 08:23:29Z; `tenko dns kerberos status` no finding |
| W4 | The zones on Tenko | Replaced | `results/step2-transfer-lists.txt`, `step4-freeze.txt`, `step6-convert.txt` | Hand flip instead of import: Tenko secondaries of dc1 (08:23:49Z), freeze both DCs (08:25:07Z), 200 s quiet, flip to primary with mname ns1 and the secure-update policy (08:29:17Z), DCs converted to secondaries of Tenko (08:29:37-40Z). Freeze window about 4.5 min |
| W5 | Both DCs register every record of `Netlogon.dns` with GSS-TSIG | **Pass** | `captures/w5-dc1.pcapng`, `w5-dc2.pcapng`, `results/w5/` | 26/26 (dc1) and 25/25 (dc2) at Tenko; dsquerydns no failure; 31 apply (privileged, GSS), refusals only key none; owners dc1/dc2 created, no locator name owned. The README's check block reports every record missing (bug: `$_` inside `switch`); fixed check used |
| W6 | Role removed from dc1 | N/A | | Takeover topology keeps the role |
| W7 | dc2 promoted without the role | N/A | | dc2 existed; covered by W5 |
| W8 | Hourly registration: NOERROR, a pure refresh writes nothing | **Pass** | `captures/w8-dc1.pcapng`, `results/w8-dc1-decoded.txt` | 08:36:37-09:47:57Z: three Netlogon rounds (08:46, 09:06, 09:46), 26 signed NOERROR each, new TKEY per update; corp and _msdcs serials unchanged; the reverse moved only by two real claims (PC1$, SRV1$) |
| W9 | `UpdateSecurityLevel` 256 and Hardened | **Fail** (F-5), replaced: passes on 0.0.15 (2026-12-28); Hardened part passes | `results/w9/`, `captures/w9-*.pcapng`, `captures/w9h-dc1.pcapng` | GPO applied on all four (after the SYSVOL fix). 2 records per DC: signed UDP update answered TC=1 without TSIG, TCP retry NOERROR, but Netlogon 5774 status 9505 (unsecured packet). Hardened at 10:35:19Z (by the operator): file audit sink first (409 audit.export.required without it), dry run and switch both `unbound_tokens_removed` count 0, reader still reads on 8445; dc1 under Hardened: 28 signed NOERROR, no failure. The administrator's API token then gets 403 auth.step_up_required (passkey) on every call |
| W10 | pc1 registers A and PTR as `PC1$` | **Pass** (outside the script path), replaced: with the join on 0.0.15 (2026-12-28) | `captures/w10-pc1.pcapng`, `results/w10/` | PC1$ claimed A at 09:54:12Z and PTR 30 at 09:11:53Z, signed; joined before the flip, so the join through Tenko is not shown |
| W11 | srv1 claims and refreshes | **Pass** (outside the script path) | `captures/w11-srv1.pcapng`, `results/w11/` | SRV1$ claimed A at 09:57:51Z, PTR 20 at 09:12:31Z; second registration a signed no-op, owner unchanged |
| W12 | pc1 cannot overwrite srv1's PTR | **Pass** on the wire; audit F-6 | `captures/w12-pc1.pcapng`, `results/w12/` | Signed PTR 20 updates REFUSED (signed), PTR unchanged, DNS-Client 8012 x2; audit records them only as unsigned "claimed" summary refusals, no owner named (F-6) |
| W13 | After a node restart: BADKEY, new TKEY, success | dc1 **Pass**; pc1 **Fail** (F-7), replaced: passes on 0.0.16 (2026-12-30) | `captures/w13-dc1.pcapng`, `w13-pc1.pcapng`, `w13b-pc1.pcapng`, `results/w13/` | dc1 negotiates per update, so no BADKEY. pc1 reuses its context: NOTAUTH/BADKEY (TSIG error 17, empty MAC), no new TKEY, 8020, two attempts (10:04:49, 10:06:14Z). Without any change pc1's next registration at 10:37:55Z negotiated a new context and succeeded (`captures/w13c-pc1.pcapng`): the dead context was dropped within about 32 min. Dnscache cannot be restarted on Windows 11 |
| W14 | dcdiag and repadmin on both DCs | **Pass** | `results/w14/` | DNS test Auth/Basc/Forw/Del/Dyn/RReg PASS on both as secondaries; replication 0 failures; SYSVOL 4 (after the authoritative sync); DFSREvent and SystemLog fail as known |

## One row on 0.0.14

The overwrite of W12 was tried in another form on 2026-12-27, 23:28Z, on 0.0.14, in the same
domain: with `nsupdate` from a Linux machine, not from Windows. A computer account and a user
each tried to add an A record at the names of dc1, dc2 and pc1; pc1 had registered its own A
record before. All six updates were refused. The names of srv1 were not tried.

## The run of 2026-12-28 (0.0.15)

The same domain and the same topology: both controllers keep the DNS Server role. The zones came
to Tenko by the hand flip, secure updates only. Netlogon's records of a controller were removed
from Tenko before each count, so that a record that is there afterwards was registered again.

- Date of the run: 2026-12-28, 10:50-14:11Z
- Tenko version: `tenko 0.0.15`, the release (tag v0.0.15, commit 2666a27ba13bc5806fee1857d7590bcd931d8270)
- Windows builds: `dc1`, `dc2` and `srv1` 10.0.26100.1742; the client 10.0.26300.9457
- The new client is `pc9`, 192.0.2.130, not the README's `pc1`, 192.0.2.30

| Step | What it shows | Pass or fail | Kept | Notes |
|---|---|---|---|---|
| W3 | Tenko adopts `TENKO-DNS$`; versions agree | **Pass** | | `the password is Tenko's`; key version 3 on both controllers |
| W5 | Both DCs register every record of `Netlogon.dns` with GSS-TSIG | **Pass** | | dc2: 25 missing, then `0 missing`, no event; dc1: 26 missing, then `0 missing` |
| W8 | A registration that Netlogon starts by itself | **Pass** | | 11:32Z, with level 256 on: one round from each controller, 26 and 25 updates, all signed, all `NoError`. It came about 5 minutes after the last registration by hand; no hourly round was seen |
| W9 | `UpdateSecurityLevel` 256 by group policy | **Pass** (the policy part) | `captures/w9-dc2-cut.pcap` | The policy for the two controllers alone; `level here: 256` on both. After a restart of Netlogon dc1 went from 26 missing to `0 missing` in 13 s, dc2 from 25 in 10 s. Three registrations on each: `no event` in all six, so no 5774 with 9505 (F-5). `dcdiag /test:dns /DnsRecordRegistration`: RReg `PASS` on both. No update dropped by the rate limiter. Hardened was not run again |
| W10 | A new Windows 11 client joins through Tenko and registers as itself | **Pass** | `captures/w10-pc1.pcap` | Not a fresh installation: the lab's client left the domain, took a new name and joined again under a new account, with Tenko as its only DNS server: `NetpDoDomainJoin: status: 0x0`, a controller found, `no event`. Its A and PTR records are its own account's, `created` |
| W11 | srv1 claims and refreshes | **Pass** | | A `assigned`, PTR `claimed`; the second registration moved no serial |
| W13 | After a node restart: BADKEY, new TKEY, success | The client and srv1 **Fail** (F-7), replaced: pass on 0.0.16 (2026-12-30) | | The client signed on its old key 57.8 s after its last use: `NotAuth`, TSIG error 17, no MAC, no TKEY in the next 70 s, event 8020; srv1 the same. In the attempt before, the two had rested 9 and 12 minutes and made a new key by themselves, which tests nothing; dc1 and dc2 registered their own addresses in that attempt alone, `no event` |

Which answer makes Windows negotiate again was tried with a relay between the client and Tenko
that rewrote that one answer. Two of the shapes did, three times of three each: REFUSED with the
request's own MAC, the TSIG error 0 or BADKEY. NOTAUTH, or an empty MAC, did not in any shape.
0.0.16 answers REFUSED with BADKEY and the request's own MAC.

## The run of 2026-12-30 (0.0.16)

The same domain. The zones came to Tenko by the import of W4, and both controllers became
secondaries of Tenko's zones; the way there was run twice, with the way back between. One try of
each row.

- Date of the run: 2026-12-30, from 08:05Z
- Tenko version: 0.0.16 (tag v0.0.16, commit 2dc3ddb01f3c0f4b344928fc8854c2e74548c3fa)

| Step | What it shows | Pass or fail | Kept | Notes |
|---|---|---|---|---|
| W3 | Tenko adopts `TENKO-DNS$`; versions agree | **Pass** | | `The self-test passed`, key version 3 on both controllers |
| W4 | The zones on Tenko, by import | **Pass** | | `losses: none` for each of the three zones, both times; claimable were pc1 and srv1, A and PTR, and nothing else |
| W5 | Both DCs have every record of `Netlogon.dns` at Tenko | **Pass** | | `0 missing`; the import had brought the records, so the count shows no registration. Registered again: `no event`. dc1, dc2, pc1 and srv1 own their names, each its own |
| W13 | After a node restart: BADKEY, new TKEY, success | **Pass** for pc1 and srv1, at the first try; dc1 and dc2 `no event`, their updates not counted | `captures/w13-pc1.pcap`, `captures/w13-srv1.pcap` | Both signed on one key at 08:45:03Z and 08:45:26Z. Tenko restarted at 08:45:40Z. At 08:46:18Z the first signed update on the old key: REFUSED, TSIG error 17, the request's own MAC of 28 octets (packet 37 of pc1, 29 of srv1). A new TKEY 1.4 ms (pc1) and 1.0 ms (srv1) later, and the updates of A and PTR on the new key `NoError`. No event 8006 to 8020. The node counted 2 `notauth` with `gss` and 2 `unknown_context`: pc1 and srv1, so no controller signed on a key from before the restart. Whether the controllers' next updates were accepted was not read; their logs name no failure. dc2 was tried on 0.0.17 (below) |

## The run of 2026-12-30 (0.0.17)

The same domain, later the same day. The zones came to Tenko by the import of W4, without
losses and with `0 missing` after it, and both controllers became secondaries of Tenko's zones.
The run tried what the earlier ones had left open. One try of each row.

- Date of the run: 2026-12-30, 13:22-14:01Z
- Tenko version: 0.0.17 (tag v0.0.17, commit 3e96d032c0c76b2e180a6e481b3cc202c5311b62)

| Step | What it shows | Pass or fail | Kept | Notes |
|---|---|---|---|---|
| W8, W9 | Registrations that Netlogon starts by itself, with `UpdateSecurityLevel` 256 | **Pass**; no hourly round seen | | Two rounds from each controller: dc1 at 13:38:00Z and 13:58:02Z, 26 updates each; dc2 at 13:39:05Z and 13:59:07Z, 25 each. All signed from the first try, all accepted, no event 5774. The level was set in the registry, under the key of the policy, not by a group policy; it took hold without a restart. The gaps between dc1's rounds were 5, 10 and 20 minutes; where that stops was not seen |
| W12 | pc1 cannot overwrite srv1's A record | **Pass** | | 13:32:58Z, signed by Windows as pc1's own computer account. An update of pc1's own name was accepted. An address added to srv1's A record, and srv1's address replaced: both refused (error 9005), and srv1's address and owner in Tenko stayed as they were. A script asked Windows' DNS client for the updates, since `ipconfig /registerdns` writes the machine's own name alone. Tenko counted one refused update more than these two; which one is not settled |
| W13 | A controller after a node restart: BADKEY, new TKEY, success | **Pass** for dc2; dc1 not tried on an old key | | dc2 registered twice, 20 s apart, on one key. Tenko restarted at 13:30:40Z. At 13:30:45Z dc2's next update, on the old key: REFUSED, TSIG error 17, the request's own MAC. It asked for a new key 1.2 ms after the refusal, and the update was accepted 1.9 ms after the refusal. No event on dc2. It was recorded; the recording is not in the repository. The rounds of dc1 in the row W8, W9 came after the same restart |
| W14 | The whole `dcdiag /test:dns` on both DCs | **Pass** | | 13:31:56-13:33:48Z: Auth, Basc, Forw, Del, Dyn and RReg `PASS` on both, which have the DNS Server role, as secondaries. Ext is `n/a`: it is not part of the default test. The test deletes its record `dcdiag-test-record`, but the name keeps its owner in Tenko |

## The recordings

Made on `ns1` with tcpdump, port 53 only: the Kerberos exchange with the controllers is not in
them.

| File in `captures/` | Run | Packets | SHA-256 | What it holds |
|---|---|---|---|---|
| `w9-dc2-cut.pcap` | 2026-12-28, W9 | 21 | b72fdf85b454832b218692262890f47ef9d651284e9da41770b8ca3aa4892d0d | dc2 under level 256: one TKEY exchange and five signed updates, each on a key of its own, all `NoError`. A cut of a recording of 1,414 packets: the TKEY exchanges of the other four updates are not in it, and it does not show what else dc2 sent |
| `w10-pc1.pcap` | 2026-12-28, W10 | 146 | 5422ae1bfcf954c1f80dc1721b52e449bac628f8d7a505f31fe78a9a9bad794a | The new client: its questions for a controller before and after the restart, the TKEY exchange, three registrations of A and PTR on that one key. 146 packets with questions for names outside the domain were taken out; one such question is left, for the name of Windows' own connection test |
| `w13-pc1.pcap` | 2026-12-30, W13 | 52 | fae3fee0bc61471121f8ebdb2fee9f9d4f691a87283918e3134edca547fb49e2 | pc1 before and after the restart: 192.0.2.130, two TKEY exchanges, the REFUSED answer with BADKEY |
| `w13-srv1.pcap` | 2026-12-30, W13 | 44 | d6675f4396d346406a06a0f525951f9b12c8714620dad9a8cb10388cdbda79e9 | srv1, the same, at its own address 192.0.2.20 |

Before they left the lab a script put documentation values in place of the link-layer addresses
in all four, and of the client's address, and its name where needed, in the client's two files. It
computed nothing again: the IPv4 header checksums and the signatures in the client's two files no
longer verify. No UDP or TCP checksum in any of the four does. The files hold four different
Kerberos tickets; those of pc1 and srv1 on 2026-12-30 were sent twice. By the lab's report each is
encrypted with a key from a password that Tenko made at random for its lab account, and the
account went with the rollback after each run.

## What these runs have not shown

- Controllers without the DNS Server role (W6, W7): both kept it in every run.
- The part Ext of `dcdiag /test:dns`, which the default test leaves out.
- The refused overwrite of srv1's PTR record after 0.0.12-rc.8: 0.0.17 tried its A record.
- A Windows 11 client on a fresh installation: the client of W10 was the lab's own, renamed.
- A whole hour between two rounds of Netlogon: the longest pause seen was 40 minutes (2026-12-07),
  and 20 minutes with level 256 on (0.0.17).
- More than one round that Netlogon starts by itself with level 256 set by group policy: 0.0.15 saw
  one from each controller, and on 0.0.17 the registry set the level.
- `UpdateSecurityLevel` 256 by group policy on `srv1` or a client after 0.0.12-rc.8.
- W13 for an update with an OPT record or one longer than 512 octets over UDP, which still get the
  answer of RFC 8945 ([dns.md](../../../../docs/dns.md) section 13.11); for a key that ended by
  age; for a Windows DHCP server that signs for its clients; over IPv6; on other builds of
  Windows.
- dc1's update on a key from before a restart of Tenko: of the controllers dc2 alone was tried
  (0.0.17).

## The questions of R120 (from W5, W8 and W13)

| Question | Answer |
|---|---|
| Does Windows send TKEY over TCP only, and its updates over UDP or TCP? | TKEY over TCP only (every capture). Updates over UDP; TCP only as a retry after a TC answer. |
| Which mechanisms does it offer in SPNEGO, and does the negotiation take one TKEY leg? | One leg: TKEY mode 3, error 0, signed answer; Tenko's `tkey continue` stays 0. The SPNEGO mechanism list is in the captures, not decoded here. |
| Does it accept the signed TKEY answer and sign its update on the same context? | Yes: the signed update follows on the same key name without a new TKEY. |
| Does it reuse a context for several updates, and for how long? | Netlogon on the controllers: no, a new context for almost every update (28 TKEY for 29 updates in W5; the same in W8 and W13). The DNS client (pc1, srv1): yes, across registrations minutes apart (pc1 from W12 at 10:01 to W13 at 10:06; srv1 against Windows DNS too). dc2 signed two registrations 20 s apart on one key (0.0.17). |
| What does it do after BADKEY on a dropped context (W13)? | The Windows 11 DNS client logs 8020 and stops; no new TKEY within 60 s nor on the next manual registration (F-7); a registration about 32 min later negotiated a new context and succeeded. Against Windows DNS, which answers a dead context with REFUSED (signed, error 0, sections echoed), the same client negotiates a new TKEY at once (results/ref/tsig-compare.txt). From 0.0.16 on Tenko's answer is REFUSED with BADKEY and the request's own MAC, and the client and srv1 sent a new TKEY 1.0 to 1.4 ms after it (2026-12-30); on 0.0.17 dc2 did, 1.2 ms after it. |
| Is any update refused, and why? | Unsigned first tries (default policy only) are refused by the access list (key none). Signed updates are refused only for ownership (W12). Tenko also answers some UDP updates with an empty TC=1 or not at all (its rate limiter; F-4, F-5): Windows retries after TC over TCP, and resends an unanswered update after 5 s with the same id. |

## The questions of R121 (from W2, W5, W11 and W12)

| Question | Answer |
|---|---|
| Does a record registered while aging was off get a timestamp at its next refresh once aging is on? | Not measured (aging was already on in the lab domain). |
| `TombstoneInterval` of the domain | 14 days (`Get-DnsServerDsSetting`, both DCs). |
| Do the controllers register their own host records (`dc1`, `dc2`) through Netlogon or through the DNS client, and under which principal? | The DNS client (`ipconfig /registerdns`), as DC1$ / DC2$, ownership "created", with the PTR 5 / 6 the same way; Netlogon's records are written as privileged and not owned. |
| Does the DNS client register the PTR record itself, and under which principal? | Yes, with a static address and no DHCP: pc1 as PC1$, srv1 as SRV1$, both "claimed" (the names existed from the transfer). |
| Which event does the DNS client log when an update is refused for ownership (8012, 8018, 8020, other)? | 8012 for the refused PTR (W12). 8020 is logged for the BADKEY failure of W13, 8030 at the removal of the extra address. |

## The service-account tokens at the switch to Hardened (W9)

| Question | Answer |
|---|---|
| What happens to service-account tokens at the switch to Hardened? | No unbound service-account token existed: the dry run and the switch both answered `unbound_tokens_removed` count 0, naming nothing of `lab-reader`; no `auth.token.revoke`; the reader (bound token, 8445) still reads. The switch needs an audit export sink first (409 `audit.export.required`). After it the administrator's own API token answers 403 `auth.step_up_required` (passkey) on every call. The throwaway unbound token of the scripted entry was not made. |

## The dcdiag tests that need the DNS Server role (W6, W14)

Not applicable: the controllers keep the role as secondaries. With the zones as secondaries of
Tenko every part of the default `dcdiag /test:dns` passes (Auth, Basc, Forw, Del, Dyn, RReg), on
0.0.12-rc.8 and 0.0.17.

## Findings

- F-1: rc.8 takeover script refuses phase 2: the released Install-TenkoDhcpMirror.ps1 lacks -ComputerName and -SkipDryRun (Assert-TkInstallerContract, release copy line 4177). No scripted takeover can pass phase 2 on rc.8.
- F-2: the GPO "DNS client registration off" is planned for 0 members: the discovery counts DHCP-client members only (srv1, pc1 static).
- F-3: false DHCP-window refusal with an empty policy name: Find-TkSysvolMatch returns `, @(...)`; Find-TkPolicyFinding adds two comma-wrapped arrays, so DhcpStart always holds 2 elements (line 3660/3675/3794).
- No stop after the DNS window: in one sitting the script loops from phase 4 into phase 5 (Invoke-Takeover lines ~6182-6201); the DNS window's typed confirmation stands as the DHCP window's approval for 15 minutes (Confirm-TkSilence line ~5451; security finding).
- The takeover's precondition list does not say that the node needs an A record in the domain zone (the script connects by host name; none existed).
- F-4 (closed): an unsigned UDP update answered with an empty TC=1, rcode 0 (not an unsigned success); the UDP leg is not audited.
- F-5: Tenko answers a TSIG-signed UDP update with an unsigned TC=1 answer (rate limiter slip before key verification); RFC 8945 5.3; Windows with UpdateSecurityLevel 256 logs 5774/9505. Not seen on 0.0.15 (2026-12-28).
- F-6: signed ownership refusals are audited only as unsigned "claimed" summary refusals, with no owner named (`results/w12/f6-audit.txt`).
- F-7: after a node restart, a Windows client that reuses its GSS context gets NOTAUTH/BADKEY and does not renegotiate; it recovers only after it drops the context (within about 32 min here) at its next registration. Windows DNS answers a dead context with REFUSED (signed, TSIG error 0, sections echoed) and the client renegotiates at once (`results/ref/tsig-compare.txt`). Seen again on 0.0.15 (2026-12-28), gone on 0.0.16 (2026-12-30).
- Hardened: after the switch the administrator's API token gets 403 `auth.step_up_required` (passkey) on every call; a lab without a passkey can only read through the integration reader.
- F-8: `ConvertTo-DnsServerSecondaryZone` of a directory-integrated zone writes no `MasterServers` value to the registry; at the next DNS service restart or reboot the controller drops the zone (events 500/503). Fix: `Set-DnsServerSecondaryZone -MasterServers` after the conversion, read back from the registry.
- The README's W5 check block always reports every record missing (`$_` inside `switch` is the switch value).
- Lab: SYSVOL was stuck in initial synchronization on both DCs since the 12-04 rollback (tk-start); fixed today by an authoritative sync (`results/sysvol-auth-sync.txt`).
