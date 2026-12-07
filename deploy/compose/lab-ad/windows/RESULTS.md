# Results of the Windows interop lab (E44)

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
| W9 | `UpdateSecurityLevel` 256 and Hardened | **Fail** (F-5); Hardened part passes | `results/w9/`, `captures/w9-*.pcapng`, `captures/w9h-dc1.pcapng` | GPO applied on all four (after the SYSVOL fix). 2 records per DC: signed UDP update answered TC=1 without TSIG, TCP retry NOERROR, but Netlogon 5774 status 9505 (unsecured packet). Hardened at 10:35:19Z (by the operator): file audit sink first (409 audit.export.required without it), dry run and switch both `unbound_tokens_removed` count 0, reader still reads on 8445; dc1 under Hardened: 28 signed NOERROR, no failure. The administrator's API token then gets 403 auth.step_up_required (passkey) on every call |
| W10 | pc1 registers A and PTR as `PC1$` | **Pass** (outside the script path) | `captures/w10-pc1.pcapng`, `results/w10/` | PC1$ claimed A at 09:54:12Z and PTR 30 at 09:11:53Z, signed; joined before the flip, so the join through Tenko is not shown |
| W11 | srv1 claims and refreshes | **Pass** (outside the script path) | `captures/w11-srv1.pcapng`, `results/w11/` | SRV1$ claimed A at 09:57:51Z, PTR 20 at 09:12:31Z; second registration a signed no-op, owner unchanged |
| W12 | pc1 cannot overwrite srv1's PTR | **Pass** on the wire; audit F-6 | `captures/w12-pc1.pcapng`, `results/w12/` | Signed PTR 20 updates REFUSED (signed), PTR unchanged, DNS-Client 8012 x2; audit records them only as unsigned "claimed" summary refusals, no owner named (F-6) |
| W13 | After a node restart: BADKEY, new TKEY, success | dc1 **Pass**; pc1 **Fail** (F-7) | `captures/w13-dc1.pcapng`, `w13-pc1.pcapng`, `w13b-pc1.pcapng`, `results/w13/` | dc1 negotiates per update, so no BADKEY. pc1 reuses its context: NOTAUTH/BADKEY (TSIG error 17, empty MAC), no new TKEY, 8020, two attempts (10:04:49, 10:06:14Z). Without any change pc1's next registration at 10:37:55Z negotiated a new context and succeeded (`captures/w13c-pc1.pcapng`): the dead context was dropped within about 32 min. Dnscache cannot be restarted on Windows 11 |
| W14 | dcdiag and repadmin on both DCs | **Pass** | `results/w14/` | DNS test Auth/Basc/Forw/Del/Dyn/RReg PASS on both as secondaries; replication 0 failures; SYSVOL 4 (after the authoritative sync); DFSREvent and SystemLog fail as known |

## The questions of R120 (from W5, W8 and W13)

| Question | Answer |
|---|---|
| Does Windows send TKEY over TCP only, and its updates over UDP or TCP? | TKEY over TCP only (every capture). Updates over UDP; TCP only as a retry after a TC answer. |
| Which mechanisms does it offer in SPNEGO, and does the negotiation take one TKEY leg? | One leg: TKEY mode 3, error 0, signed answer; Tenko's `tkey continue` stays 0. The SPNEGO mechanism list is in the captures, not decoded here. |
| Does it accept the signed TKEY answer and sign its update on the same context? | Yes: the signed update follows on the same key name without a new TKEY. |
| Does it reuse a context for several updates, and for how long? | Netlogon on the controllers: no, a new context for almost every update (28 TKEY for 29 updates in W5; the same in W8 and W13). The DNS client (pc1, srv1): yes, across registrations minutes apart (pc1 from W12 at 10:01 to W13 at 10:06; srv1 against Windows DNS too). |
| What does it do after BADKEY on a dropped context (W13)? | The Windows 11 DNS client logs 8020 and stops; no new TKEY within 60 s nor on the next manual registration (F-7); a registration about 32 min later negotiated a new context and succeeded. Against Windows DNS, which answers a dead context with REFUSED (signed, error 0, sections echoed), the same client negotiates a new TKEY at once (results/ref/tsig-compare.txt). |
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
Tenko every `dcdiag /test:dns` column passes (Auth, Basc, Forw, Del, Dyn, RReg).

## Findings

- F-1: rc.8 takeover script refuses phase 2: the released Install-TenkoDhcpMirror.ps1 lacks -ComputerName and -SkipDryRun (Assert-TkInstallerContract, release copy line 4177). No scripted takeover can pass phase 2 on rc.8.
- F-2: the GPO "DNS client registration off" is planned for 0 members: the discovery counts DHCP-client members only (srv1, pc1 static).
- F-3: false DHCP-window refusal with an empty policy name: Find-TkSysvolMatch returns `, @(...)`; Find-TkPolicyFinding adds two comma-wrapped arrays, so DhcpStart always holds 2 elements (line 3660/3675/3794).
- No stop after the DNS window: in one sitting the script loops from phase 4 into phase 5 (Invoke-Takeover lines ~6182-6201); the DNS window's typed confirmation stands as the DHCP window's approval for 15 minutes (Confirm-TkSilence line ~5451; security finding).
- The takeover's precondition list does not say that the node needs an A record in the domain zone (the script connects by host name; none existed).
- F-4 (closed): an unsigned UDP update answered with an empty TC=1, rcode 0 (not an unsigned success); the UDP leg is not audited.
- F-5: Tenko answers a TSIG-signed UDP update with an unsigned TC=1 answer (rate limiter slip before key verification); RFC 8945 5.3; Windows with UpdateSecurityLevel 256 logs 5774/9505.
- F-6: signed ownership refusals are audited only as unsigned "claimed" summary refusals, with no owner named (`results/w12/f6-audit.txt`).
- F-7: after a node restart, a Windows client that reuses its GSS context gets NOTAUTH/BADKEY and does not renegotiate; it recovers only after it drops the context (within about 32 min here) at its next registration. Windows DNS answers a dead context with REFUSED (signed, TSIG error 0, sections echoed) and the client renegotiates at once (`results/ref/tsig-compare.txt`).
- Hardened: after the switch the administrator's API token gets 403 `auth.step_up_required` (passkey) on every call; a lab without a passkey can only read through the integration reader.
- F-8: `ConvertTo-DnsServerSecondaryZone` of a directory-integrated zone writes no `MasterServers` value to the registry; at the next DNS service restart or reboot the controller drops the zone (events 500/503). Fix: `Set-DnsServerSecondaryZone -MasterServers` after the conversion, read back from the registry.
- The README's W5 check block always reports every record missing (`$_` inside `switch` is the switch value).
- Lab: SYSVOL was stuck in initial synchronization on both DCs since the 12-04 rollback (tk-start); fixed today by an authoritative sync (`results/sysvol-auth-sync.txt`).
