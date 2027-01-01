# Tenko DDI Migration

Tenko DDI must take over from mixed sources without manual rework: AD-integrated and file-backed Windows DNS, Windows DHCP, BIND, OPNsense, dnsmasq and Pi-hole, Kea and ISC dhcpd, spreadsheets, and NetBox or phpIPAM. This document describes the migration framework: the connector model, the intermediate representation, the `plan` / `apply` / `verify` pipeline, the coexistence modes, the verification method, the exit strategy and the runbooks.

The migration framework ships in Phase 4 (AD integration and migration). Spreadsheet import ships earlier, in Phase 1 (IPAM-11). The requirements are MIG-01 to MIG-18 in [REQUIREMENTS.md](REQUIREMENTS.md); the architecture decision is [ADR 0006](adr/0006-connector-architecture.md). The views and policies model that DNS migration maps onto is described in [ARCHITECTURE.md](ARCHITECTURE.md).

## Principles

- **One connector architecture.** Migration sources, inventory sources and actuators share one framework (ADR 0006, CONN-01).
- **Canonical intermediate representation (IR) plus loss report.** Every source adapter produces the same IR and a report of everything it could not map (MIG-01).
- **AXFR as the universal baseline.** Any authoritative server can hand over its zones; adapters add only what AXFR loses (MIG-02).
- **One pipeline for every source:** `plan → apply → verify`. It runs on the same job engine as every other change in Tenko, so steps, timeouts, rollback and audit are identical (MIG-03, IPAM-17).
- **Coexistence before cut-over.** The old server keeps running while Tenko proves itself, per zone or scope (MIG-04).
- **Parity is proven, not assumed.** Verification replays live queries against both servers and diffs the answers (MIG-05).
- **No lock-in.** Everything Tenko holds can be exported in standard formats (MIG-14 to MIG-16).
- **No AD-backed zone storage mode.** The connector model makes it unnecessary (CON-11).

## Connector architecture

A migration source is an implementation of the `MigrationSource` trait defined in the `tenko-connect` crate (CONN-01). Each source family has an adapter crate following the `tenko-connect-*` pattern: `tenko-connect-windows` for Windows DNS (a placeholder today), and one crate each for BIND, OPNsense, dnsmasq and Kea, all planned. Windows DHCP is no adapter: an exporter script on the DHCP server pushes a mirror of it to the API, and Tenko holds no Windows credential ([ADR 0033](adr/0033-mirrored-sources.md), `deploy/windows/mirror/`). The IR types live in `tenko-core`. The `plan` / `apply` / `verify` pipeline lives in `tenko-migrate` and is the only migration code that writes to Tenko. Adapters only read from their source.

| Component | Crate | Responsibility |
|---|---|---|
| Connector traits | `tenko-connect` | `MigrationSource`, alongside `InventorySource`, `Actuator` and `NetworkController` |
| Source adapters | `tenko-connect-*` | Read a source and produce IR plus a loss report |
| IR types | `tenko-core` | Canonical data model shared by all adapters |
| Pipeline | `tenko-migrate` | `plan`, `apply`, `verify` on top of the adapters |
| Job engine | `tenko-jobs` | Steps, status, timeouts and rollback for every stage |

All source adapters in the migration registry (MIG-06 to MIG-13) are delivered in Phase 4. Proxmox is the exception: it is an inventory source rather than a migration source, and its adapter ships in Phase 1 (CONN-03).

### What the IR carries

The IR must represent everything the sources in the Sources section can supply, so that adapters never have to drop data for lack of a place to put it.

| Area | IR content |
|---|---|
| DNS zones and records | Zones with type; RRsets with ownership (per RRset), aging timestamps (null means static) and tombstones |
| DNS server settings | Forwarders, conditional forwarders, root hints, recursion settings, aging and scavenging settings, Global Query Block List, Response Rate Limiting |
| Views and policies | Zone scopes, client subnets, recursion scopes, Query Resolution Policies (QRPs), BIND views and ACLs, mapped to the Tenko views and policies model (DNS-20) |
| DHCP | Scopes, pools, exclusions, reservations, options at all levels, classes and policies, filters, superscopes, DNS settings, failover relationships, leases |
| IPAM | Networks, VLANs, hosts |

Views and policies deserve a note. A Tenko view is a name, match rules, a zone scope and a weight (ARCHITECTURE.md). The match criteria of a Windows QRP (client subnet, transport protocol, server interface IP, query type, time of day, FQDN) correspond to the match rules of a view; Windows zone scopes map to the zone scope of a view, and BIND `view` and `acl` statements map to views and client subnets. This direct mapping is the reason the views model exists (DNS-20). Any construct without a direct equivalent goes to the loss report.

### Loss report

Every adapter emits, next to the IR, a loss report listing each item that could not be mapped. An entry names the source location (server, zone, scope, file and line, or object path) and the reason. Every loss-report entry must be acknowledged during plan review before `apply` can start. Nothing is dropped silently.

## AXFR as the universal baseline

All authoritative servers can transfer zones: Windows DNS, BIND, PowerDNS, Knot, NSD and Unbound auth zones. A zone transfer therefore gets the record data out of any source without a dedicated adapter (MIG-02).

AXFR alone loses what is not part of the zone data on the wire: record ownership, aging timestamps, forwarders, views and policies, and all DHCP data. Source adapters add exactly that. AXFR-in itself is a DNS-engine feature available from Phase 2 (DNS-09), so the baseline is ready before the Phase 4 adapters.

## Sources

| Source | Data path | Adapter adds | Requirement |
|---|---|---|---|
| Windows DNS, AD-integrated | AXFR, or `Get-DnsServerResourceRecord` | LDAP read of `dnsRecord` in `DomainDnsZones` and `ForestDnsZones`: ownership per RRset, aging timestamps, tombstones. PowerShell remoting (DnsServer module): forwarders, conditional forwarders, root hints, zone scopes, client subnets, recursion scopes, Query Resolution Policies, aging settings, Global Query Block List, RRL | MIG-06 |
| Windows DNS, file-backed | The same cmdlets (they do not distinguish storage), or `%SystemRoot%\System32\dns\*.dns` | The zone file parser reads the Windows mark `[AGE:n]` (dialect `windows`): it decides which A, AAAA and PTR names a computer may claim; the timestamp itself is not kept until aging and scavenging (DNS-29) are built | MIG-07 |
| BIND | AXFR, or zone files (RFC 1035) | `named.conf` parser: `view` becomes Tenko views, `acl` becomes client subnets, plus `forwarders`, `also-notify`, `allow-transfer` and RPZ zones | MIG-09 |
| OPNsense | REST API, or `config.xml` backup | Unbound host and domain overrides, Dnsmasq, ISC dhcpd static maps, Kea subnets and reservations, interfaces and VLANs as IPAM networks, firewall aliases | MIG-10 |
| Proxmox VE | REST API | Proxmox runs no DNS of its own. A DNS server in a VM or container on Proxmox is imported through its own adapter (BIND, dnsmasq, Windows). Proxmox itself is an inventory source: VM and container names, MAC addresses, IP addresses via the guest agent, SDN vnets. Later, a NetBox-compatible API lets Proxmox SDN use Tenko as its IPAM plugin | CONN-03, CONN-17 |
| dnsmasq / Pi-hole | Config files and `/etc/hosts` | `dhcp-host`, `address=`, `host-record`, blocklists (imported as RPZ) | MIG-11 |
| Kea / ISC dhcpd | Kea JSON plus lease file or database; `dhcpd.conf` plus `dhcpd.leases` | Subnets, pools, reservations, classes, options | MIG-12 |
| Windows DHCP | The exporter of `deploy/windows/mirror/`, scheduled on the DHCP server, runs the `Get-DhcpServerv4*` cmdlets and pushes the mirror every minute to `PUT /migrate/mirrors/{id}/snapshot`; `Export-DhcpServer` stays the manual backup | Scopes, reservations, options at all levels, policies, filters, superscopes, DNS settings, failover relationships, mapped to a Tenko pair (the shared secret is neither exported nor needed) | MIG-08 |
| Generic | CSV or Excel (an existing IPAM spreadsheet, Phase 1), hosts files, NetBox and phpIPAM APIs | Hosts, networks and addresses from the foreign inventory | IPAM-11, MIG-13 |

### Windows DNS (both storage modes)

The `Get-DnsServer*` cmdlets do not distinguish between AD-integrated and file-backed zones, so the PowerShell path is identical for both and yields the same server settings, policies and records (Appendix A). The storage mode only changes what else is available:

- **AD-integrated zones** additionally expose, through LDAP, per-RRset ownership (record owner ACLs, which the cmdlets do not return; see Known non-exportable data), aging timestamps and tombstones. Ownership feeds the per-RRset ownership model used for secure updates (DNS-28). Today Tenko keeps the owners of names in its own table, set by secure updates, by a computer claiming an imported name and by an administrator ([dns.md](dns.md) section 13.12); the LDAP read stays with the later Windows DNS adapter.
- **File-backed zones** can be read either through the cmdlets or by parsing the `.dns` files directly. The parser reads `[AGE:n]` to decide which names may be claimed; the timestamps are not stored until aging (DNS-29) is built (MIG-07). File-backed zones have no per-record ACLs.

Query Resolution Policies require Windows Server 2016 or later. Older servers have no QRPs or zone scopes to migrate.

### Windows DHCP

Windows DHCP failover is a proprietary protocol and is not interoperable with any other implementation (CON-05). Tenko therefore cannot join a Windows failover relationship. The planned Windows takeover does not split scopes: it makes the Windows DHCP servers silent first and enables Tenko's scopes after. It never deactivates a Windows scope, since a deactivated scope refuses its clients' renewals ([windows-takeover-plan.md](plans/windows-takeover-plan.md), section 2.17). Its silence step is built but not yet reachable: the silencing notice sets one deadline for every scope of the window, the notice is refused before Windows is told to be silent when the window's commit could exceed the store's largest write (409 `migrate.takeover.budget`, `reason` `size`, naming the size, the limit and the large parts) or when a scope or zone of the window changed since step 1, also while the notice runs (409 `migrate.takeover.state`, `reason` `changed`, naming the scope's network or the zone's name; cancel the window and start it again; the silence call's commit names such a row written after the notice the same way); the silence call enables the window's scopes only on two quiet pushes of every bound server after the notice that show no lease granted or extended, and records its commit as `migrate.takeover.silence` with the person's note (at most 4,096 bytes, no hidden characters); at the deadline every scope of the window is rolled back; no route calls the step yet. The Windows failover relationship is to be read into the IR and re-created as a Tenko pair once failover pairs exist (DHCP-12, Slice 12); its shared secret is not recreated, because the pair channel is mutually authenticated TLS between enrolled nodes and needs none (ADR 0025).

The source is a **mirror** ([ADR 0033](adr/0033-mirrored-sources.md)): Tenko is pushed to and never connects to Windows.

1. **Create the mirror** on the connectors page (New mirror) or with `tenko migrate mirror create <name> --source <address>`, signed in as an administrator within the last five minutes. The name is shown only: up to 64 characters, spaces allowed, and two mirrors may share it (the CLI then asks for the id); the mirror's service account is `mirror-<id>`. The source addresses are the addresses or networks the DHCP server pushes from: a push from anywhere else is refused like an unknown token (401) and audited as `auth.token.source_refused`. Without them the token is accepted from anywhere, which the Hardened profile refuses, also when a mirror is enabled or its token replaced; a mirror created without them before a switch to Hardened has its pushes refused the same way, and the system status names it (`migrate.mirror.unbound`) until its token is replaced with prefixes. A network is at least a /16 (IPv4) or a /48 (IPv6), so that the list binds the token to something. Behind a reverse proxy, configure the proxy as trusted (`[tls] trusted_proxies`), or the binding sees the proxy's address instead of the DHCP server's. An installation holds at most 32 mirrors (409 `migrate.mirror.limit`); the card shows the end of each mirror's id beside its name, and the findings name the mirrors by name and that short id, since two mirrors may share a name. The answer shows the token once, with the SHA-256 fingerprint of Tenko's certificate authority root; the token's only right is the push of this mirror, and it expires within the profile's token lifetime (365 days under Home). The mirror's Settings tab shows the controller URL, the mirror id and the fingerprint as text; it shows no command line, since an administrator never runs text a node produced. Compare the fingerprint with the one the node's own console shows: as root on the node, `env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- openssl x509 -in /var/lib/tenko/tls/ca-root.pem -noout -fingerprint -sha256 </dev/null 2>&1 | tr -cd '\n[:print:]'` prints it at any time, and every start prints it below `internal CA root (install it on admin clients)`.
2. **Install the exporter** on the DHCP server as `deploy/windows/mirror/README.md` says: the two scripts come from the repository at the tag of the release the controller runs, and the README's install command is typed with the three values. It runs every minute with an account that may only read DHCP, and its first run (`-Once`) prints what it would send. The mirror is bound to the server its first push names; a push naming another server is refused (409 `migrate.mirror.source`) until the token is replaced.
3. **Watch the card.** The mirror's card on the connectors page shows the time since the last push and the last change, the sequence, the counts of scopes, reservations and leases, the server and the exporter's version, and the open losses. It turns stale after three missed intervals (180 s by default) and the system status carries `migrate.mirror.stale`; `migrate.mirror.token_expiring` comes fourteen days before the token's end, and a new token from the Settings tab (or `tenko migrate mirror token <name>`) stops the old one at once.
4. **Acknowledge the losses** on the Losses tab (or `tenko migrate mirror losses`, then `ack --sequence <the sequence it printed>`): every policy, superscope, failover relationship, scope delay and lease in a state the mirror does not carry is listed with its source location (the codes are `tenko_core::migrate::losses`). The MAC filters are carried: the entries of the lists that are on, and with the allow list on every scope restricted to it, as Windows serves only the clients it lists; what Tenko cannot enforce alike is a loss of its own, a filter entry that is no MAC address pattern (`migrate.loss.filter`) and a reservation the allow list does not list (`migrate.loss.filter_reservation`: Tenko serves a reservation on a restricted scope whatever the allow list says). Option 51 and option 81 are settings Windows stores as options (the lease time; the DNS update settings, read from `Get-DhcpServerv4DnsSetting`) and are not carried as options. An entry whose location names an address belongs to the scope that holds it; one that names none (a policy by its name) belongs to every scope. An acknowledgment holds for the report that was read: when a newer snapshot came in meanwhile it is refused (409 `migrate.mirror.snapshot_moved`) and the report is read again. It holds while the entry recurs unchanged and lapses when it changes. To acknowledge a policy is to accept that its clients lose it at the commit: read what it gives them first ("Check these by eye" below).
5. **Read the diff** of each scope on the Scopes tab (or `tenko migrate diff <mirror> <cidr>`): the IPAM prefix, the pools, the exclusions, the lease time, the options at the server, scope and reservation level, the reservations by address and by Windows' key (the client identifier without its type octet, else the MAC address), the DDNS settings and the MAC filters (the scope's restriction and the entries Tenko's server-wide filters lack; an allow entry of Tenko's own on a restricted scope is a decision of yours), each row saying what the prepare would do (create, update, remove, or a decision of yours: when a person's host, interface or address holds the reservation's address or client, or when Tenko's server options already set a code the mirror sets differently). An empty diff means Tenko's scope agrees with the configuration the mirror stored. A change on the source shows within one interval. After 30 changes in a row (a change in every minute for about half an hour at the default interval), the next ones show at most ten minutes and one interval late, each with every change made meanwhile; `tenko migrate mirror show <name>` says how many changes can still show at once (`changes left`, of 30) and, on the controller that took the waiting change, when it is stored at the earliest (`change due`). The mirror's card on the connectors page and on the Scopes tab shows both too: the changes it can still store at once, and a notice with the time while a change waits. While the node's clock guard holds its clock no time can be given: the notice says the change waits for the clock, and `change due` reads `held until the clock is trusted`.
6. **Pair the two mirrors of a failover relationship** on either mirror's Settings tab (`PATCH /migrate/mirrors/{id}` with `partner`, an administrator's session): both mirrors are paired in one write, and `null` takes the pair apart on both. A mirror cannot be its own partner, a mirror that does not exist cannot be one, and a mirror paired with another cannot join a second pair (409 `migrate.mirror.partner`). The pair is what you choose: the two servers name each other differently in their relationship. The diff of a paired mirror adds rows of kind `partner` for every configuration difference of the scope between the two mirrors' latest snapshots (pools, exclusions, lease time, options at every level, reservations, DDNS, filters), each for you to decide: Windows copies neither a scope's state nor a new reservation to the partner by itself, so such differences are normal. After a takeover the servers are silent and a stale mirror is the expected state. Three findings watch the takeover of each scope. The node that makes them judges both sides: Tenko's side from the stored records and its own DHCP role, Windows' side from the pushes that node itself accepted (the node that answers the status request, and each node's metrics timer for the gauge), so two nodes can judge differently. `migrate.takeover.both_silent` comes 120 s after Tenko's side of the scope went off (from the silencing notice, a rollback, a revert, or a scope Tenko does not serve after the commit) while no push proves that Windows answers it again, a warning to review while the window is open before its deadline and an error otherwise, its `case` naming the cause and its `evidence` each mirror's latest push on this node, by the mirror's name; a push proves the restore only while it is no older than the mirror's freshness limit, and after the commit the finding also ends when the run is closed, unless a revert of the scope runs, has failed or was canceled (below); `migrate.mirror.scope_active` (an error) on a push after the takeover that shows an interface of the scope bound (case `window` during the window, once every mirror of the scope shows it, `two_answer` while Tenko serves) or whose bindings were not read while Tenko serves (`unread`); `migrate.takeover.not_stopped` (a warning) on a push received more than 600 s after the commit. The node serves a scope only while its DHCP role has an IPv4 listener that leases, a `relay` or `direct` entry of `[dhcp] listen` with an IPv4 address; a DHCPv6 listener and a proxy DHCP listener (`[dhcp] proxy`) give a client of the scope no address and do not count. The start, the notice and the silence call of a window ask the same of the node that answers them, and are refused while its DHCP role has no such listener or is still starting (409 `migrate.takeover.running`, `params.reason` `role`), the start only while it has a scope left to start: set the listener and restart the node before the window. Neither the calls nor the findings check that the listener reaches the scope's network: a scope on the node's own link needs a `direct` listener on that link, unless a relay agent forwards it, and every other scope needs a relay agent that sends to the node. In a cluster each controller judges its own DHCP role, so one whose DHCP role has no such listener reports the scope as not served, and refuses the window's calls, also while another controller serves DHCPv4: read the finding on the node that leases, and send the window's calls to it. A missing push never counts as silence, and a restart of the node forgets the pushes until each mirror pushes again.

   While the error `migrate.findings.unread` stands in the system status, that node could not read these findings and judges none of them, nor the other findings about the mirrors. A finding that is gone then may still stand: do not take its absence as a good sign. The node's log says why the read failed, and the next good read has the findings back.

**Reservations before the takeover.** The prepare writes each reservation of the scope as a `reserved` host keyed by Windows' key S, the client identifier without its type octet, else the MAC address ([dhcp.md](dhcp.md) section 12.1). The takeover's first step refuses with 409 `migrate.takeover.diff` while a reservation row of the diff is `create`, or `update` with an address Tenko does not serve to that client, naming their addresses, or a decision, naming the first item. An `update` row that changes only the name or the description passes, and Tenko keeps the earlier text; a row to remove does not block. Such a row is the run's own reservation that Windows no longer has: until the scope is prepared again, Tenko keeps serving it once the scope is switched on, so prepare the scope again before the takeover. Prepare the scope again for the create and update rows. A run whose window was started prepares nothing more: then the refusal says what to do. The prepare writes only the run's own hosts, interfaces and addresses, never a person's. A decision row stops the prepare of the whole scope until you settle it, and its reason says what to do in one of two forms:

- `delete address R: its DNS name (and the records IPAM made from it), description, tags and custom fields go; the host and interface stay; the prepare then writes the reservation`, where R is the reservation's address. It comes when address R is a person's and no person's interface holds S: on no interface (the text then leaves out the host and interface), on an interface of another identity or of none, or on the run's earlier row whose address a person changed; also when the run's own host holds S at another address. Delete address R in IPAM: that changes the address alone (DNS records written by hand stay), and the next prepare creates its own row or converts the run's.
- `interface "I" of host "H" holds the client's key as its <identity>; <why>; <edit>; do not create a prefix or scope for this network`, when a person's interface holds S. The edit is one ordinary IPAM change: create address R on that interface (where a prefix contains R; else remove that identity from the interface, which also changes its other reservations); bind address R to it; set the host's mode to `reserved`, which also reserves its other addresses that lie in scopes, or set address R active; or, for an interface keyed by a client identifier, set MAC address S and clear the client identifier when S has six octets, else clear the client identifier and delete address R. A changed identity also changes the interface's other reservations. Do not create the prefix or the scope yourself: the prepare creates them, and refuses a prefix or a scope it did not create.

When the interface that holds S already reserves another address of the scope (in the default VRF) that stays, or would once its row is converted or kept or its edit made (a `static` host counts as if it were `reserved`), the row is a decision of case 5 instead: Tenko would hold two reservations of one client in one scope, and serves only one. Its reason names the interface, the host and the other addresses (at most 20), says "reserves" for a `reserved` host and "would reserve" for another, and gives the edit: `delete or unbind address X`.

A person's `reserved` host whose interface holds S as Windows' key, or as MAC address S alone, with address R active or planned, is kept with no row. A row keyed by MAC address, a person's or the run's row of an earlier build that is not converted, misses a client that sends option 61 with S from another hardware address, and a request without option 61 whose hardware type is not Ethernet, both of which Windows served. A person's row keyed by a client identifier is a decision: Tenko serves it only to requests that carry that identifier with its own type octet, while Windows served S with any type octet and without option 61.

A change of S that Windows makes after the current sitting wrote the run's row is not written by that sitting, which never rewrites what it wrote itself: the prepare leaves the row as it is, and the diff shows it as `update` with the note "waits for a later sitting: approve a new sitting". The takeover's first step refuses that address while Tenko would not serve it to the client.

The reserved hosts the prepare wrote outlive the run: closing a run, done or abandoned, deletes its record and plan, not its hosts, and Tenko serves them, keyed by Windows' key, once their scope is switched on. Remove a prepared scope that will not be taken over (`DELETE /api/v1/migrate/runs/{id}/scopes/{cidr}`) before you close the run: it deletes the run's own reservations of the network first. A scope already switched on is never prepared again, so the rows an earlier pre-release wrote there keep their earlier form ([dhcp.md](dhcp.md) section 12.1). A run's row of an earlier build keyed by MAC address S is converted only when the run made and last changed its host, its interface and address R; a row a person changed stays a MAC row, with the limit above. A run's row of an earlier pre-release whose client identifier is S itself, which no client presents, is the run's only while the run made and last changed its host and its interface; a person's change of either, or of address R, makes it a decision row that says to delete address R. Then the prepare converts the run's row, or, when a person changed its host or interface, writes a new one under Windows' name for it when no host holds that name, else under a name made from its address. Known residual: a prefix that adopts an address stamps it as the run's, so a person's earlier edit of a run address reads as the run's, and the prepare may then update or delete that address with its DNS name.

**What Tenko must serve as Windows does.** The prepare writes the scope's range, exclusions, lease time, DNS settings and reservations. It writes no option, no MAC filter, no policy and no zone setting: a person sets them. The takeover's first step builds what Tenko's DHCP server would serve with the scope switched on, and refuses the scope while a client would get something else than from Windows, or while a policy of Tenko's is switched on for it. The notice checks again before a Windows server is told to stop. The refusal names what is wrong, what to do about it and how to go on; this guide does not repeat that. The calls it names are under `/api/v1`, and the identifiers in them are Tenko's own, not the network: `{prefix}` is in the answer of `GET /api/v1/dhcp/scopes`, `{range}` in that of `GET /api/v1/dhcp/pools` and `{interface}` in that of `GET /api/v1/dhcp/reservations`. The job's page shows the text, and the job (`GET /api/v1/jobs/{id}`) also the params, for `migrate.takeover.diff` the rows in `item` (the first 20) and their number in `count`, for `migrate.takeover.zone` the `zone` and the `reason`.

| Named | Refused while |
|---|---|
| `prefix`, `authoritative` | The network is wider than a /16; or Tenko's scope would refuse the addresses of other networks |
| `pool 192.0.2.50-192.0.2.60`, `exclusion 192.0.2.55-192.0.2.56` | The scope's ranges or exclusions are not Windows' ones |
| `lease_secs`, `pool:lease_secs` | The default or the maximum lease time of the scope, or of a pool, is not Windows' lease time, or the minimum is longer |
| `pool:classes`, `pool:6` | A pool admits some classes only, or has an option: Windows has no such level |
| `classes`, `server_id`, `shared_network` | The scope admits some classes only, answers under a server identifier of its own, or is in a shared network while Windows reports no superscope |
| `server:6`, `scope:6`, `192.0.2.10:6` (the option of a reservation) | A client gets another value of the option from Tenko, or gets it from one side alone. The most specific level counts, so an option Windows gives on the server passes when Tenko gives the same value on the scope, unless Tenko's server level holds another value of that option. Windows answers a client that asks for 249 with the routes of 121 when it has no 249 of its own, so 249 is compared with those. A value of a vendor class of Tenko's that a client would get counts as option 43. An option that only Tenko's server level or shared network gives is refused when it routes (3, 108, 121, 249), or when it is the domain (15) that chooses the zone of the names |
| `policy:<name>`, `server:policy:<name>` | A policy of the scope, or of Tenko's server level, is switched on, whatever it does and whether or not Windows has one. The push does not say what Windows' policies give, so there is nothing to compare it with |
| `restricted` | The scope serves only the MAC addresses of the allow list on one side alone |
| `deny 00:00:5e:00:53:20`, and `allow ...` when Windows restricts the scope | Tenko's filters lack the entry |
| `ddns` | Windows updates DNS for the scope, and the DDNS settings of Tenko's scope are off or not the same; or Tenko's scope has no `forward_zone` while Windows writes the names under a DNS suffix of its own, or gives the scope no option 15 and writes each name in the domain that the client itself sends; or the scope's `forward_zone` is another zone than the one of Windows' option 15. The clients would lose their names there |
| `active` | The scope is active on neither Windows server |
| `192.0.2.10` | Tenko would not give the reserved address to the client Windows reserves it for |
| A zone, `not_primary` | The zone the scope's names go to (its `forward_zone`, else the domain of option 15) is missing or not a primary zone of Tenko, or option 15 is no domain name (a space in it, or empty); or the zone that answers the network's reverse names, or a reverse zone of the plan that covers the network, is not a primary zone of Tenko |
| A zone, `not_flipped` | The run's domain is a primary zone, but the run did not make it so |
| A zone, `no_dhcp_updates` | The zone the scope's names or PTR records go to takes no DHCP updates; under the profiles Standard and Hardened no zone does until it is told to ([dhcp.md](dhcp.md) section 13.1) |

A row that the diff leaves to a person (`decide`) is refused as well, one row at a time: a difference between the two partners, an option for a class (`server:43@<class>`), another value on Tenko's server level than on Windows' server, an option whose code has no definition in Tenko, an entry to allow that only Tenko has on a restricted scope, and a reservation, whose `reason` says what stands in the way.

Tenko's scope cannot be changed while a job of the window is open, and a run with a window prepares nothing more. Set everything the diff lists before the window. Only a zone of the plan waits: the takeover script's DNS window refuses one that a person changed before it, so change it when that window has run and a refusal names it. Keep options such as the DNS servers (6) as Windows gives them until the takeover is done, and change them on Tenko's scope afterwards.

**Check these by eye.** Nothing refuses these. Read the list before a Windows server is told to stop.

Names:

- A network for which the plan has no reverse zone: Tenko writes no reverse names there.
- A reverse zone of the plan that delegates the network's names to another server, or sends them elsewhere with a DNAME or a CNAME: Tenko writes no reverse names there either, and those Windows wrote go stale.
- A network with neither option 15 nor a `forward_zone`, where Windows updates no DNS: its clients get addresses and no names.
- Option 15 that names another zone than the AD domain: a client that has its name in the AD domain loses it there at its first renewal and gets one in the scope's zone.
- Windows writes the names under a DNS suffix of its own (the Losses tab names it): Tenko cannot compare it. Check that `forward_zone` is the zone of that suffix.
- A name that Windows wrote without a DHCID record, which is every name of a network without Name Protection (the diff shows `conflict` `replace` for Windows): Tenko takes none of them over (`migrate.skip.no_dhcid`), and under every profile they keep the address they have.
- The DNS settings of a single reservation in Windows (updates off, or a suffix of its own): the push does not carry them, and Tenko uses the scope's for that client.
- The TTL of the names: Tenko uses its own, not Windows'.
- Windows does not update DNS for the network and Tenko does: Tenko starts to write names there.
- A Windows server whose push holds no DNS setting for the scope: nothing is compared.
- Under the profile Hardened, Tenko never replaces a name that another client holds, whatever Windows did.
- A domain (option 15) on a reservation: Tenko writes that client's name in the scope's zone.
- Addresses IPAM names: IPAM's name stands, not the client's.
- A client whose name in Windows is no host name, for example with an underscore or a space (`ESP_3A1F2B`): Tenko never writes such a name, so the record keeps what Windows wrote, with the address the client had. A name outside the AD domain is left the same way, and Tenko writes the client's first label in the scope's zone instead, where under `conflict` `replace` it takes a name over that another client's lease holds. With `refuse_foreign` on the scope it writes no such name; the check leaves that setting to you. The list of skipped items does not name either of them.
- Names left as they are. A network whose names Tenko will not write (DNS updates off; or, where Windows updates no DNS, no domain) keeps the names Windows wrote; so do the names above, the names the adoption skipped, and names in a zone outside the plan. No renewal changes them. `POST /api/v1/dns/zones/{id}/release` with `dry_run` true lists and counts those of a zone that Windows wrote with a DHCID record. With `delete` true it removes every one of them in the whole zone, also the names of clients that are still there and of other networks: read the dry run first, and do it only between the commit and the script's finish. Before the commit it takes the names the takeover is about to take over; the finish turns those that are left into ordinary records, and then the dry run lists none.
- When you want no names in a network whose names Tenko takes over, turn them off after the takeover. Before it, do so only where the refusal says it.

Answers:

- An option whose value in Windows Tenko cannot read: a text with letters outside ASCII (Windows sends one octet for each, Tenko UTF-8, though both look the same); an empty text (Windows sends one zero octet, Tenko cannot); several strings; a search list (119) that is written as text or compressed; a value of another type than its definition. It is refused only while Tenko lacks the option; once Tenko's scope holds a value, or for a value of a reservation that reservation, the row stays in the diff and passes. A value from a level above does not count for it.
- An option of Tenko's catalog that Windows defines with another type (150 as a text, for example): it passes once it is set, and the two sides of its row can look the same. Compare the types.
- An option whose definition was made anew in Windows, a code below 128 that somebody defined there, and one that Tenko's catalog lacks (22, 24, 25, 35, 38 and 45, for example): Windows keeps the type a value was set with, and the push does not carry it. Compare the `Type` of each such value (`Get-DhcpServerv4OptionValue`) with the type of the option in Tenko.
- An option 43 that is not of a class: Windows sends it also to a client that does not ask for it, Tenko only when it is asked (option 55). Check the devices that find their controller by it.
- An option that only Tenko's server level or shared network gives, except those the table names.
- The policies of Windows. Tenko takes none of them over: each is an entry of the Losses tab, on every mirror that has it, and the window does not start while one is open. From the commit, the clients of such a policy get the options, the lease time and the DNS settings of the scope. They keep their addresses, but an address in the range of a policy can then go to any client: change a firewall rule that rests on such a range before the window.
- A policy of Windows with a lease time under 23 minutes: the time for which neither server answers is bounded by the lease time of the scope, not by that of the policy, so its clients can be without an address for some minutes.
- A policy that a network needs. Read it before the window, on both partners, since these commands do not answer when the DHCP Server service is stopped: `Get-DhcpServerv4Policy`, `Get-DhcpServerv4PolicyIPRange`, `Get-DhcpServerv4OptionValue` with `-PolicyName` and `-All`, and `Get-DhcpServerv4DnsSetting` with `-PolicyName`, each also with `-ScopeId` for a policy of a scope; and `ActivatePolicies` of the scope (`Get-DhcpServerv4Scope`) and of the server (`Get-DhcpServerSetting`). Where it is false, Windows enforces no policy of that level, not even one that the Losses tab shows as enabled. Microsoft's pages on these commands do not say whether the server's state also stops the policies of a scope. Make the policy on Tenko's scope before the window, switched off (`enabled` false), and switch it on after the commit, never between the notice and the commit. A client that renews or starts before you switch it on keeps the scope's settings until its next renewal or restart. Where that cannot be accepted, wait with the takeover: the window stops the whole Windows server. Nothing compares the policy with Windows', before the window or after the commit.
- The range of a policy of Tenko's, once the policy is on. It counts also for the clients that the policy does not match: they lose an address inside the range, and the policy's clients lose one outside it, unless the address is reserved for them. Tenko does not renew such an address. The client has it until its lease ends at the latest, and then gets another one; a client of the policy gets none while the range is full. A policy has one range, and of several policies that match a client only the first range counts for it.
- Options that Tenko's server answers by itself, 97 and 118 among them, and the times T1 and T2 (58 and 59).
- A client that asks for a shorter lease than the scope's: Windows gives it the shorter time, Tenko as prepared the scope's, so in a small and busy network an address stays taken longer.
- A lease time (option 51) that Windows sets on a reservation or for a class of clients: the push does not carry it, and those clients get the scope's.
- The next server and the boot file.

Clients and addresses:

- Whether the clients reach Tenko: a scope behind a relay that has no relay entry in Tenko passes.
- Other scopes of the same shared network may serve these clients. For each request the policies of the scope that it selects count ([dhcp.md](dhcp.md) section 9.1), not those of the scope that the client's address is in: a policy of another scope can reach a client at an address of this network. The range of a scope's policy goes only to requests that select that scope.
- BOOTP clients.
- Tenko's own entries to deny: the diff has no row for them.
- The leases the adoption skipped (`GET /api/v1/migrate/runs/{id}/skipped`), those outside the ranges Tenko leases from (`migrate.skip.outside_pool`) among them. Such a client keeps its address until its lease ends and then gets another one, and its name keeps the old one until it is released. Do not free such an address in IPAM before that lease has ended: Tenko could give it to a second client.
- A reservation that only Tenko has, and one that was renamed or described anew in Windows after the prepare: Tenko keeps the earlier name and description. One that Windows has dropped goes before the window: prepare the scope again, which deletes the run's own, and delete one that a person made. Otherwise a client that Windows gives that address after the adoption stops the commit.
- Ranges and hosts of IPAM inside the scope's range: Tenko leases none of their addresses. Exclude them in Windows too before the window. When Windows gives a client one of them after the adoption, the commit skips that lease as well: its answer counts it (`leases_skipped`), and only the audit names it. Read `skipped_new` in the commit's record `migrate.takeover.silence` after the window: the number of these leases and the first 20 addresses. The records `migrate.takeover.adopt` name each one.
- Conflict detection: whether the server probes an address before it leases it.
- Tenko's limits per MAC address and per scope, which Windows does not have: a bridge that sends its clients' requests from one MAC address gets addresses for 16 of them, 8 under Hardened (`leases_per_mac`, [dhcp.md](dhcp.md) section 14.9).

From the start of the window to the commit, change no server option, filter, policy, DHCP setting or range, and no zone, host, address or reservation of these networks, in Windows or in Tenko. The commit does not judge them again, and an address given to another host in that time can stop it while Windows is already silent. Tenko can make such a host itself: where the adoption policy of one of these networks adopts discovered devices with another `host_mode` than `dynamic`, set the network to `manual` before the window (`PUT /api/v1/prefixes/{id}/adoption`, [reconciliation.md](reconciliation.md) section 6).

What the push refuses, each with its code: any token but the mirror's own, and a session (403 `auth.forbidden`), a token replaced while the push's body was arriving (401 `auth.unauthenticated`), a disabled mirror (403 `migrate.mirror.disabled`), a sequence not above the last one accepted from the current token (409 `migrate.mirror.sequence`, the last one in `params.last`; a new token starts a new series), a server other than the one the mirror is bound to (409 `migrate.mirror.source`), a body above 8 MiB on the wire or 32 MiB after gzip (413 `migrate.mirror.too_large`), more than 1,000 scopes, 10,000 reservations or 20,000 leases (the reason names the count), more than 102,000 list items (twice the scopes, reservations, leases, loss entries and MAC filters a snapshot may hold), a nesting deeper than 32 levels, a string longer than 48 KiB, a text with a control character or a format character that hides or reorders text (the reason names it, as `U+202E`) or an envelope that does not validate otherwise, with the JSON path of the first error (422 `migrate.mirror.invalid`), and a push sooner than 10 s after the previous one (429 `migrate.mirror.rate` with `Retry-After`). The body is read whole first, within the server's deadline for request bodies (408 `sys.body_timeout`). Once it is read, a node decodes one push at a time, which takes at most 146 MiB of memory; a push that waits 2 s for it gets the same 429 with `Retry-After: 2`. One push of a mirror is in flight on a controller at a time, and the next one gets 429 until it ends, so the bodies arriving hold at most 8 MiB per mirror and 256 MiB over 32 mirrors, and all pushes together at most 402 MiB of a node. The reads that decode a stored snapshot (the snapshot, the losses, their acknowledgment and the diff) run one at a time per node, wait at most 2 s for it and are otherwise answered 429 `migrate.mirror.busy` with `Retry-After`; they hold at most 292 MiB, so the mirrors take at most 694 MiB of a node. A push whose configuration changed (a scope that turned inactive among it) is stored at once and audited while the mirror's reserve lasts: 30 changes in a row, and one more for every ten minutes since, so it is full again after five quiet hours. Past the reserve the push is answered as changed, and the first push after the refill whose configuration still differs stores it with every change made meanwhile; nothing is lost while the exporter keeps pushing, and a change undone before it is stored is never stored or audited. The reserve is kept on the mirror, so it counts the same on every controller and across restarts, and replacing the token fills it again. A controller whose clock guard holds its clock (`sys.clock.jumped`, `sys.clock.held`) stores no changed configuration until the clock is trusted again. A controller that stored a change while its clock was far ahead holds the next changes after its clock is corrected; the hold ends by itself as the clock catches up with the time stored on the mirror (with a full reserve before: none after a correction of up to four hours and forty minutes, about 19 hours 20 minutes after one of a day), or at once when the token is replaced; changed leases alone are stored at most every ten minutes without an audit record, and the mirror's `stored_sequence` and `stored_at` say which push the stored leases are from.

**A mirror stuck on 409.** When every push is refused with 409 `migrate.mirror.sequence` and the exporter's log says that the controller holds the largest sequence there is, the mirror's token pushed a sequence no push can follow, by mistake or because someone else holds the token. Replace the token (Settings tab, or `tenko migrate mirror token <name> --source <address>`): the new token starts a new series and the old one stops at once, also for a push still in flight. Then run `Install-TenkoDhcpMirror.ps1` on the server again with `-PromptToken` and the new token; the exporter's first run under the new token starts its own series too. A refused push keeps nothing and is audited as `migrate.mirror.refuse` with its code at most once a minute; a body cut by the deadline is audited as `sys.body_timeout`. Deleting the mirror deletes its snapshot, its acknowledgments, its service account and its token. Delete the mirror first, then remove the scheduled task on the server (`Install-TenkoDhcpMirror.ps1 -Remove`): while a takeover needs the mirror, the delete is judged on the exporter's latest push, and a removed task makes that push grow old. The plain delete (`DELETE /migrate/mirrors/{id}`) is refused with 409 `migrate.mirror.unrestored` while the newest takeover row of a scope that names the mirror (or its partner) is neither served by Tenko, as the findings judge it, nor proven restored on Windows by a fresh push of every mirror of the scope; `params.reason` is `not_judged` (this node cannot tell whether Tenko serves the scope), `evidence` (no push restores it) or `stale` (the push that restores it is older than the mirror's freshness limit: let the exporter push again). To delete it anyway, an administrator's session signed in within the last five minutes uses `POST /migrate/mirrors/{id}/delete` with `{"reason": "..."}` (1 to 4,096 bytes after trimming, no control or hidden character); it is audited as `migrate.mirror.delete` with the reason (`override`) and the takeovers it passed (`unrestored`). A token and a takeover script's session are refused. With no mirror of the row left, `both_silent` ends for a stuck row, a rollback and a revert; it stays while the window is open, rolls back, or Tenko does not serve a committed scope, until a person deletes the scope of a failed revert.

## Pipeline: plan, apply, verify

The same three stages run for every source (MIG-03). Each stage is a job on the job engine, so its steps, status, timeouts and rollback are visible in the UI and the API (IPAM-17, API-05). The CLI will mirror the stages (`tenko migrate plan`, `apply`, `verify`; planned). Today `tenko migrate` holds the commands `mirror`, `diff` and `prepare` of the Windows takeover; the takeover and its revert are API calls only. The server starts, notices, commits and reverts a run's window only on a node that runs both the DHCP and the DNS module. Without the DNS module those calls answer 501 `sys.not_implemented`, the revert only of a takeover that is not over; without the DHCP module their paths do not exist (404 `sys.route_not_found`). The revert of a committed window (`POST /migrate/takeovers/{id}/revert`) switches Tenko's scopes of the window off and then marks its takeovers `reverted`, after which Tenko refuses to switch these scopes on or to delete them. It starts no Windows server, and no script does yet, so it is sent last, when Windows serves every scope of the window. [The takeover script's README](../deploy/windows/takeover/README.md), "Going back by hand", is the one home of the acts: one path for every state of Tenko and Windows, which a refused revert and the finding of a failed one name. It stops Tenko's DHCP before Windows is turned on, so all of Tenko's networks have no DHCP server for a while; the README says how long to announce. Sent earlier, the revert leaves these scopes without a DHCP server from its first step until Windows answers, also when it fails or is canceled later, for as long as they are off. A revert refused at its first step, or canceled before that step wrote, leaves the scopes as they were; any other that fails or is canceled leaves them off, except one that was switched on while the job ran. The request names the state of the takeover the person reviewed (`expect_state`), and is refused (`moved`) when the takeover is in another one. A window is refused (`no_mirror`) when one of its records has no mirror left, and (`migrate.takeover.scope_enabled`) while another Tenko scope answers addresses of one of its networks. After a revert that failed or was canceled, `both_silent` shows the case `revert_failed` at once, as an error, while Tenko does not serve the scope and the pushes do not prove that Windows answers it, and the run's close does not end it; while another Tenko scope answers the network, it shows `overlap` in its place. With no mirror left it stays until the scope is deleted in Tenko. Not built yet: once the run of a reverted takeover is closed, Tenko cannot serve its networks again, since a new run is refused them and their scopes are neither switched on nor deleted; after a revert that failed or was canceled, nothing stops a person from switching a scope of the window on again, or from creating a deleted one again switched on, while the Windows DHCP server may serve it too; the takeover script does not yet write the leases Tenko granted back to the Windows DHCP server (`GET /dhcp/leases` lists them, also while the scopes are off; `GET /migrate/takeovers/{id}/leases` only once the takeover is `reverted`, when Windows serves already); and the revert's 120 s wait is a first value that a measurement on a real network will set. Do not switch either module off, or upgrade, while a window is open: the module switch and an install from the UI refuse while a takeover, revert or restore job is open, a start that has a scope left to start, a notice and a silence call are refused while the stored modules lack either module, while an installed update waits for its restart or its confirmation, and while the node does not run both the dhcp and the dns role or its dhcp role has no IPv4 listener that leases ("Windows DHCP" above, step 6), and a node started without them rolls those jobs back without their compensation. A package or an installer does not check: cancel the window first ([upgrades.md](upgrades.md) section 7.1).

| Stage | Command | What it does | Output |
|---|---|---|---|
| `plan` | `tenko migrate plan` | Reads the source through its adapter into IR, then computes a dry-run diff of the IR against the current Tenko state | Diff, loss report |
| `apply` | `tenko migrate apply` | Writes the planned changes as jobs with steps, timeouts and rollback; refuses to start while loss-report entries are unacknowledged | Job status per step |
| `verify` | `tenko migrate verify` | Compares Tenko against the old server (parity check), using query replay for DNS | Parity report |

`plan` has no side effects on Tenko or on the source. Because `apply` is a set of ordinary jobs, a failed or interrupted run can be rolled back or resumed with the same tooling as any other change.

### Spreadsheet import: file formats

The spreadsheet import (IPAM-11) reads CSV files and xlsx workbooks. An xlsx sheet is read cell by cell, and a value beyond the row or column limit (200,000 rows, 256 columns) refuses the file as too large before anything else is built. The declared size of a sheet is not trusted. An upload also builds at most 5,000,000 cells (each row counts as one cell more) and 64 MiB of text over all its files and sheets; both are counted before the rows are built or a value is copied, the shared-strings table of a workbook before it is opened, so a far column in every row or one long shared string named by every cell refuses the upload as too large. Files are read on a thread of their own, two uploads at a time, never on a worker the API shares. An xls or ods workbook is refused with "the file cannot be read"; save it as xlsx or CSV, because the reader of those formats expands a sheet to its full size before any limit can be checked. A range cell (`192.0.2.10-20`) is split into its addresses only when it holds at most 1,024, and the range cells of one import into at most 65,536 addresses together; both are counted before an address is built, and a range beyond either is left out with the loss entry `import.address.range_too_large`, its row and its size. The preview translates and plans on a thread of its own as well, sharing the two places with the reading of files.

### Spreadsheet import: DHCP reservations

The preview tells what the import does to the DHCP reservations, whatever the cause, as information that does not stop the import. The loss entry `import.reservation.changed` names an address that its device no longer gets: who has it now, and who has it after the import, or why nobody has it. The entry `import.reservation.not_as_file` names a row that gives an address on a reserved host to a device that does not get it. `tenko import` prints both before it asks. A network without a DHCP scope has no such entries; one whose scope is switched off has them. Give the file an `interface` column with the names that the interfaces have in Tenko: without it the import calls them `nic1`, `nic2` and so on, and an address can leave the interface that has its reservation. When a device was replaced, first clear the old client identifier or DUID of its interface in Tenko: it goes before the MAC address, and the new device does not get the address while it is there.

A device is one DHCP client. Tenko takes a MAC address and a client identifier or DUID for one device when they stood on one interface before the import, when one row has both and so has an interface after it, or when the identifier holds the MAC address (`01` and the address, or a DUID of type LL or LLT). The limits:

- A row that gives an interface an identifier without its MAC address, or a MAC address where another identifier decides, is told as another device the first time, also when it is the same one.
- Where Tenko has a client identifier alone and a file without an `interface` column gives the MAC address, also with the identifier beside it, an entry can tell of a change that the device does not feel: the address is then reserved for the MAC address alone.
- A device whose MAC address and identifier Tenko does not know to be one can lose an address without an entry.
- DHCPv6 knows the MAC address of a client only from its DUID or from a relay that sends option 79 (RFC 6939). The comparison does not count on that option: with it, a device can keep an address that an entry says it loses. A row that gives a MAC address alone is taken to reach its device, which is true only when the DUID holds the address or the relay sends the option.
- A range row with a MAC address is not told: its addresses go on no host, and the MAC address is left out.
- Each network is looked at by itself: in a shared network the address that a client gets can depend on the network that its relay names, so a client that gets a reservation in a second network of it is not told.

### Spreadsheet import: networks inside an existing network

The spreadsheet import (IPAM-11) follows the same shape: a preview (`GET /imports/{id}/preview`) with the IPAM plan's warnings, then `POST /imports/{id}/apply` as a job in chunks. A network of the sheet that lies inside an existing prefix of role `network` would overlap it (`ipam.prefix.overlap`, IPAM-23). Instead, the preview offers one step per existing network: it becomes a supernet, so that the networks of the sheet can be created inside it, and the addresses it holds move to them. The step is the warning `ipam.prefix.becomes_supernet` (parameters `cidr` and `networks`, the number of imported networks inside), shown in the preview as a plan row with its acknowledgment; the import applies once it is acknowledged (`{"acknowledge": ["ipam.prefix.becomes_supernet"]}` in the apply request), and a rollback of the job turns the supernet back into a network. A network that a DHCP scope serves (`dhcp.scope.attached`) or that has ranges cannot become a supernet: the networks of the sheet inside it are left out with the loss entry `import.prefix.in_network` (a warning), and their addresses go to the existing network.

## Coexistence modes

The mode is chosen per zone or scope in the UI (MIG-04). It controls who is authoritative while Tenko is being proven.

| Mode | Tenko role | Old server role | Notes |
|---|---|---|---|
| Secondary | AXFR secondary; stays in sync until the flip | Primary | A nightly parity diff compares the two copies. Lowest risk; no client points at Tenko yet. |
| Forward | Forwards selected zones to the old server while taking over others | Authoritative for the forwarded zones | Allows a zone-by-zone cut-over under a single resolver address. |
| Flip | Primary | Secondary to Tenko, or switched off after a rollback window | The cut-over. The rollback window keeps the old server available until Tenko is confirmed. |

For DHCP the equivalent is the takeover per scope described under Windows DHCP above: one scope at a time, never two servers answering on one network. Tenko has no offer delay, so split scopes are not used.

During coexistence, changes made in IPAM must still reach the server that clients actually use. The external actuators for coexistence cover this: Windows DHCP via PowerShell and Kea via its Control Agent (CONN-12), and RFC 2136 or Windows DNS via PowerShell (CONN-13). Neither is part of the Windows takeover; both stay open.

## Verification by query replay

Verification for DNS is query replay (MIG-05). Tenko samples live queries from dnstap (DNS-26) or the query log, asks both the old server and Tenko, and diffs the RCODE and the answers. TTL drift is ignored, since the two servers' caches and clocks differ. This is what makes a hands-off migration credible: parity is measured against real client traffic, not against a list of records.

The samples come from query logs, and query logs are personal data. The query-log retention and pseudonymization settings apply to replay samples exactly as to any other query log (OPS-06).

## Exit strategy

Everything Tenko holds can be exported in standard formats, so leaving Tenko is never blocked by a proprietary format.

| Format | Requirement | Phase | Done |
|---|---|---|---|
| CSV | MIG-14 | 1 | [x] |
| Standard zone files | MIG-15 | 2 | [x] |
| Kea-compatible JSON | MIG-16 | 3 | [x] DHCPv4: `tenko dhcp export --format kea` writes Kea 2.6's `kea-dhcp4` configuration, its memfile lease file and a loss report, accepted by `kea-dhcp4 -t` and served by Kea in the DHCP lab (WP9.3, E30's DHCPv4 rows, [dhcp.md](dhcp.md) section 18); [x] DHCPv6: the same command writes the `kea-dhcp6` configuration and its memfile lease file, with the report of both families, accepted by `kea-dhcp6 -t` and served by Kea through a relay in the lab's round `dhcp6` (WP9.3, E30's DHCPv6 rows, section 18.5), the delegation pools as `pd-pools` |

The CSV export is the counterpart of the spreadsheet import, so the import/export round trip is testable from Phase 1 (IPAM-11).

## Non-goals

- **No AD-backed zone storage mode.** A Samba-style mode that keeps zone data in AD is not needed with the connector model and is not built (CON-11). AD Sites and Services is integrated as a site-to-subnet sync with IPAM (IPAM-22), not as a storage model.
- **No WINS lookup.** WINS and WINS-R records are not migrated or served (CON-12).
- **No DHCPv4 failover protocol interoperability** with Windows or ISC (CON-05).

## Acceptance

The migration framework is accepted when MIG-18 is met in the Windows interop lab (API-18):

1. A Windows Server test domain, version 2016 or later, is set up with Query Resolution Policies, zone scopes, aging and DHCP failover. Windows Server 2016 is the minimum because QRPs require it.
2. The domain is migrated in the lab without manual intervention: DNS zones, policies, aging state and DHCP scopes and failover relationship.
3. Domain join works against Tenko.
4. GPO retrieval works against Tenko.
5. The DC locator works against Tenko (DNS-30).
6. Netlogon re-registration of the DC locator SRV records works against Tenko using GSS-TSIG (DNS-28).
7. Windows DNS is switched off and clients notice nothing.

Criteria 3 to 6 are the AD verification of the lab; criteria 1, 2 and 7 are the migration verification. Tenko is not joined to the domain and runs under its own service account on every platform; Kerberos uses the keys of one pre-staged computer account that Tenko adopts with a one-time password or imports from a keytab (OPS-11, CON-03, ADR 0026; [active-directory.md](active-directory.md) section 4).

## Runbooks

Runbooks are written and validated in Phase 4 against the interop lab (MIG-17). Until then, this section holds the generic procedure as a draft and the list of planned source-specific runbooks.

### Generic runbook (draft)

1. **Prerequisites.** Credentials for the source are stored in the Tenko vault (IAM-16). Network connectivity from a Tenko node to the source is in place, including zone transfer permission from the source to the Tenko node for the AXFR path. Time is synchronized on the Tenko node and the source (OPS-09); Kerberos tolerates 5 minutes of skew.
2. **Connect the source and inventory it.** Register the source in the UI or CLI and let the adapter read it into IR.
3. **Run `plan` and review.** Read the diff and the loss report. Acknowledge every loss-report entry, or fix the cause at the source and re-run `plan`.
4. **Choose a coexistence mode** per zone or scope: Secondary, Forward or Flip for DNS, split scopes for DHCP.
5. **Run `apply`.** Follow the jobs in the job panel; roll back any failed job.
6. **Run `verify`** with query replay over an agreed observation period, long enough to cover the periodic traffic of the environment (for example the 24-hour Netlogon re-registration cycle).
7. **Flip.** Move the zone or scope to Tenko and repoint clients (DHCP options, forwarders or glue as applicable).
8. **Keep the rollback window.** The old server stays available and reachable as a secondary until the window closes.
9. **Decommission the old server.**

### Source-specific runbooks

| Runbook | Status |
|---|---|
| Windows DNS and DHCP in an AD domain | The runbook in [active-directory.md](active-directory.md) with today's features (zone transfer, the zone file import in the Windows dialect, secure updates with GSS-TSIG through the Kerberos account, scopes entered by hand); the mirror and the takeover of scopes and the flip of a zone follow with Slice 14 |
| BIND | Planned |
| OPNsense | Planned |
| Pi-hole and dnsmasq | Planned |
| Kea and ISC dhcpd | Planned |
| Spreadsheet import (Phase 1) | Delivered: the sections on the spreadsheet import above (IPAM-11) |

## Appendix A: Windows cmdlet inventory

The cmdlets below are what the inventory of a Windows server reads; the Windows DHCP mirror runs its subset on the server itself (`deploy/windows/mirror/`), and no remoting is used. All collection is read-only. The `Get-DnsServer*` family is used for both AD-integrated and file-backed zones.

### DNS (DnsServer module)

| Cmdlet | Data collected |
|---|---|
| `Get-DnsServerZone` | Zones with type and storage; conditional forwarders (zones of type Forwarder) |
| `Get-DnsServerResourceRecord` | Resource records per zone, with record timestamps |
| `Get-DnsServerForwarder` | Server-level forwarders |
| `Get-DnsServerRootHint` | Root hints |
| `Get-DnsServerRecursion` | Recursion settings |
| `Get-DnsServerRecursionScope` | Recursion scopes |
| `Get-DnsServerZoneScope` | Zone scopes per zone |
| `Get-DnsServerClientSubnet` | Client subnets |
| `Get-DnsServerQueryResolutionPolicy` | Query Resolution Policies |
| `Get-DnsServerZoneAging` | Aging settings per zone |
| `Get-DnsServerScavenging` | Scavenging settings |
| `Get-DnsServerGlobalQueryBlockList` | Global Query Block List |
| `Get-DnsServerGlobalNameZone` | GlobalNames zone settings |
| `Get-DnsServerResponseRateLimiting` | Response Rate Limiting settings |
| `Get-DnsServerResponseRateLimitingExceptionlist` | Response Rate Limiting exception lists |
| `Get-DnsServerZoneTransferPolicy` | Zone transfer policies |
| `Get-DnsServerSetting` | General server settings, including round robin and netmask ordering |
| `Get-DnsServerDnsSecZoneSetting` | DNSSEC settings per zone |
| `Get-DnsServerSigningKey` | DNSSEC signing key metadata |
| `Get-DnsServerTrustAnchor` | Trust anchors |

### DHCP (DhcpServer module)

| Cmdlet | Data collected |
|---|---|
| `Export-DhcpServer` | Full server configuration as XML; with `-Leases`, the leases as well |
| `Get-DhcpServerv4Scope` | Scopes |
| `Get-DhcpServerv4ExclusionRange` | Exclusion ranges |
| `Get-DhcpServerv4Reservation` | Reservations |
| `Get-DhcpServerv4OptionDefinition` | Custom option definitions |
| `Get-DhcpServerv4OptionValue` | Option values at server, scope, policy and reservation level |
| `Get-DhcpServerv4Class` | Vendor and user classes |
| `Get-DhcpServerv4Policy` | Policies |
| `Get-DhcpServerv4Filter` | MAC allow and deny entries |
| `Get-DhcpServerv4FilterList` | State of the allow and deny lists |
| `Get-DhcpServerv4Superscope` | Superscopes |
| `Get-DhcpServerv4DnsSetting` | Dynamic DNS update settings |
| `Get-DhcpServerv4Lease` | Leases |
| `Get-DhcpServerv4Failover` | Failover relationships |
| `Get-DhcpServerDnsCredential` | DNS credential (returns user name and domain only) |

The corresponding `Get-DhcpServerv6*` cmdlets are used where DHCPv6 is in use.

### LDAP

`dnsNode` objects and their `dnsRecord` attribute in the `DomainDnsZones` and `ForestDnsZones` application partitions. Record ownership is derived from the security descriptors of the `dnsNode` objects.

### Hyper-V inventory

Not a migration source; listed here because it uses the same WinRM and PowerShell transport (CONN-10).

| Cmdlet | Data collected |
|---|---|
| `Get-VM` | Virtual machines |
| `Get-VMNetworkAdapter` | Network adapters with MAC and IP (IP via integration services) |

### Known non-exportable data

| Item | Why | Handling |
|---|---|---|
| Record owner ACLs | Not exposed by the DnsServer cmdlets; only available through LDAP as security descriptors on `dnsNode` objects. File-backed zones have no per-record ACLs. | Read through LDAP and mapped to per-RRset ownership (DNS-28) |
| DNSSEC private keys | Not exportable from the Windows key storage | Tenko signs with new keys. A signed zone needs a planned key rollover and a DS update at the parent. |
| DHCP failover shared secret | Not exported | Not needed: the pair channel is mutually authenticated TLS between enrolled nodes (ADR 0025) |
| DDNS credential password (the account the Windows DHCP server uses for dynamic DNS updates) | The password cannot be read back | Re-entered into the vault, or replaced by Tenko DHCP's own DDNS path (DHCP-13) |
