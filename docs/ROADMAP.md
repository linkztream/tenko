# Tenko DDI Roadmap

Every choice in this roadmap is ranked by one order: correctness, then security, then performance, then usability, then features ([CONTRIBUTING.md](../CONTRIBUTING.md), "Non-negotiable rules"). Work that moves an earlier item forward goes before work that only adds to a later one; that is why high availability of the data plane and directory identity come before the remaining features.

Tenko DDI is delivered in six phases (Phase 0 to 5), in the order recorded in [ADR 0007](adr/0007-delivery-order.md): platform and IPAM first, then DNS, DHCP, AD integration and migration, and finally enterprise features. The order follows dependencies. IPAM replaces the existing IPAM spreadsheet immediately and builds the intent model that the engines act on later. The DNS and DHCP engines then become the actuators of that model. AD integration and migration need both engines in place.

The reference home-lab environment (three LANs plus a DMZ, Active Directory, a self-hosted UniFi Network Application, Proxmox VE, Home Assistant) is the first acceptance environment. The Phase 1 to 3 criteria below are stated in terms of it. Phase 4 acceptance uses a separate Windows Server test domain.

Per-requirement phase assignments live in [REQUIREMENTS.md](REQUIREMENTS.md). Its Phase column is authoritative. Requirement IDs cited in this document are pointers, not a complete list per phase. Architecture is described in [ARCHITECTURE.md](ARCHITECTURE.md), migration design and runbooks in [MIGRATION.md](MIGRATION.md), and per-RFC targets in [CONFORMANCE.md](CONFORMANCE.md).

## Where we are (2026-11-13)

| Phase | State | Where to read |
|---|---|---|
| 0 Foundation and spikes | Complete | `bench/`, ADR 0002 |
| 1 Platform and IPAM | Complete | [phase-1-status.md](plans/phase-1-status.md), [phase-1-exit.md](plans/phase-1-exit.md) |
| 2 DNS | Complete, one measurement carried over (M23 idle memory, deviation 145; M22 of deviation 146 passed after the exit) | [phase-2-status.md](plans/phase-2-status.md), [phase-2-exit.md](plans/phase-2-exit.md) |
| 3 DHCP | Built: DHCPv4 and DHCPv6 with prefix delegation, reservations from intent, DDNS, classes and policies, conflict detection, the UI and the Kea export (WP7.0 to WP9.11); the exit document is a draft whose live rows in the reference network are open | [phase-3-plan.md](plans/phase-3-plan.md), [phase-3-status.md](plans/phase-3-status.md), [phase-3-exit.md](plans/phase-3-exit.md) |
| Recursion (Slice 10, beside Phase 3) | Built: the iterative engine, validation with the trust anchors and RFC 5011, QNAME minimization and the denial cache, the API, the CLI and the UI (WP10.0 to WP10.4); WP10.5, the measurements, the Internet smoke and the exit document, is open | [dns-recursion-plan.md](plans/dns-recursion-plan.md), [dns-recursion-status.md](plans/dns-recursion-status.md) |
| High availability of the data plane (Slice 12, after Phase 3) | Planned: the plan is accepted and ADR 0025 is Accepted (2026-10-25); WP12.0 to WP12.8 are open | [ha-plan.md](plans/ha-plan.md), [ADR 0025](adr/0025-dhcp-failover-and-data-plane-ha.md) |
| Kerberos and directory identity (Slice 13, in Phase 4) | In progress: WP13.0 to WP13.4 are merged: Tenko's own Kerberos (`tenko-krb`, no Kerberos library), secure dynamic updates with GSS-TSIG that pass the lab round against a Samba domain controller, the Kerberos account adopted, imported and rotated from the UI and the CLI, the owners of names and the Windows dialect of the zone file import. E44, the same against Windows in the owner's lab, ran once on 2026-12-07 on 0.0.12-rc.8 (results in [RESULTS.md](../deploy/compose/lab-ad/windows/RESULTS.md): the adoption of the account and the registration of both controllers pass, the `UpdateSecurityLevel` row and the restart row of a Windows client fail) and is not closed. Directory sign-in (WP13.5 on) is open: its routes answer 501 `sys.not_implemented` | [identity-plan.md](plans/identity-plan.md), [ADR 0026](adr/0026-kerberos-and-directory-identity.md) |
| User interface overhaul (U1 to U8, beside Phase 3) | Complete: the eight packages were merged by 2026-10-29 | [ui-plan.md](plans/ui-plan.md) |
| The dashboard's history (Slice 18) | Complete: every live metrics tile shows two days of its figure (merged on 2026-11-12, in the next release) | [dashboard-history-plan.md](plans/dashboard-history-plan.md) |
| An agent tool with guard rails (`tenko mcp`, after U5 and U6 of the UI plan) | Planned: ADR 0029 is Proposed (2026-10-29); a read-first first version of about ten tools, writes only as jobs a person approves | [ADR 0029](adr/0029-an-agent-tool-with-guard-rails.md) |
| The Windows takeover (Slice 14, the first slice of Phase 4) | In progress: the contracts with ADR 0033 (Accepted) and ADR 0034 (Proposed) and the mirror of a Windows DHCP server (WP14.1: the exporter's script, the push, the freshness, the diff and the loss report, with the connectors page) are merged, and so are the zone flip with its release, the approval of a takeover script with its delegated session, the prepare, the adoption of leases and names with the Windows-key reservation, the takeover job's check, steps and rollback, and the takeover script's mirror pairing and DNS window; the routes of the takeover's window, of its records, of the restore of a failed takeover and of the revert of a committed one are built; the takeover script's notice, silence and way back are not | [windows-takeover-plan.md](plans/windows-takeover-plan.md), [windows-takeover-status.md](plans/windows-takeover-status.md), [ADR 0033](adr/0033-mirrored-sources.md), [ADR 0034](adr/0034-zone-flip-and-adoption.md) |
| Shared code | In progress: the homes and their charters, the copy lint and the leaf crate `tenko-net` exist; the modules marked planned in [CONTRIBUTING.md](../CONTRIBUTING.md#the-index-you-need-use) follow | [shared-code-plan.md](plans/shared-code-plan.md) |
| Accepted plans, nothing built yet | Public DNS providers (Slice 15, CONN-22), notifications (Slice 16, OPS-29), service discovery across segments (Slice 17, DNS-35), an update of every member of a cluster (Slice 19), the recovery of a cluster that lost its quorum (Slice 20), the UI's mock API from recorded answers | [public-dns-plan.md](plans/public-dns-plan.md), [notifications-plan.md](plans/notifications-plan.md), [discovery-plan.md](plans/discovery-plan.md), [cluster-update-plan.md](plans/cluster-update-plan.md), [cluster-recovery-plan.md](plans/cluster-recovery-plan.md), [ui-mock-plan.md](plans/ui-mock-plan.md) |
| 4 AD integration and migration | Started with Slices 13 and 14 | [MIGRATION.md](MIGRATION.md) |
| 5 Enterprise and ecosystem | Not started | this page, section "Phase 5" |

The latest release is on the [releases page](https://github.com/linkztream/tenko/releases); [QUICKSTART.md](QUICKSTART.md) gets a node running. The status documents list every work package with its state; a package marked in progress is taken, so ask in an issue before starting on one.

### Help wanted

Packages that stand on their own and are free to take, with where their specification lives:

- **RFC 5011 on the signing side**: Tenko's own signer revoking a key it rolls (the validator side is built): [CONFORMANCE.md](CONFORMANCE.md), the RFC 5011 row, and [dnssec.md](dnssec.md).
- **Migration connectors** that need no AD: BIND (MIG-09), OPNsense (MIG-10), dnsmasq and Pi-hole (MIG-11), Kea and ISC dhcpd (MIG-12), NetBox and phpIPAM (MIG-13): [MIGRATION.md](MIGRATION.md) and the IR in `docs/dhcp-contracts.md` section 11; the Kea export in `crates/tenko-dhcp/src/export/` is the mirror image of MIG-12.
- **Measurements that fail their threshold**: M23, idle memory of the musl binary with the home zones and a full cache, 100.05 MiB against 100 MB ([phase-2-exit.md](plans/phase-2-exit.md), deviation 145); M31, the DDNS answer latency from DHCP, p99 699 ms against 250 ms ([phase-3-exit.md](plans/phase-3-exit.md), deviation 163). Each needs a profile first and a measured fix second.
- **Sign-in with OIDC** (IAM-11, Phase 4, Slice 13, self-contained): planned in [identity-plan.md](plans/identity-plan.md) with ADR 0026 Accepted; the provider flow, the group claim mapping onto the roles and the UI are WP13.5, behind the routes that answer `sys.not_implemented` today.

To take one: open an issue with the feature-request form naming the package, and you get the package's brief there (the plan section, the files it owns, what done looks like, the checks). Then the rules of [CONTRIBUTING.md](../CONTRIBUTING.md): one branch per package, Conventional Commits in English, the checks before the pull request, a result file behind every performance claim, the Contributor License Agreement, and never a real network's names or addresses in the repository.

## Releases

A release is cut when one of three things happens: a milestone of the current plan closes, a week has passed with merged changes that an operator can see, or the lab needs a fix. The cost of a release is a version bump, one full gate and a tag, so a weekly cadence is cheap; the owner updates the lab node from the web UI after each one. Patch numbers carry fixes and partial packages, minor numbers closed milestones (from 0.1.0 on the rule of [upgrades.md](upgrades.md) section 6.1 decides: a patch never changes the data format, a minor does when it must), and 1.0 waits for what the project has set aside on purpose: signed releases, measurements repeated on the released binary, and a documented support story. Every release whose changelog carries an "Action required" line is shown to the owner before the tag, and from 0.1.0 on the update flow takes the backup of ADR 0023 before it replaces the binary, so every later release has a restore point on the node.

The released versions and what each carried are in [CHANGELOG.md](../CHANGELOG.md); the table lists the next ones.

| Version | After | Carries |
|---|---|---|
| 0.0.12 | The first run of the reworked release workflow | Secure dynamic updates with GSS-TSIG and the Kerberos account, the owners of names, the dashboard's two-day history, trusted DHCP relays, the fixes of the security audit, data format 6 with the contracts of the Windows takeover and of Slice 13, the exporter of the Windows DHCP mirror; the rehearsal for 0.1.0 |
| 0.1.0 | The Phase 3 exit (WP9.5) and the Kerberos line of Slice 13 (WP13.0 to WP13.4), with E44 run in the owner's Windows lab | DHCP complete and measured on one node; secure dynamic updates with GSS-TSIG from Windows clients and domain controllers, verified against Windows: the release line the Windows takeover runs on |
| 0.1.x | The remaining packages of Slice 14 and the first packages of directory sign-in (WP13.5, WP13.6) | The mirror of a Windows DHCP server, the takeover of a scope and the flip of a zone; sign-in with OIDC and LDAP as they land |
| 0.2.0 | Slice 13 complete | Directory sign-in with OIDC, LDAP and Kerberos |
| 0.2.x | WP12.1 and WP12.2 of Slice 12 | The node store and `dns` and `dhcp` nodes that serve without a controller |
| 0.3.0 | Slice 12 complete | The failover pair and its chaos test |
| 1.0 | Signing, re-measurement and support | The first release recommended outside a lab |

The versions follow the owner's order. On 2026-10-25 identity (Slice 13) was placed before high availability (Slice 12) where the two compete, because it is smaller, well specified and unblocks the Active Directory take-over. On 2026-11-06 the owner tied 0.1.0 to the Kerberos line: the first minor release is the one the Windows takeover runs on, so it waits for GSS-TSIG verified against Windows in the owner's lab (E44 of [identity-plan.md](plans/identity-plan.md)) and not only for the Phase 3 exit. The Phase 3 exit asks of the home one network without Active Directory clients (an IoT network) on Tenko's DHCP (the owner's decision of 2026-11-20). The real cutover of [windows-takeover-plan.md](plans/windows-takeover-plan.md), with DHCP for all four networks as its check E80a, runs on the first 0.1 release that also carries Slice 14 complete. Before the 0.1.0 tag the release candidate is checked for whether the update flow takes the backup of ADR 0023 before it replaces the binary, which the paragraph above promises from 0.1.0 on.

## Overview

| Phase | Name | Theme | Exit gate |
|---|---|---|---|
| 0 | Foundation and spikes | Decide with measurements before committing to the architecture | All three spikes have reproducible data in `bench/`; the Raft gate decision is recorded in ADR 0002 |
| 1 | Platform and IPAM | Control plane, IPAM as intent hub, discovery, connectors | The existing IPAM spreadsheet is replaced; all four networks are scanned; UniFi VLANs and a manual-step IoT move work |
| 2 | DNS | Authoritative, forwarder/cache and DNSSEC engines | A home network sends all queries through Tenko; BIND interop works in both directions |
| 3 | DHCP | DHCPv4/v6, failover, Tenko as IPAM actuator | The failover pair survives the chaos test; the reference environment runs DHCP through Tenko |
| 4 | AD integration and migration | Secure AD updates and hands-off migration | A Windows Server test domain is migrated without manual intervention |
| 5 | Enterprise and ecosystem | Own resolver, SSO, ecosystem, publication | Exit criteria are defined when Phase 4 completes |

### Phase dependencies

- Phase 0 gates Phase 1 storage work: the Raft store goes into operation only after the Spike A decision is recorded in ADR 0002.
- Network-controller control (UniFi first, Phase 1) is a prerequisite for moving devices between networks (CON-10). Without L2 control a device stays in its old VLAN and receives an address from the old scope, whatever IPAM and DHCP say.
- DDNS from DHCP (Phase 3) builds on RFC 2136 updates and the authoritative engine from Phase 2.
- GSS-TSIG and aging (Phase 4) build on the Phase 2 DNS engine. Migration of Windows DHCP builds on the Phase 3 DHCP engine.
- Standard-format exports, the exit strategy, arrive together with the data they cover: CSV in Phase 1 (MIG-14), zone files in Phase 2 (MIG-15) and Kea-compatible JSON in Phase 3 (MIG-16).

### Move job progression

The move job (IPAM-19) is introduced in Phase 1 and gains automation as the engines arrive. A device only takes its new address on link flap or lease renewal, so the job waits for observation instead of completing immediately (CON-10).

| Phase | Move job behavior |
|---|---|
| 1 | IPAM intent, UniFi L2 move and observation. Reservation and DNS steps are manual tasks. |
| 2 | The DNS step becomes automatic. |
| 3 | The reservation step becomes automatic for `reserved` hosts. The IoT move is one click. |
| 5 | `static` hosts can be moved automatically through hypervisor actuators (CONN-15). |

## Phase 0: Foundation and spikes

### Deliverables

- Repository skeleton per the repository layout in ARCHITECTURE.md.
- CI with clippy (pedantic), tests, `cargo-deny`, `cargo-audit` and a fuzz smoke run (API-14).
- ADR 0001 to 0004 (language, storage, UI, roles). ADR 0005 to 0007 (IPAM as intent hub, connector architecture, delivery order) are recorded at the same time.
- Conformance matrix in CONFORMANCE.md (API-17).
- Spikes A, B and C below, with data and scripts in `bench/`.

### Initial work order

1. The repository is initialized with the workspace skeleton, `.gitignore` and a placeholder `LICENSE`.
2. The core documents (REQUIREMENTS.md, ARCHITECTURE.md, MIGRATION.md) and ADR 0001 to 0004 are written.
3. Spikes A, B and C are run.
4. The CI pipeline is set up.

### Spike A: Raft storage gate (passed)

This spike decided ADR 0002, now Accepted with conditions. The embedded Raft store was conditional on zones with more than 1 M records working.

Procedure: load a zone with 1 M records and with 5 M records (plus 20 percent PTR records in reverse zones), and measure import time, RSS, catch-up time for a new node, IXFR delta generation and p99 query latency under 1k updates/s.

**Result (2026-10-09, Windows, NVMe, real in-process openraft cluster of 3 voters over redb):**

| Measure | Threshold | Measured |
|---|---|---|
| RSS at 5 M records (6 M RRsets) | Below 2 GB | 1.17 GiB per node |
| New node caught up over 1 Gbit | Below 5 minutes | 19.1 s in process; 896.6 MiB snapshot, 7.5 s at 1 Gbit/s |
| p99 query latency under 1k updates/s | Unaffected | 1.6 us against 1.4 us baseline |

Conditions recorded in ADR 0002: SSD or NVMe is mandatory for the store (an SMR hard disk was 93x slower and lost leadership under load), updates are coalesced into Raft entries (openraft 0.9 saturates at about 120 single-entry writes/s), disk usage is about 4x raw per node and is reclaimed by snapshot re-seeding, and a compact index layout is needed beyond about 10 M RRsets per node. Phase 1 must add the atomic index swap on snapshot install, crash and restart recovery, failover tests and a real network transport. Results and scripts: `bench/spike-a-raft/`.

The fallback (Raft for configuration, IPAM and policies only, zone data via built-in IXFR/NOTIFY) was not needed.

### Spike B: UDP throughput and DNS wire-format crate (done)

- Measured UDP DNS throughput on Windows (native) and Linux (WSL2, not bare metal) with a shared socket and, on Linux, one `SO_REUSEPORT` socket per worker; compared blocking worker threads with tokio tasks.
- Compared `domain` (NLnet Labs) with `hickory-proto` behind one `Codec` trait, end to end and in criterion micro-benchmarks with a counting allocator.
- `recvmmsg`, UDP GSO, RIO and io_uring were not measured and remain later optimizations.

**Result (2026-10-09, loopback on an i9-13900K):** `domain` wins on every measure: zero allocations per query against 6 to 10, parse-plus-build 2.5 to 3.5 times faster, 6 to 17 percent more QPS end to end, 16 instead of 50 transitive dependencies, 0.3 MB smaller binary. One worker: 148k QPS on Windows, 204k on Linux. Peak: about 750k on Windows (shared socket, 8 to 16 workers), 4.04 M on Linux with `SO_REUSEPORT` at 32 workers (262k per core) against 3.28 M with a shared socket. A multi-threaded tokio runtime on the UDP path was the slowest arrangement. Decision in ADR 0009: `domain` behind a `Codec` trait, blocking UDP workers, `SO_REUSEPORT` per worker on Linux, one shared socket on Windows, tokio for everything else. Results: `bench/spike-b-udp/results/`.

### Spike C: Embedded SPA

Serve the SPA from the binary together with SSE, and measure cold start and bundle size.

**Result (2026-10-09, Windows):** all targets met. Cold start 17 ms (target below 200 ms), idle working set 10.8 MiB (target below 30 MB), about 27,900 SSE clients per GiB (target at least 10,000). The embedding mechanism, caching rules and SSE pattern are decided in ADR 0008; results in `bench/spike-c-embed/results/2026-10-09-windows.md`. Linux and multi-host runs are pending.

### Done when

- All three spikes have measurement data with reproducible scripts in `bench/`. (Done 2026-10-09: Spike A in `bench/spike-a-raft`, Spike B in `bench/spike-b-udp`, Spike C in `bench/spike-c-embed`.)
- The gate decision is documented in ADR 0002, with status Accepted, or in a superseding ADR that records the fallback. (Done: ADR 0002 is Accepted with conditions; ADR 0008 and ADR 0009 record the Spike C and Spike B decisions.)

**Phase 0 completed on 2026-10-09.**

## Phase 1: Platform and IPAM

Replaces the existing IPAM spreadsheet.

### Deliverables

- **Authentication**: Argon2id password hashing with policy presets (PIN, Standard, Hardened, and custom with regex, length and HIBP check), TOTP, passkeys (WebAuthn), recovery codes, lockout, sessions and a break-glass account (IAM-03 to IAM-09).
- **Authorization, audit and secrets**: RBAC with object scope, a hash-chained audit log, and a vault with a KEK held by DPAPI or by systemd credentials (IAM-01, IAM-15, IAM-18).
- **Cluster**: Raft store in operation as a single node and as a 3-node cluster, node enrollment and mTLS (OPS-03, OPS-04).
- **IPAM**: tenant/VRF, tree, VLAN, site, status, tags, next free, history and utilization alarms. CSV/Excel import with column mapping in the UI (IPAM-11).
- **Scanner**: probe role; passive discovery (ARP/ND, mDNS, LLDP); active scanning (ICMP, TCP ports, OS fingerprinting); SNMPv3 switch polling; schedules and rate limits. A host view shows open ports and OS (SCAN-01 to SCAN-08).
- **RDP/SSH button**: generates an `.rdp` file or `ssh://` URI with host, port and username. The password is copied to the clipboard from the vault, with audit (API-11).
- **UI shell**: navigation, keyboard-driven grids, dark mode, Swedish and English, and a first-run wizard with security profile selection (API-08, API-10).
- **Deployment**: Docker with a macvlan example, a systemd unit and a Windows service (OPS-10, OPS-13, OPS-14).
- **Intent/observation model, reconciler and job engine**: proposals, lock flag and audit (IPAM-12 to IPAM-17).
- **Connectors**: the plugin SDK and host runner first (ADR 0012: process plugins over gRPC, manifest, supervision, secret injection, conformance test), then the bundled reference plugins: UniFi (read topology and SSIDs, write VLANs, port profiles and per-client VLAN with guardrails), Proxmox inventory, Home Assistant inventory (CONN-01 to CONN-09).
- **VLAN objects, topology map and move job** with preview and rollback (IPAM-03, IPAM-19, IPAM-20).
- **Releases and upgrades**: a data-directory format version with migrations and `tenko upgrade check`, release builds with checksums per tag, a compatibility test against the previous release, and in-app update notices with release notes and single-node installation from the UI (OPS-23, OPS-24).
- **Partition behavior**: isolated controllers refuse writes visibly, serve reads with a staleness indicator, queue changes as proposals and catch up without merging (OPS-26).
- **History of the metric tiles** (added by the owner on 2026-11-11, after the phase closed): the dashboard's metric tiles get a history of the last two days on one continuous time axis that compresses toward the past and glides in real time, within the cost budget of OPS-21 (OPS-20), planned in [dashboard-history-plan.md](plans/dashboard-history-plan.md) as Slice 18 and merged on 2026-11-12 for the next release.

In Phase 1 the move job performs the IPAM intent change, the UniFi L2 move and the observation. The reservation and DNS steps are manual tasks until Tenko's own engines exist (Phase 2 to 3), at which point the same job becomes fully automatic.

### Spike: UniFi API families and topology graph library

UniFi API families, against the self-hosted reference controller:

- Which writes go through the Integration API and which through the classic API.
- Where the Integration API lives on a self-hosted installation.
- Whether the API key works on classic endpoints.

Background (CONN-07, CONN-08): the Integration API (`/proxy/network/integration/v1`, `X-API-Key`) is official and versioned. Network and VLAN creation is expected to work there, but only GET is verified in the official documentation. Port profiles (`rest/portconf`) and per-client VLAN override (`rest/user`, with the network `_id` rather than the VLAN number) exist only in the classic API. If the API key does not work on classic endpoints, the fallback is a local admin account stored in the vault. The connector never writes anything it has not first read back and diffed.

Topology graph library: the candidates are sigma.js with graphology (WebGL, thousands of nodes) and ELK (hierarchical layout). The spike selects the library.

### Done when

- The existing IPAM spreadsheet is imported.
- All four networks (three LANs plus the DMZ) are scanned, with one probe per segment.
- Proxmox and Home Assistant inventory is visible in IPAM.
- The topology map shows the UniFi switches and APs with connected clients.
- A VLAN created in IPAM exists in UniFi.
- An IoT device can be moved to a new VLAN by drag and drop, with manual DHCP and DNS steps.
- A 3-node cluster survives loss of a controller.
- Login with a passkey works.
- The OpenAPI specification is published.

## Phase 2: DNS

Execution plan: [plans/phase-2-plan.md](plans/phase-2-plan.md) (accepted on 2026-10-17 with its section 7 decisions; Phase 2 builds and measures a single node, section 2.10).

### Deliverables

- **Authoritative engine**: all common RR types plus unknown types, TCP and UDP, EDNS0, Cookies, RRL, minimal-responses and ANY minimization (DNS-01, DNS-05 to DNS-07, DNS-17, DNS-18).
- **Dynamic updates and transfers**: RFC 2136 dynamic updates with TSIG and ACL; XFR in and out (AXFR, IXFR, NOTIFY, TSIG, XoT); catalog zones (DNS-09 to DNS-11).
- **Views and reverse zones**: the views/policies model for split horizon (DNS-20), and reverse zones created automatically from IPAM, including RFC 2317 (DNS-22).
- **Forwarder and cache**: conditional forwarders, upstream DoT/DoH, serve-stale, prefetch, RPZ and blocklists (DNS-02, DNS-15, DNS-21, DNS-23).
- **DNSSEC and encrypted transport**: signing with automatic rollover (DNS-12); DoT and DoH as server (DNS-14).
- **Node role**: the `dns` role serves from a local copy of the zones. Metrics, dnstap and a query log with GDPR retention (DNS-26, OPS-06).

From this phase the move job's DNS step is automatic.

### Done when

- dnsperf numbers are documented.
- A home network sends all of its queries through Tenko.
- BIND as secondary receives Tenko's zones, and the reverse direction works too.
- Fuzz targets for wire format, zone file and TSIG run in CI.

## Phase 3: DHCP

### Deliverables

- **DHCPv4**: scopes, pools, exclusions, reservations, options at all levels, classes and policies, relay and option 82, shared networks, PXE/UEFI, conflict detection, MAC filter, lease WAL and lease history (DHCP-01 to DHCP-08).
- **DHCPv6**: IA_NA, IA_PD, DUID, relay and RFC 6939 correlation (DHCP-09, DHCP-11).
- **Failover** (Slice 12): pairs in load balance (hash split) or hot standby, a node in several pairs, MCLT, partner-down on evidence or by hand, and lease sync over the cluster port (DHCP-12).
- **DDNS**: option 81, DHCID and name protection, PTR records, and updates on commit, expire and release (DHCP-13).
- **IPAM reconciliation**: leases, DNS, scans and intent in one view with conflict rules (IPAM-21). Fingerprinting from options 55 and 60 feeds the OS field (DHCP-14).
- **Tenko DHCP as actuator**: reservations are created directly from IPAM intent, and leases become observations without polling (DHCP-16).
- **Recursive resolver** (Slice 10, the owner's decision REC-Q1 of 2026-10-22, moved here from Phase 5): Tenko's own recursive resolver from the root hints with DNSSEC validation, QNAME minimization, aggressive NSEC and RFC 5011 trust anchor maintenance (DNS-03, DNS-13, DNS-34), planned in [dns-recursion-plan.md](plans/dns-recursion-plan.md) and ADR 0021; WP10.0 to WP10.4 are built, and WP10.5, its measurements and exit document, is open.
- **High availability of the data plane** (Slice 12, the owner's decisions HA-Q1 to HA-Q15 of 2026-10-25, moved here from Phase 5): `dns` and `dhcp` nodes without a controller, fed by node sync into a node store; leases held by the serving node and published to the controllers; DHCP failover pairs; the health hooks of OPS-17; split scopes beside Windows DHCP (DHCP-07, DHCP-12, DHCP-18, OPS-17, OPS-26), planned in [ha-plan.md](plans/ha-plan.md) and ADR 0025.

The move job becomes fully automatic for `reserved` hosts (the DNS step was already automatic in Phase 2). This is where the IoT move becomes one click.

### Done when

- kea perfdhcp numbers are documented.
- The failover pair passes the chaos test: a partner is killed mid-load and no duplicate leases result (DHCP-18).
- One network of the reference home-lab environment without Active Directory clients (an IoT network) gets DHCP through Tenko via relay; the cut-over of all four networks is a check of the Windows takeover.
- The reference home-lab environment resolves through Tenko alone, with no upstream resolver, with DNSSEC validation on (the recursion plan's Internet smoke).

## Phase 4: AD integration and migration

### Deliverables

- **GSS-TSIG**: TKEY exchange with Kerberos in SPNEGO, accepted by Tenko's own Kerberos acceptor on Linux and Windows (ADR 0026); a wizard takes over a pre-staged computer account with the SPN `DNS/<host>` (or imports a keytab) and rotates its password; ownership per name with the Windows rules, and the Windows modes per zone (DNS-28).
- **AD behaviors**: aging and scavenging with Windows semantics (DNS-29), DC locator validation of SRV records in `_msdcs` and `_sites` (DNS-30), and AD Sites and Services sync with IPAM sites (IPAM-22).
- **Migration connectors** as specified in MIGRATION.md: Windows DNS (cmdlets, LDAP and `.dns` files), Windows DHCP (XML and cmdlets), BIND, OPNsense, dnsmasq and Pi-hole, Kea and dhcpd, and NetBox and phpIPAM. Proxmox inventory already exists from Phase 1 (MIG-01, MIG-06 to MIG-13).
- **Migration pipeline**: `tenko migrate plan`, `tenko migrate apply` and `tenko migrate verify`; coexistence modes (secondary, forward, flip); query-replay parity; runbooks in MIGRATION.md (MIG-03 to MIG-05, MIG-17).
- **Inventory sources**: Hyper-V and VMware vSphere (CONN-10, CONN-11).
- **External actuators for coexistence**: DHCP (CONN-12) and DNS (CONN-13).
- **Windows interop lab**: a Windows Server 2016 or later test domain (API-18).
- **Notifications, discovery across segments and public DNS** (added by the owner on 2026-11-10): notification channels for every alarm, by e-mail, by a signed webhook and by MQTT (OPS-29); service discovery between network segments by an mDNS gateway on the probes and a Discovery Proxy (DNS-35); public DNS providers as plugins, Cloudflare first, with a public zone kept apart from an internal zone of the same name (CONN-22). None of them is a condition of release 0.1.0.
- **Identity** (Slice 13, the owner's decisions ID-Q1 to ID-Q18 of 2026-10-25, moved here from Phase 5): OIDC sign-in, LDAP sign-in with group mapping, LDAPS set up from the UI by importing the domain controllers' certificate chain, and Kerberos sign-in to the web UI (IAM-11 to IAM-13), planned in [identity-plan.md](plans/identity-plan.md) and ADR 0026.
- **The Windows takeover** (Slice 14, Phase 4's first slice, the owner's decisions WT-Q1 to WT-Q7 of 2026-11-01): the AD zones by zone transfer and a flip in place, the Windows DHCP scopes, reservations and leases by a mirror that a scheduled script on a controller pushes to the API, and a reversible takeover per scope that adopts the leases and the names Windows DHCP wrote, rehearsed first on a throwaway domain; planned in [windows-takeover-plan.md](plans/windows-takeover-plan.md) (MIG-04, MIG-08 partly, MIG-17).

### Coexistence and verification

Migration runs through one pipeline for every source. Each source adapter produces the canonical intermediate representation plus a loss report that lists what could not be mapped (MIG-01). AXFR is the universal baseline for DNS data (MIG-02). The adapters add what AXFR drops: ownership, timestamps, forwarders, views and policies, and DHCP.

Coexistence modes are selected per zone or scope (MIG-04):

1. Secondary: Tenko is an AXFR secondary and stays in sync until the flip, with a nightly parity diff.
2. Forward: Tenko forwards some zones to the old server while it takes over others.
3. Flip: Tenko becomes primary and the old server becomes its secondary, or is switched off after a rollback window.

Verification is by query replay (MIG-05): live queries are sampled from dnstap or the query log, asked of both servers, and the RCODE and answers are diffed with TTL drift ignored. No AD-backed zone storage mode is built (CON-11).

### Done when

- A Windows Server test domain (2016 or later) with Query Resolution Policies, zone scopes, aging and DHCP failover is migrated in the lab without manual intervention (MIG-18).
- Domain join, GPO processing and DC locator work against Tenko.
- Windows DNS is switched off and clients notice nothing.

## Phase 5: Enterprise and ecosystem

### Deliverables

- **Multi-node data plane**: the cluster labs on VMs (E9, M2, M4 and M7 of Phase 1, deviation 74 of its exit document), the single-node figures of Phases 2 and 3 compared against the cluster (owner's direction of 2026-10-17: single node first).
- **Multi-site ownership**: site-local Raft groups for the objects a site owns, so a cut-off site keeps changing its own prefixes, scopes and zones (OPS-27).
- **Identity**: SCIM; PKCS#11 and KMS support for the KEK (IAM-14, IAM-17). OIDC, LDAP sign-in and SPNEGO (IAM-11 to IAM-13) moved to Phase 4 (Slice 13, [identity-plan.md](plans/identity-plan.md)).
- **Scaling hooks**: anycast health hooks (BGP withdrawal) and autoscaling hooks for the Kubernetes, Nomad and Proxmox APIs (OPS-17, OPS-18).
- **Ecosystem**: Terraform provider, Ansible collection, webhooks, and a NetBox-compatible API for Proxmox SDN (API-06, API-07, CONN-17).
- **Remote access gateway**: HTML5 RDP/SSH gateway as an opt-in module with credential injection, session recording and just-in-time access (API-12).
- **Actuators and inventory**: hypervisor actuators (Proxmox `pct set` and cloud-init) that move `static` hosts automatically, more network controllers, and inventory from Docker, Kubernetes and Incus (CONN-14 to CONN-16).
- **Plugin hub**: signed plugin packages, `tenko plugin install`, the WebAssembly component transport beside the process transport, and the public plugin SDK repository (CONN-21).
- **Release and licensing**: DoQ, signed releases, SBOM and the possible publication under the license decided on 2026-10-22 (the Business Source License 1.1 with AGPL-3.0-or-later as the Change License, ADR 0022; DNS-16, API-19, API-20).

### Done when

Exit criteria for Phase 5 are not yet defined. They are set when Phase 4 completes.

## Verification

Each phase is verified with the methods below. Measurements are reproducible and kept in the repository.

| Area | Method | Phase |
|---|---|---|
| Phase 0 spikes | Spike measurements in `bench/` with reproducible scripts. Gate decision recorded in an ADR. | 0 |
| DNS | dnsperf and flamethrower for throughput and latency. Per-RFC conformance tests tracked in CONFORMANCE.md. Interop with BIND, with XFR in both directions. Fuzzing in CI. | 2 |
| DHCP | kea perfdhcp. Failover chaos test: kill a partner under load and verify that no duplicate leases exist. Relay test with four networks in Docker macvlan or compose. | 3 |
| IPAM and scanner | Compose topology with four segments and one probe per segment; verify that the inventory matches the expected answer key. Spreadsheet import round trip. | 1 |
| IoT move, end to end | Lab with UniFi and five devices: one wireless, one `static`, the rest `reserved`. Drag all to a new network and verify reservation, DNS, VLAN and observed lease within the timeout. The `static` device must stop at its manual step. Block step 5 for one device and verify rollback. Verify that the guardrail refuses to touch the uplink and the management port. | 1 (manual DHCP/DNS steps), 3 (fully automatic) |
| Connectors | Proxmox inventory against the real node with a read-only API token. UniFi read against the reference controller. Dry-run of writes before the first real change. | 1 |
| AD | Windows Server 2016 or later test domain in a VM: domain join, DC locator, GPO retrieval, Netlogon re-registration against Tenko with GSS-TSIG, and migration per the Phase 4 criteria. | 4 |
| Platform | 3-node cluster: kill a controller and verify that DNS and DHCP keep serving. Windows service and systemd start, stop and upgrade. Passkey, TOTP and PIN policy end to end in the UI. | 1 |
| Resources | RSS and CPU of the single-node home-lab profile measured and documented per release. Target: idle below 100 MB RSS with all roles on one node (OPS-15). | 1 onward, every release |

## Open questions

These are non-blocking and are resolved during Phase 0.

| Question | Impact |
|---|---|
| Product name | Resolved: the name Tenko DDI was decided on 2026-10-09. |
| Windows Server version in the reference environment | Query Resolution Policies require 2016 or later. Affects only the test lab. |
| IPv6 in the reference home network today | Affects priority within Phase 3, not the data model. |
| License for a possible publication | Decided on 2026-10-22: the Business Source License 1.1 with an internal-use grant and AGPL-3.0-or-later as the Change License, with a contributor license agreement (`LICENSE.md`, `CLA.md`, ADR 0022); the lawyer's review and the publication itself remain (API-20). |

## Candidates, not planned

Proposals that were weighed and are recorded so that they are not proposed again from nothing. None has a requirement, a phase or anyone working on it; one becomes a requirement only by the owner's decision.

| Candidate | What it would be | Why it waits |
|---|---|---|
| Home Assistant in both directions | The Home Assistant plugin, which reads inventory today (CONN-04), also delivers Tenko's alarms and state to Home Assistant as entities, and later takes selected actions from it. | The signed webhook and the MQTT channel of OPS-29 cover the delivery of alarms until then; anything that lets Home Assistant act on Tenko needs its own security design first. |
| Wake-on-LAN from the host view | The probe of a segment sends the magic packet for a host of that segment, beside the RDP and SSH handoff (API-11). | Small and useful; not decided. |
| NTP server role | Tenko serves time, where today it only hands out the addresses of time servers (DHCP-15) and depends on time itself (OPS-09). | A new role with its own attack surface; the router or the domain controllers serve time already. |
| Boot file service | A TFTP and HTTP server for the boot files that the PXE options point at (DHCP-05). | Narrow use; a boot server exists wherever PXE is used today. |
| RADIUS for the VLAN of a device | MAC authentication answered from IPAM intent, so that a device lands in its VLAN on any switch or access point that speaks RADIUS, not only through a network controller (CON-10). | A new security-critical protocol; a discussion of its own after release 0.1.0. |
