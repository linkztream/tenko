# Tenko DDI Documentation

Tenko DDI is a DNS, DHCP and IPAM stack written in Rust with an embedded web UI. Its goal is to replace Active Directory-integrated Windows DNS and DHCP and to scale from a single home-lab box to enterprise deployments; what it does today is in the [README](../README.md). This directory holds the project's living documentation.

## Documents

| Document | Contents |
|---|---|
| [QUICKSTART.md](QUICKSTART.md) | From nothing to a running node with a first network: install, the roles, the first prefix, zone and scope, the firewall ports |
| [REQUIREMENTS.md](REQUIREMENTS.md) | Living requirements specification: personas, design constraints (CON), and requirements by area with phase and priority |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Roles, data plane independence, storage and replication, IPAM as intent hub, move job, connectors, repository layout |
| [SECURITY-PROFILES.md](SECURITY-PROFILES.md) | Home, Standard, Hardened and Lab profiles as toggle bundles, the never-off list and the PIN coupling rule |
| [MIGRATION.md](MIGRATION.md) | Connector-based migration from mixed sources: IR and loss report, plan/apply/verify, coexistence modes, Windows cmdlet inventory |
| [plugins.md](plugins.md) | How to write a connector plugin: manifest, protocol, conformance suite, security expectations |
| [access.md](access.md) | Who may do what: the four roles, grants over VRFs, sites and prefixes with and without their subtree, anchors and the read-any, write-all rule, delegation, service accounts, scoped API tokens, the sign-in requirement per role, the auditor, what scoped principals see, the `/access` API, error codes and rollback |
| [secrets.md](secrets.md) | Operator secrets: the model, who may reveal and how (TGL-24, the PIN rule), audit records, the clipboard path and what it does not protect, host credentials, the RDP and SSH hand-off, connectors and imports |
| [ipam.md](ipam.md) | IPAM utilization and counts: the meter (addresses in use of the usable addresses, for a supernet summed over its tree), a supernet's allocation as a separate figure, what the utilization alarms follow, and what the counts on the prefix page, its Addresses tab and the Hosts page mean |
| [dns.md](dns.md) | DNS: zones and records, batch changes, zone file import and export, serials and the journal, access lists and TSIG keys, secure dynamic updates with GSS-TSIG and the owners of names, the `dns` role and the engine |
| [dnssec.md](dnssec.md) | DNSSEC: signing a zone, the DS at the parent, key rollovers, imported signed zones, the trust anchors and RFC 5011 |
| [dns-resolver.md](dns-resolver.md) | The resolver side: the forwarder with its rules and stub zones, the recursive resolver with validation, the cache, upstreams over DoT and DoH, RPZ and block lists, rate limiting |
| [dns-contracts.md](dns-contracts.md) | The contracts of the DNS module: store tables, routes, error codes, audit actions, metrics |
| [dhcp.md](dhcp.md) | DHCP: the wire format, scopes, pools, options, classes and policies, reservations, the `dhcp` role, trusted relay agents, DDNS, DHCPv6 and prefix delegation, the Kea export and the cut-over |
| [dhcp-contracts.md](dhcp-contracts.md) | The contracts of the DHCP module: the model, store tables, routes, error codes, audit actions, metrics, configuration keys and the migration IR |
| [reconciliation.md](reconciliation.md) | Intent versus observation: observations per source, the reconciler's proposals, decisions and adoption policies |
| [certificates.md](certificates.md) | TLS of the API and UI: the four modes (internal CA, imported files, reverse proxy, plain), the Certificates page and `GET /system/tls`, the expiry warnings and their thresholds, whether a certificate replaced on disk is loaded per security profile and the pending state, the runbook for an OPNsense ACME client that uploads renewed certificates over SFTP to a shell-less chrooted account with the ownership and mode of every path, and the distribution of the internal CA's root |
| [cluster.md](cluster.md) | Controllers and nodes on the cluster port: enrollment tokens, certificates and renewal, revocation, the gRPC protocol and its version negotiation, heartbeats, the disk buffer for probe observations, ports and settings, and the controller cluster (joining, membership, forwarded writes, quorum state, state digests) |
| [scanning.md](scanning.md) | The probe's discovery methods: what each one does, needs and reports, rate limits, blackout windows and the kill switch, `tenko node scan`, IDS and EDR allow-listing, the `[scan]` section; probe configuration from the controller, scans on demand with their diff, the kill switch per probe and installation-wide |
| [partitions.md](partitions.md) | What a controller cut off from its cluster does: the isolated mode, the `Tenko-Staleness` header and the CLI warning, refused writes with `cluster.no_quorum`, the local queue of IPAM changes, the drain after the heal with applied and conflicting changes, probes and data-plane nodes during a partition, limits and error codes |
| [node-sync.md](node-sync.md) | Configuration and commands from the controllers to their nodes: the `Config` and `Commands` streams, deltas and compressed snapshots, the bandwidth cap, atomic apply on the node, secrets per request, command reports, ingest cursors and resends, the relay buffer of the in-process probe, the kill switch and what a partition does |
| [topology.md](topology.md) | The topology map: its sources, how observations and intent are joined into devices, edges, the API with its filters and the node view, caching, the map in the UI and the choice of drawing library, and the VLAN provision job |
| [jobs.md](jobs.md) | Jobs: the API in brief and the jobs list, which leads with the jobs that run or wait for you and groups the finished ones by day |
| [moves.md](moves.md) | Moving devices between networks: what moves, the preview and its fingerprint, the L2 step through the network controller (port profiles, per-client VLANs, manual steps and why), the guardrails, the job and its observation, rollback from the receipt, bulk moves and what stays manual in this phase |
| [active-directory.md](active-directory.md) | The runbook for taking the Active Directory DNS zones and the DHCP service over from the domain controllers: what AD needs from DNS, the `_msdcs` zone, how the controllers register their records and what the missing GSS-TSIG costs until Phase 4, the steps with their checks and ways back (zones in, access list, controllers re-registering, DNSSEC, clients, removing the DNS Server role, then DHCP with name protection), rollback by phase and the sources |
| [connectors.md](connectors.md) | The Proxmox VE and Home Assistant inventory connectors: what each reads and how it maps to observations, the least-privilege API token and access token, settings, the certificate check shared with the UniFi connector, health checks, what is not read, troubleshooting and the live smoke tests |
| [connectors-unifi.md](connectors-unifi.md) | The UniFi Network connector: deployments and API families with the spike findings, what it reads and the facts it yields, its guarded writes with undo, the guardrails, least-privilege setup of the local account, API key and certificate pin, settings, health check, retries and troubleshooting |
| [backup.md](backup.md) | Backup and restore: what a backup holds, passphrases and recipient key files, writing backups from the command line, the API and the schedule, checking a backup, restoring on a new host and re-forming a cluster, the status and its warnings, the API, audit actions and error codes |
| [upgrades.md](upgrades.md) | Data-directory format and migrations, `tenko upgrade check`, releases, manual upgrade and rollback, updates from the UI, the version layout, modules |
| [languages.md](languages.md) | Language packs: the XLIFF 2.0 format, validation and the report, upload, preview, activation and revert, the template for translators, the data-directory import, storage and caching, limits, the API, audit actions and error codes |
| [audit-export.md](audit-export.md) | The audit export: syslog over UDP, TCP and TLS and rotated files, the RFC 5424, CEF and JSON formats with sequence and hash, chain checkpoints, at-least-once delivery from the leader with cursors, the alarm after a failing sink, TGL-21, the API, `tenko audit export` and offline verification with `tenko audit verify --file`, error codes |
| [observability.md](observability.md) | Metrics and traces: `GET /api/v1/metrics` and the `metrics` token scope, the loopback listener of `[metrics] listen`, the gauge timer, the series catalog with types and labels, scraping with Prometheus, the cost of the metrics core, the live metrics of the start page (the `metrics` topic of the event stream, `Metrics.Snapshot` between controllers), traces over OTLP (`[telemetry]`, the span catalog, propagation, sampling, privacy, cost), the diagnostics of a bug report (`GET /api/v1/system/diagnostics`, "Report a bug" in the UI, `tenko system diagnostics`) and what the node redacts before they leave it |
| [refusals.md](refusals.md) | Every refusal at install, update, start, privileged command, the takeover's host checks and the move from Windows, with its code, object, fix and way through, classed by the rule refuse, fix or warn; the list of what is open against that rule |
| [CONFORMANCE.md](CONFORMANCE.md) | RFC and specification matrix with target phase and status |
| [ROADMAP.md](ROADMAP.md) | Phases 0 to 5 with deliverables, spikes, "Done when" criteria, verification and open questions |
| [adr/README.md](adr/README.md) | Architecture Decision Records: process and index |
| [api/README.md](api/README.md) | The OpenAPI document `openapi.json`: how it is generated, how an operation authenticates, examples |
| [security/README.md](security/README.md) | The public summary of each release's security checks |
| [testing/rules.md](testing/rules.md) | The standing rules for tests |
| [plans/](plans/) | Plans of the slices and phases, their status documents, exit records and requirement traces |

## Identifiers

Requirements, constraints and toggles carry stable IDs that are never reused or renumbered:

| Prefix | Defined in |
|---|---|
| DNS, DHCP, IPAM, SCAN, IAM, OPS, API, CONN, MIG | REQUIREMENTS.md (requirements) |
| CON | REQUIREMENTS.md (design constraints) |
| PER | REQUIREMENTS.md (personas) |
| TGL, NEVER | SECURITY-PROFILES.md |
| RFC numbers | CONFORMANCE.md |
| ADR NNNN | adr/ |

Cite IDs as plain text, for example DNS-20, CON-07 or ADR 0002.

## Rules for changing these documents

- **Add an ADR instead of editing an accepted one.** Accepted ADRs are frozen; a changed decision gets a new ADR that supersedes the old one (see adr/README.md).
- A requirement that is dropped stays in place, marked "Withdrawn" with a reason. New requirements take the next free number in their section.
- A change that implements or tests a specification updates its status in CONFORMANCE.md in the same change.
- All documentation is written in English, as if the repository were public.
