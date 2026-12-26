# Architecture Decision Records

An Architecture Decision Record (ADR) captures one significant decision: the context that forced it, what was decided, what follows from it, and which alternatives were rejected. ADRs are the project's memory of why things are the way they are.

## When to write an ADR

Write an ADR for any decision that is expensive to reverse or that other parts of the system depend on, for example:

- choice of language, storage, replication, UI technology or deployment model;
- adoption of a core library after a spike (for example the DNS wire-format crate after Spike B);
- any permission to use `unsafe` code (required by the `#![forbid(unsafe_code)]` policy, API-16);
- a change to a security property that is not a profile toggle (the never-off list, mTLS between nodes, the PIN coupling rule);
- a phase gate outcome (for example the Spike A storage gate in ADR 0002).

Requirements belong in REQUIREMENTS.md, not in ADRs; an ADR may cite requirement IDs.

## Rules

1. **One decision per file.**
2. **Numbering:** four digits, sequential, never reused. File name `NNNN-short-kebab-title.md`.
3. **Statuses:**

   | Status | Meaning |
   |---|---|
   | Proposed | Under discussion or waiting for evidence (for example a spike). May be edited freely. |
   | Accepted | In force. The text is frozen. |
   | Superseded | Replaced by a later ADR, named in the status line: `Superseded by ADR NNNN`. |

4. **Never edit an accepted ADR.** To change a decision, write a new ADR that supersedes it. The only permitted edit to an accepted ADR is changing its status line to `Superseded by ADR NNNN`. Fixing a typo or a broken link is allowed if it does not change meaning.
5. A superseding ADR states in its Context which ADR it replaces and why.
6. A Proposed ADR moves to Accepted in a change that records the evidence (for example measured results), or is superseded by an ADR that records the alternative.

## Format

```markdown
# ADR NNNN: <title>

- Status: Proposed | Accepted | Superseded by ADR NNNN
- Date: YYYY-MM-DD

## Context

## Decision

## Consequences

## Alternatives considered
```

The date is the date the ADR was written or last changed status.

## Index

| ADR | Title | Status | Date |
|---|---|---|---|
| [0001](0001-implementation-language.md) | Implementation language | Accepted | 2026-10-09 |
| [0002](0002-storage-and-replication.md) | Storage and replication | Accepted with conditions (Spike A passed 2026-10-09) | 2026-10-09 |
| [0003](0003-embedded-spa-ui.md) | Embedded single-page UI | Accepted (mechanism refined by ADR 0008) | 2026-10-09 |
| [0004](0004-single-binary-roles.md) | Single binary with roles | Accepted | 2026-10-09 |
| [0005](0005-ipam-intent-hub.md) | IPAM as the intent hub | Accepted | 2026-10-09 |
| [0006](0006-connector-architecture.md) | Connector architecture | Accepted (boundary refined by ADR 0012) | 2026-10-09 |
| [0007](0007-delivery-order.md) | Delivery order | Accepted | 2026-10-09 |
| [0008](0008-ui-embedding-and-sse.md) | UI embedding, static serving and SSE | Accepted | 2026-10-09 |
| [0009](0009-dns-wire-format-and-udp-io.md) | DNS wire-format crate and UDP I/O design | Accepted | 2026-10-09 |
| [0010](0010-webauthn-relying-party.md) | WebAuthn relying-party implementation without OpenSSL | Accepted | 2026-10-09 |
| [0011](0011-store-write-model.md) | Store write model | Accepted | 2026-10-09 |
| [0012](0012-connector-plugins.md) | Connectors as plugins over a published protocol | Accepted | 2026-10-09 |
| [0013](0013-partitions.md) | Partitions and multi-site ownership | Accepted | 2026-10-11 |
| [0014](0014-controller-cluster.md) | The controller cluster | Accepted | 2026-10-10 |
| [0015](0015-scoped-authorization.md) | Scoped authorization, service accounts and scoped tokens | Accepted | 2026-10-11 |
| [0016](0016-backup-and-restore.md) | Backup and restore | Accepted (a restore by the service added by ADR 0023) | 2026-10-11 |
| [0017](0017-dns-data-model-and-serving-path.md) | DNS data model and serving path | Proposed | 2026-10-17 |
| [0018](0018-dnssec-key-handling-and-signing.md) | DNSSEC key handling and signing | Proposed | 2026-10-18 |
| [0019](0019-dhcp-data-model-and-lease-path.md) | DHCP data model and lease path | Proposed | 2026-10-21 |
| [0020](0020-ddns-from-dhcp.md) | DDNS from DHCP | Proposed | 2026-10-21 |
| [0021](0021-recursive-resolution-and-validation.md) | Recursive resolution and validation | Accepted | 2026-10-22 |
| [0022](0022-licensing-model.md) | Licensing model: BSL 1.1 with an internal-use grant, AGPL as the Change License, a CLA | Accepted | 2026-10-22 |
| [0023](0023-no-root-after-installation.md) | No root after the first installation | Accepted (root's command for the local stop added by ADR 0040; the installer's calls to the running node run as the service account by ADR 0041; the confirm of a held clock by root proposed in ADR 0042) | 2026-10-24 |
| [0025](0025-dhcp-failover-and-data-plane-ha.md) | DHCP failover and data-plane high availability | Accepted | 2026-10-25 |
| [0026](0026-kerberos-and-directory-identity.md) | Kerberos and directory identity | Accepted | 2026-10-25 |
| [0027](0027-moving-clients-and-the-short-lease.md) | Moving clients and the short lease before a move | Proposed | 2026-10-26 |
| [0028](0028-port-bounce-and-client-kick.md) | Bouncing a port and kicking a client after a move | Proposed | 2026-10-26 |
| [0029](0029-an-agent-tool-with-guard-rails.md) | An agent tool with guard rails: `tenko mcp`, bounded reads, writes as proposals a person approves | Proposed | 2026-10-29 |
| [0030](0030-durability-classes-of-the-lease-path.md) | Durability classes of the lease path: the lease row before the ACK, its history and facts within a second; group commit with a bound, snapshots by entries, compression on disk | Accepted (points 1 to 5 amended by ADR 0031) | 2026-10-30 |
| [0031](0031-the-lease-table-is-the-observation-source.md) | The lease table is the DHCP observation source: no fact rows from DHCP, the reconciler reads the leases through a view, a lean history row, the grant time in the lease row | Accepted (point h amended 2026-11-22: ended DHCPv6 rows are deleted) | 2026-10-31 |
| [0032](0032-plugins-as-processes.md) | Plugins as processes from the `tenko-plugins` repository: the HTTP API as the contract, one transient user per plugin, scoped tokens from a manifest, verified, community and local tiers | Proposed | 2026-11-01 |
| [0033](0033-mirrored-sources.md) | Mirrored sources: a pushed migration source with a token that writes one mirror and nothing else | Accepted (2026-11-20, E73 passes); decision 6 superseded in part by ADR 0034 | 2026-11-05 |
| [0034](0034-zone-flip-and-adoption.md) | The flip of a zone in place and the adoption of mirrored leases and names | Proposed | 2026-11-05 |
| [0035](0035-integration-client-certificates.md) | Client certificates for integrations: a separate integration CA, a dedicated mutual-TLS listener, enrollment with an HMAC proof, service-account tokens bound to a certificate lineage | Accepted | 2026-11-19 |
| [0038](0038-takeover-script-and-delegated-session.md) | A takeover script from the release, approved in the UI: a delegated session bound to one run | Proposed | 2026-11-20 |
| [0040](0040-root-command-for-the-local-stop.md) | Root's command for the local stop of a role: a root-owned script that writes one file and restarts the service | Proposed (a change of items 2 and 3 proposed in ADR 0042) | 2026-11-30 |
| [0041](0041-installer-clients-as-the-account.md) | The installer's calls to the running node run as the service account | Proposed | 2026-11-30 |
| [0042](0042-local-recovery-of-a-held-clock.md) | Local diagnosis and recovery of a held clock: root writes a request, the running service judges it | Proposed | 2026-12-22 |
