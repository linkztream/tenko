# Reconciliation: observations, proposals and adoption

This page describes how Tenko DDI keeps what its sources see apart from what IPAM intends, how the reconciler compares the two, and how a difference becomes a proposal that a person, or the adoption policy of a prefix, decides. It is for an operator who reviews proposals and for a developer who adds a source or a rule. It describes the behavior of the `observe`, `reconcile` and `proposals` modules of the `tenko-ipam` crate and of the API routes on top of them; where this page and the code differ, the code is right. The decision behind the design is [ADR 0005](adr/0005-ipam-intent-hub.md), the requirements are IPAM-12 to IPAM-17, IPAM-19 and IPAM-21 in [REQUIREMENTS.md](REQUIREMENTS.md), and the summary is the section "IPAM as the intent hub" in [ARCHITECTURE.md](ARCHITECTURE.md).

Terms used below: **intent** is what IPAM records as wanted (hosts, interfaces, addresses, prefixes). A **source** is anything that reports observations: a connector instance, a probe, the DNS zones and the DHCP leases of Tenko's own engines. A **fact** is one source's latest knowledge of one subject. A **proposal** is a suggested change of intent that the reconciler derives from facts and that waits for a decision.

Contents:

1. [Intent and observation](#1-intent-and-observation)
2. [The observation layer](#2-the-observation-layer)
3. [The reconciler](#3-the-reconciler)
4. [Proposals](#4-proposals)
5. [Decisions](#5-decisions)
6. [Adoption policies](#6-adoption-policies)
7. [Moves](#7-moves)
8. [What later sources add](#8-what-later-sources-add)
9. [Tables, endpoints and events](#9-tables-endpoints-and-events)
10. [The DNS actuator](#10-the-dns-actuator)
11. [The reconciliation view](#11-the-reconciliation-view)
12. [The findings model](#12-the-findings-model)

## 1. Intent and observation

IPAM holds intent: host X has address Y in network Z, with an assignment mode, a DNS name and a VLAN (IPAM-12). Everything the sources report is stored in separate tables, the `ipam.obs.*` tables, and never overwrites intent. The reconciler reads both layers and keeps a list of proposals in step with the differences it finds (IPAM-13). The rules that follow from ADR 0005:

- **Observations never become intent by themselves** (IPAM-15). A person approves a proposal, or an adoption policy that a person set on a prefix applies it. Adopting every observation automatically was rejected in the ADR, because a rogue device would become intended state.
- **Intent wins for managed hosts** (IPAM-16). A disagreement with a `static` or `reserved` host is a warning for a person, never something a policy applies. A locked host gets no proposal that would change it, and an `unmanaged` host gets none at all (section 4.4).
- **Every change is a job and is audited** (IPAM-17). Approvals, rejections and adoptions run as inline one-step jobs and write one audit record each; the reconciler's own steps (open, refresh, supersede, expire, delete) are counted in the record of the batch that writes them (section 5.4).

The reconciler described here works from observation to intent: it proposes changes to intent. It calls one actuator, the DNS actuator, which writes the `ipam` records after a run (sections 3.2 and 10). The other direction from intent to DHCP and to the network belongs to the move job (section 7) and to the reservations that IPAM writes for the DHCP role (section 8).

## 2. The observation layer

### 2.1 Sources and keys

An observation names its source. Tenko turns the source into a canonical text, the **source key**, which is the first part of every fact key.

| Source | Source key | Delivered by |
|---|---|---|
| Inventory connector | `inventory:<connector id>` | The connector host (Phase 1) |
| Network controller connector | `network_controller:<connector id>` | The connector host (Phase 1) |
| Probe | `probe:<node>:<method>`, method one of `arp`, `nd`, `icmp`, `tcp_connect`, `reverse_dns`, `mdns`, `llmnr`, `snmp`, and the raw-socket methods `arp_sweep`, `tcp_syn`, `os_fingerprint`, `lldp`, `dhcp_snoop` (Linux with `CAP_NET_RAW`) | Probes (WP2.3, see [scanning.md](scanning.md)) |
| DNS zone | `dns:<zone>` (the parent zone for an RFC 2317 zone) | The reconciler, from the zones in the store (Phase 2, section 10) |
| DHCP node | `dhcp:<node>` | The `dhcp` role's lease tables, read through the lease view; no fact rows (Phase 3, [dhcp.md](dhcp.md) section 12.3, [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md)) |

A probe method is part of the key, so the ARP and the ICMP sightings of one probe are different sources with separate facts.

**Two shapes of source.** The facts of every source but `dhcp:<node>` are rows of `ipam.obs.facts`. The `dhcp` role writes none: its lease tables `dhcp.leases` and `dhcp.leases6` are the source, and `tenko_ipam::observe::dhcp::LeaseFacts` presents each lease row as the facts it stands for (section 2.2, Lease facts). Every reader reads both shapes through one trait, `FactSource` of `tenko_ipam::observe::source`, implemented by `StoredFacts` (the stored facts) and `LeaseFacts` and joined by `Observations`: the rules of a run, the adoption and the move step, the reconciliation view (section 11), the findings, the observation API and the topology. None of them knows which shape a fact had. A stored fact of a `dhcp:*` source that a version before [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md) wrote is never read; the retention (section 2.4) removes it.

### 2.2 Facts

A fact is stored once per source and subject, under the key (source key, subject key). The subject is the source's own identity of the thing it reports; two reports of one subject by one source are the same fact, refreshed. Facts of different sources about the same device are never merged. The picture across sources is computed when it is read (section 2.5).

| Subject type | Subject key | Reported by | What the fact names |
|---|---|---|---|
| `host` | `host:<external id>` | Inventory connectors | Name, MAC addresses, IP addresses, OS, platform, parent host, tags, and the power state (`running` or `stopped`) when the source tells it, as the Proxmox VE connector does for its guests |
| `address` | `address:<vrf>/<ip>` | Probes, DHCP leases | The address, the MAC address behind it when known, and the VRF of the source; for a lease the client's MAC address, `last_seen` the client's last transaction and `expires_at` the end of the binding (for a conflict, the MAC address that answered the probe, if any, until the hold ends) |
| `attachment` | `attachment:<mac>` | Network controllers, SNMP and LLDP probes | The client's switch or access point, port, SSID and VLAN |
| `services` | `services:<ip>` | Probes | Open TCP ports, and the ones that answered a TLS handshake (SCAN-08) |
| `os` | `os:<ip>` | Probes | An OS guess and its confidence (SCAN-08) |
| `name` | `name:<ip>` | Probes, network controllers, DHCP leases | A name found for an address (reverse DNS, mDNS, LLMNR, the `sysName` of a polled device, the name of a client on a network controller, or the FQDN of option 81, else the host name of option 12, of a lease). It is not a sighting of the address |
| `vendor` | `vendor:<mac>` | Probes, network controllers, inventory connectors | The vendor of a MAC address: the organization its OUI is registered to, the vendor a network controller reports for a client, or the manufacturer an inventory source reports for a device |
| `link` | `link:<device>\|<port>\|<device>\|<port>\|<kind>` | Network controllers, SNMP and LLDP probes | A link between two devices (IPAM-20); the same fact whichever end the source names first |
| `network` | `network:<controller reference>` | Network controllers | A network of the controller (for UniFi the network's `_id`, not the VLAN): its name, subnet without host bits, VLAN id (none for the untagged default network), what the controller does for DHCP on it (`disabled`, `relay` or `server`) and whether Tenko or the controller is reached through it. It names no device and is no sighting of an address; the reconciler compares it with the VLANs and prefixes of intent (section 4.10) |

A fact carries the source and the subject (as structure and as canonical text), `observed` (the latest report with every attribute the source gave), `observation` (the observation that first reported the fact or last changed its attributes), `first_seen` and `last_seen` (the source's own times), `received_at` (when Tenko last wrote the fact), `expires_at`, `sightings` with `counted_at` (the number of counted sightings and the source time of the last one), and the store `revision`. A fact is **current** while `expires_at` is empty or in the future. Expired facts stay readable until retention removes them (section 2.4); the reconciler's rules use current facts only.

**Lease facts.** The facts of `dhcp:<node>` do not come through ingest (section 2.3) and are not stored: the lease row is the fact. Its `last_seen` is the row's client transaction time, its `first_seen` the grant time (`granted`, else the client transaction time), its `expires_at` the end of the binding (for a conflict, the end of its hold) and its revision the row's; a sighting counts once per refresh interval between the grant and the last transaction. A released, expired or reset row stands for facts that expired at its client transaction time or its end, whichever came first, an abandoned row (a conflict or a decline) for the conflict's address fact until its hold ends, and a `free` or `backup` row for none. A binding that runs out needs no write: its facts expire with it. A row whose facts ended longer ago than the observation retention (section 2.4) is not presented at all, so ghost addresses and "seen since" age out as they did with stored facts. A DHCPv4 lease row is never deleted; an ended DHCPv6 row is deleted once the DDNS worker has taken in any names it holds ([dhcp.md](dhcp.md) section 19.5), and its facts leave the view with it, so such an address stops showing as seen recently when its lease ends. For an address of intent the last sighting (`ipam.obs.last_seen`) stays; since the reconciler writes it at most once per refresh interval (15 minutes), such an address is proposed as orphaned at most one interval sooner than before. The view keeps one compact entry per lease row in memory, follows the store's change stream off the apply path, and is built again from the lease tables at start and after a snapshot install; [dhcp.md](dhcp.md) section 12.3 has the details.

### 2.3 Ingest

Ingest turns one batch of observations of one source into changes to that source's facts. It is written as one batch by `system:reconciler` with the audit action `ipam.observation.ingest`. The rules keep a quiet network from rewriting its facts on every poll:

- A subject seen for the first time is a new fact with one sighting. A host observation with an empty external id is refused and counted as skipped.
- A known fact is written again only when its attributes changed, when it had expired, or when a refresh is due. A refresh is due when the source's time has passed the last sighting by the refresh interval (15 minutes), or when the stored lifetime has less than half of a fresh lifetime left, so that a fact never lapses between two polls. Otherwise the report counts the fact as unchanged and writes nothing, so a repeated poll of an unchanged inventory writes nothing at all.
- A sighting is counted at most once per refresh interval. Counted sightings are what the adoption constraint `min_sightings` measures.
- A **complete** batch is the source's whole picture. The facts of the batch's source that it no longer reports expire at once (their `expires_at` becomes the receive time), even when the batch is empty. Observations of other sources inside the batch are ingested but never expired by it. Facts are not deleted here.
- Two observations of one subject inside one batch: the later one by source time wins, and for equal times the later position.
- An observation of a source `dhcp:<node>` is refused and counted as skipped: the lease tables are that source, and ingest never expires the facts of one.
- Every fact write expects the revision it read. A concurrent writer makes the ingest read again with linearizable consistency and retry, up to 8 attempts, then it fails with `ipam.contended`.

The report of an ingest counts `new`, `changed`, `refreshed`, `unchanged`, `gone` and `skipped` facts and carries the revision of the write, which is empty when nothing was written. The audit record names the source and the counts.

### 2.4 Retention

Facts whose last sighting is older than the retention (30 days by default, section 3.1.1) are deleted together with their index rows, at most 2,000 per batch and 128 KiB of keys (a batch that only deletes passes a store close to its disk reserve up to 256 KiB), with the audit action `ipam.observation.purge`. The same pass deletes the last sightings of intent objects that no longer exist (section 2.6) and every closed proposal whose last change is older than the retention (section 4.2), in batches of the same size with one `ipam.observation.purge` record each (context `proposals` and `cutoff`). A batch that loses a race with an ingest is skipped, and the next pass takes what is still old. The leader runs the purge every hour by default. Fact rows of a `dhcp:*` source that a version before [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md) wrote are not read; they leave by this retention, 30 days after their last sighting, and are not removed at start (the purge reads `ipam.obs.facts` itself, not through the stored-facts source that skips them, so it does remove them). The lease view applies the same retention: the reconciler hands it the setting in force before every run and purge (`LeaseFacts::set_retention`), and a lease row whose facts ended longer ago than that is not presented. Because expiry and deletion are separate, a device that vanished stays visible as an expired fact for 30 days after its last sighting.

### 2.5 The computed view

`GET /api/v1/observations/{subject}` computes the picture of one subject across all sources. The subject is a MAC address (`00:00:5e:00:53:01` or `00-00-5E-00-53-01`), an IP address or a name; a name is compared as a whole and without case, and inventory hosts and the `name` facts of probes have names. The answer has four parts:

- **`facts`**: every fact that names the subject, found through the index tables, current facts first and then by last sighting, newest first.
- **`summary`**: whether any fact is current, the sources with a current fact, the first and last sighting, and the sorted, de-duplicated MAC addresses, IP addresses, names, operating systems, platforms, parent hosts, open TCP ports, the open TCP ports that answered a TLS handshake (`tls_tcp`), vendors, attachments (one per source and MAC address) and tags. It draws on the current facts, or on all facts when none is current.
- **`intent`**: the live hosts, interfaces, addresses and VRFs that match. Interfaces match by MAC address, addresses by IP address in any VRF, hosts by name and through their interfaces.
- **`sightings`**: the last sightings of the matching addresses and interfaces (section 2.6).

A subject that no fact names answers 404 `ipam.not_found`; a subject that cannot be one (empty, over 253 characters or with control characters) answers 400 `ipam.validation`.

`GET /api/v1/observations` lists the facts themselves. The filters are `source` (a source key, or a connector id, which matches both the inventory and the network controller source of that connector), `type` (a subject type from section 2.2), `mac`, `ip`, `within` (a network, matching facts that name an address inside it), `q` (case-insensitive text over the subject key, name, OS, platform, parent, tags and attachment device) and `current` (`true` for current facts, `false` for expired ones). `sort` takes `last_seen`, `first_seen`, `source` and `subject` with a leading `-` for descending, and defaults to `-last_seen`. Paging uses `limit` (1 to 1,000, default 100), `cursor` and `at_least` like every list.

### 2.6 Last sightings of intent

The table `ipam.obs.last_seen` records when an address or an interface of intent was last matched by a current fact: the time of the sighting, the source key and the observation behind it. The reconciler writes it during a run, not at ingest, and at most once per object and refresh interval. An address is matched by a fact that names its IP address in its VRF, an interface by a fact that names its MAC address. The orphan rule (section 4.7) reads these records, and the computed view returns them.

### 2.7 What the connector host hands over

The connector host (`tenko-connect`) normalizes what a plugin reports before it reaches the observation layer, with these rules:

- An inventory batch becomes one `host` observation per host, with sorted and de-duplicated MAC and IP addresses and de-duplicated tags, and one `vendor` observation per MAC address the batch reports a vendor for (the last report of a MAC address wins). A network controller topology becomes one `attachment` observation per client, one `vendor` observation per client with a vendor, one `name` observation per client with a name and an address, one `link` observation per link, and one `network` observation per network (one per controller reference; a VLAN id outside 1 to 4094 is dropped), always as a complete batch.
- The batch keeps the source's time, unless that lies more than five minutes ahead of the host's clock. Then the host's receive time is used and a warning is recorded.
- Every observation expires three poll intervals after it was received, but not sooner than 15 minutes.
- Every batch names its source, so a complete batch with no observations still tells which facts are gone.

The server hands the batches to the reconciler through a function sink (`sink_fn`), which calls `Reconciler::ingest`. Without a reconciler the host uses a sink that discards the observations and records only their counts. A sink that returns an error makes the connector run fail.

## 3. The reconciler

### 3.1 When it runs

The loop and the purge are the leader service `ipam.reconcile`: they run on the controller that leads and nowhere else (on a single controller, at once). A run starts:

- right after the controller takes office, and then on an interval (every 5 minutes by default);
- 2 seconds (the debounce) after an ingest that wrote something, on whichever controller it happened: an ingest on a follower reaches the leader as a write to `ipam.obs.facts`, and the leader watches that table (a lease change makes a light run, below);
- 2 seconds after a change to the intent tables, to a reverse template or to an adoption policy, including a change a person just made by approving a proposal;
- 2 seconds after a change to the DNS zones or records (`dns.zones`, `dns.rrsets`), so that a hand-deleted `ipam` record comes back (section 10), except a change of DHCP's names alone (below);
- on demand with `POST /api/v1/proposals/reconcile` (section 5.3), on the controller that answers.

**DHCP's changes.** Which change sets schedule a run, and what the run does, follows from what changed (`tenko_ipam::reconcile::signal`):

| A change set of | Schedules | The rules (step 3) | The DNS steps read the zones again |
|---|---|---|---|
| RRsets of the origin `dhcp` only (the DDNS worker's A, AAAA, DHCID and PTR sets with the zone's SOA serial step; a deletion counts as DHCP's when the `dhcp` role, `system:dhcp`, wrote the change set) | nothing | | |
| lease rows (taken in by the lease view; not a change set of the facts table) | a light run | no: the waiting moves are confirmed (section 7), the rest waits for the periodic run | no |
| other facts (an ingest of a probe, a connector, the zones' records) | a run | yes | no |
| the intent, a reverse template, an adoption policy | a run | yes | the plan only (not for a policy) |
| an RRset of any other origin (a hand-written or an `ipam` set, also beside DHCP's in the same change set), a zone | a run | yes | yes |

The zones' facts take `ipam` and `manual` records only (section 10), a lease change wakes the reconciler through the lease view ([dhcp.md](dhcp.md) section 12.3), after the view has taken it in. The DNS actuator writes `ipam` sets only, so DHCP's names give a run nothing to do: a DHCP record is no DNS fact, and the name of a lease shows in the reconciliation view as the lease's own `name` fact. A busy DHCP server commits up to a thousand leases a second; the view's signal starts at most one light run within the 2-second debounce, never a run of the rules over every fact, so the proposals for its clients (a discovered host per unknown device) wait for the periodic run instead, while a move that waits for a lease is still confirmed within the debounce. A run of the rules records the change epoch it ran at whether its write succeeded or not, so a failed pass is tried again by the next change of another kind or the periodic run, not by every lease. A run whose DNS inputs did not move since the last run that read them takes over that run's facts of the zones and its DNS findings, and skips the actuator when its last run wrote everything it planned (the report then shows the actuator with nothing written). The SOA set and the signer's rows are read by no step. The periodic run, the first run after taking office and the run on demand always do everything, so what this leaves out (a DHCP name that took over a record of another origin under `replace`) is seen within the interval. M31's stand-in measured the difference (`bench/phase3-dhcp/results/2026-10-22-m31-ddns.md`).

The service also purges old facts on its own timer (every hour by default). Its writes carry the leader epoch as a precondition, so a controller that lost the leadership commits nothing more; it stops when the leadership moves, and the new leader runs at once. Ingest stays on every controller.

### 3.1.1 Settings

The settings are the same on every controller: they live in the store (`ipam.reconciler_settings`), replicate, and are changed through the API with audit. There is no `[reconciler]` section in `tenko.toml`. The `ipam` start step seeds the table from the defaults when it is empty, and the reconciler reads the settings at every run, so a change applies at the next run (a new interval from the next wait) without a restart.

| Setting | Default | Limits | Meaning |
|---|---|---|---|
| `interval_secs` | 300 (5 minutes) | 30 to 86,400 | Interval of periodic runs |
| `debounce_secs` | 2 | 0 to 300 | Delay of a run after an ingest or an intent change |
| `orphan_after_secs` | 604,800 (7 days) | 3,600 to 31,536,000 | How long an address that was seen may go unseen before it is proposed as orphaned |
| `retention_secs` | 2,592,000 (30 days) | 86,400 to 31,536,000 | How long a fact is kept after its last sighting (section 2.4) |
| `refresh_secs` | 900 (15 minutes) | 60 to 86,400, and shorter than the retention | Refresh interval of an unchanged fact, and the shortest interval between two counted sightings |
| `purge_interval_secs` | 3,600 (1 hour) | 300 to 86,400 | Interval of retention purges |
| `adopt` | on | | Whether adoption policies are applied; off means every proposal waits for a person |
| `dns_actuator` | on | | Whether the DNS actuator writes after every run while the DNS module runs (section 10); off, its findings are still proposed |
| `dns_orphans` | `remove` | `remove`, `propose` | What happens to an `ipam` RRset whose address lost its name or its intent: deleted, or kept and proposed |

`max_attempts` (8 repeats of a run or an ingest that loses races with other writers) is a constant of the code, not a setting.

`GET /api/v1/settings/reconciler` (`get_reconciler_settings`) returns the settings with an `ETag`; `PUT /api/v1/settings/reconciler` (`update_reconciler_settings`) replaces all of them, honors `If-Match` (409 when stale), refuses a value outside its limits with 422 `ipam.reconciler.settings.invalid` (parameter `field`), and is audited as `ipam.reconciler.settings.update` with one change per field. Both are for administrators only. The same settings are on the page Settings, Reconciler of the web UI.

### 3.2 What a run does

1. It reads one consistent view: the live intent, every fact, the open proposals, the remembered rejections, the adoption policies and the last sightings.
2. It brings the last sightings of addresses and interfaces up to date from the current facts.
3. It evaluates the rules (section 4) and writes the proposals accordingly: it opens new proposals, refreshes unchanged ones, replaces changed ones and deletes those that no longer hold. Steps 2 and 3 are written by `system:reconciler` in batches under the store's batch limit (`max_batch_bytes`, 16 MiB by default, read from the store): the sightings and the proposals in subject-key order, each proposal's rows complete in one batch, so that any prefix of the batches leaves the tables consistent and the next run writes what is left, and last the writes that only delete (the removals of section 4.2), in batches of their own of at most 128 KiB, so that a store close to its disk reserve, which lets only small deletions through, still takes them and the run's totals ride on the last of them. A run that fits writes one batch, or two when it also removes; a run that opens tens of thousands of discovered hosts (a DHCP server's unknown clients) writes several, each filled to three quarters of the limit. Every batch carries the leader's epoch and one audit record `ipam.reconcile.run` with what it wrote: `proposals` (the rows), `opened`, `refreshed`, `superseded`, `expired`, `deleted`, `bounded` and `sightings`; the last one adds the run's `batches` and `unwritten` items. A batch the store refuses is tried once more as two halves; what fails again is counted on the report as `unwritten` with the error code, the run goes on with the next batch, and the next run writes those items. When the last batch is refused, the totals are written in a record of their own; a store that refuses that too (close to its disk reserve, a run that removed nothing) leaves a warning in the log, and the run ends as usual. A run that finds nothing to change writes nothing. A run that removes open discovered hosts at the bound logs a warning with their count.
4. It applies the open proposals that an adoption policy covers (section 6), each in its own inline job.
5. With the DNS module, the DNS actuator writes the records of the intent and keeps the reverse zones (section 10). Its findings joined the rules of step 3, from the same view; the DNS records were ingested as observations before step 1.
6. It completes the observation step of move jobs when a current fact shows the device at its new address (section 7).

The answer of a run, `ReconcileReport`, counts `opened`, `refreshed`, `unchanged`, `superseded`, `expired`, `suppressed` (subjects not opened again because a person rejected the same evidence), `adopted`, `adoption_failures`, `sightings` (last sightings written) and `moves_confirmed`, carries the `revision` of the proposal write (its last batch), `batches` (how many the write took; 0 when nothing changed), `unwritten` (proposal writes and sightings a batch failed twice on, for the next run) and `failure` (the error code of the last failed batch), and with the DNS actuator `dns`: `zones_created`, `zones_adopted`, `rrsets_changed`, `batches`, the `failures` (zone, code, detail) and the `revision` of its last write.

### 3.3 Where an observed address belongs

Every rule first places each address that a current fact names. A fact names an address through an `address`, `host`, `services` or `os` fact; an attachment names only a MAC address, and a link names nothing. Addresses that IPAM does not track are ignored: loopback, link-local, multicast and unspecified addresses, and the IPv4 broadcast address. A `host` fact with exactly one MAC address pairs it with each of its addresses. With several MAC addresses the pairing is unknown, so each MAC address and each address stands alone.

| Placement | Meaning |
|---|---|
| In a network | A prefix with the role `network` in the VRF contains the address; the most specific one counts |
| Outside | The VRF is known but no network prefix contains the address. A supernet does not count as a network |
| Unplaced | Several VRFs have a network for the address and the source names none, or no network contains it and there is no default VRF. No rule produces anything for it |

The VRF comes from the source when the source names one, as probe `address` facts do. Otherwise Tenko looks at the VRFs that have a network containing the address: if there is exactly one, the address belongs there; if there is none, it is outside in the default VRF (the VRF `default` of the tenant `default`, or the only VRF), and unplaced when there is no default VRF; if there are several, it is unplaced.

### 3.3.1 Dormant claims and decommissioned hosts

A `host` fact whose power state is `stopped` names the addresses the host is configured with, not addresses in use: an old guest kept as a fallback still carries the address of the guest that replaced it. Its addresses are **dormant claims** (`tenko_ipam::reconcile::dormant`):

- A dormant claim raises no conflict against a live claim: a running guest, a lease, a scan sighting. Where a live claim of another device (or of a device without a MAC address) sees the same address in the same VRF, the dormant claim is set aside before the rules run, so no rule reads it (no conflict, no discovered host, no address suggestion for it).
- A dormant claim alone at its address stays a sighting for every rule except the conflicts: a stopped guest still makes a discovered host, records its last sighting and fills its address. It becomes a conflict only when both claims are live, so two stopped guests on one address are no conflict, and neither is a stopped guest configured with an address that intent gives another device.
- The web UI shows a dormant claim on the host page and on the address page as "configured on the stopped guest `<name>`", from the facts' power state.
- A DNS record is never a sighting (section 8), so it neither overrides a dormant claim nor conflicts with one.

A **decommissioned host** (the lifecycle state of [ARCHITECTURE.md](ARCHITECTURE.md), "Hosts and their lifecycle") released its addresses, and its facts raise nothing: the pairs of a MAC address whose live interfaces all belong to decommissioned hosts are left out before the rules run, and the address rules skip a decommissioned host whose MAC address another host shares. Its interfaces still carry the MAC addresses, so the device is not proposed as a new host either.

### 3.4 Concurrency

- Runs never overlap on one controller; a run waits for the one before it.
- Every row a run reads carries its revision as a precondition of the write: the proposals, the open-key rows, the remembered rejections and the sightings. When a concurrent writer invalidates a batch, the batches before it stay, and the run reads again with linearizable consistency and repeats for what is left, up to `max_attempts`, then fails with `ipam.contended`; a proposal an earlier pass of the run wrote is counted once. At most one proposal per subject key is open, because opening one expects the open-key row to be absent or unchanged.
- In a cluster only the leader runs the loop (section 3.1). A run on demand on another controller and the leader's run are kept apart by the same preconditions; the leader's writes also carry its epoch.

## 4. Proposals

### 4.1 Fields

| Field | Meaning |
|---|---|
| `id`, `revision` | Identifier; the store revision, which is the `ETag` and the `If-Match` value of decisions |
| `kind`, `rule`, `key` | The kind (`discovered_host`, `orphaned_intent`, `address_mismatch`, `conflict`, `outside_prefixes`, `vlan_discovered`, `prefix_vlan_mismatch` or `host_name`), the stable code of the rule such as `ipam.reconcile.discovered_mac`, and the subject key (section 4.3) |
| `severity`, `state` | `info`, `warning` or `critical`; and the state of section 4.2 |
| `subject` | What it concerns: `mac`, `ip`, `cidr`, `vrf`, `prefix` (the most specific network of the address), `name` and the intent `objects` involved |
| `summary`, `params` | A one-line English summary and the named values it was built from; the UI translates the rule with `params` |
| `evidence` | The facts behind it, one entry per fact and pair: source, subject key, observation, MAC address, IP address, name, first and last sighting, counted sightings |
| `commands`, `fingerprint` | The IPAM commands an approval applies (empty for conflicts and some mismatches); SHA-256 over the kind, the key, the evidence identities and the shape of the suggestion |
| `choices` | The names on offer (section 4.11): one entry per name with `name`, `proposed` (the first), the `sources` that give it (`source`, `source_key`, the name as `given`, `last_seen`) and `last_seen`; absent when there is nothing to choose |
| `created`, `updated`, `decided`, `reason` | Times, who decided and when, and the rejection or expiry reason |
| `adopted_by`, `results`, `superseded_by`, `adoption_error` | The prefix whose policy adopted it, the objects its commands created or changed, the proposal that replaced it, and the error code of a failed adoption |

### 4.2 States

| State | Reached by | `decided` |
|---|---|---|
| `open` | The reconciler opens it | Empty |
| `accepted` | A person approves it, or a policy adopts it. The commands were applied and `results` lists the objects | The person, or `system:reconciler` with `adopted_by` set |
| `rejected` | A person rejects it. The evidence is remembered | The person, with the reason |
| `expired` | Written by earlier versions when the rules no longer produced its key; such rows stay until the purge | `system:reconciler`, with the reason |
| `superseded` | Written by earlier versions when a newer proposal about the same key replaced it (`superseded_by`); such rows stay until the purge | `system:reconciler` |

Only an open proposal can be decided. The other states are final; a list returns all states unless `state` limits it. What stays in the table:

- **A proposal the reconciler closes itself** is deleted, not kept closed, and counted in the batch's record: `expired` and `deleted` when the rules no longer produce its key (the device is gone, intent caught up, the host was locked or deleted), `superseded` and `deleted` when they produce the key with other evidence or commands and a new proposal takes its place. It carries no person's decision, and the facts keep what it was about visible for the retention, in the lease view and in the reconciliation view. Without this, a source that reports what a client chooses (a lease released and taken again under a new MAC address, a sighting under an invented MAC address or at an invented address) would leave a closed row for every value it invents.
- **The open discovered hosts of a network never outnumber its assignable addresses** (254 in a /24; edge addresses do not count). The rules raise at most one per address that no other device shares, so the devices that are present always fit. While the clock guard holds expiry (section 4.3), the proposals of devices that left stay open, and once a network's would exceed its addresses the oldest sightings among them are deleted, counted as `bounded`. A device that is present is never removed for one that left. This bound is a count and needs no trusted clock. While the clock guard holds expiry, the open discovered hosts outside every IPv4 network that no current sighting stands for are held to the number of distinct MAC addresses the facts within the retention name, oldest sighting first, so those whose facts were overwritten leave.
- **A decided proposal** (a person's approval or rejection, a policy's adoption) and a closed row an earlier version wrote are deleted once their last change is older than the fact retention (section 2.4), on the purge timer. A remembered rejection stays (it is keyed by subject, not by proposal).

Each removal that no new proposal replaces is a batch that only deletes, with one audit record that counts it.

### 4.3 Subject keys, fingerprint and rejection memory

The subject key makes a proposal unique among the open ones. The rules produce these keys:

| Rule | Key |
|---|---|
| `discovered_mac` | `discovered_host/mac:<mac>` |
| `discovered_address` | `discovered_host/ip:<vrf>/<ip>` |
| `address_unrecorded`, `address_mismatch` | `address_mismatch/interface:<interface>/<vrf>/<v4 or v6>` |
| `orphaned_address` | `orphaned_intent/address:<address id>` |
| `conflict_shared_address` | `conflict/shared:<vrf>/<ip>` |
| `conflict_networks` | `conflict/networks:<mac>/<v4 or v6>` |
| `conflict_address_taken` | `conflict/taken:<address id>` |
| `outside_prefixes` | `outside_prefixes/<vrf>/<cidr>` |
| `vlan_discovered` | `vlan_discovered/<site or global>/<vid>` |
| `prefix_vlan_unset`, `prefix_vlan_differs` | `prefix_vlan_mismatch/<prefix id>` |
| `placeholder_name`, `preferred_name`, `name_conflict` | `host_name/host:<host id>` |

The fingerprint covers what the proposal says, not when or with which generated identifiers: times, sighting counts and the identifiers of objects the commands would create do not count. Each run compares the candidate for a key with the open proposal of that key:

- **Same fingerprint:** the proposal is kept. Its evidence, summary, parameters and severity are rewritten only when the newest sighting is at least a refresh interval later or the sighting count grew; otherwise nothing is written.
- **Other fingerprint:** the open proposal is deleted and a new one is opened in the same batch (counted as `superseded`).
- **No candidate:** the open proposal is deleted (counted as `expired`, section 4.2). While the clock guard holds destruction (finding `sys.clock.jumped` or `sys.clock.held`) no proposal expires and no fact is purged (section 2.4): which facts are current follows the clock, so the run waits until the clock is trusted again. Only the bound on a network's discovered hosts still holds then.

**Rejection memory.** A rejection stores the fingerprint under the subject key. While the rules produce the same fingerprint for that key, the subject is not opened again and the run counts it as suppressed. When the evidence changes, the proposal opens again and the stored rejection is forgotten. A rejected conflict therefore stays quiet until the conflict looks different.

**Kept conflicts.** "Keep both" on an address conflict (section 4.8) is a rejection that also stores the MAC addresses of the conflict (`kept` on the rejection row): the address is an exception, and the subject stays quiet while the same devices share it, even when another source starts to report them or a fact's observation changes, which would reopen a plain rejection. A conflict with another set of devices opens again, and the exception is forgotten with the rejection.

**Host names.** A discovered host takes the real name the sources give, lowercased, with characters outside `a-z`, `0-9`, `-`, `_` and `.` replaced by `-` ("Web 01" becomes `web-01`); when they give several, the name authority decides (section 4.11). A placeholder is no name. Without a real name it is `host-<mac without separators>` or `host-<address with dashes>`. When the name is taken in the default tenant, or promised by another open proposal, a suffix `-2`, `-3` and so on is added.

### 4.4 Precedence: intent, lock and unmanaged

- **Intent wins for managed hosts** (IPAM-16). An observation never changes a host by itself. When it disagrees with a `static` or `reserved` host, the proposal is a warning and only a person can apply it. When the host is `dynamic`, where IPAM only observes (IPAM-14), the disagreement is `info` and a policy with `adopt_all` may apply it.
- **Locked hosts get no proposal that would change them.** The address rules (section 4.6) and the orphan rule skip a host with `lock` set, and the open address proposals of a host that is locked later are deleted at the next run. Conflicts carry no commands and change nothing, so they are still raised for a locked host. As a second line of defense the planner treats `system:reconciler` as automation and refuses a locked host with 423 `ipam.host.locked`. The lock stops automation, not people: a person who approves a proposal is not refused.
- **`unmanaged` hosts get nothing.** No mismatch or orphan concerns them, no conflict is raised about a MAC address or an intended address that belongs to one, and a MAC address that any live interface carries is never proposed as a new host. An address seen only from the MAC address of an `unmanaged` host does not suggest a network either (section 4.9).
- **Decommissioned hosts get nothing either.** Their facts are left out before the rules run (section 3.3.1), whatever the host's mode.

### 4.5 Discovered host

A discovered host is a device that no intent knows. There are two rules, both with severity `info`.

- **`ipam.reconcile.discovered_mac`:** a MAC address that a current fact names and that no live interface of intent carries, whatever the host's mode or lock. A MAC-only fact, such as an attachment from a network controller, qualifies and gives a proposal for a host without addresses. The addresses seen with the MAC that lie in a known network are added: an address that IPAM has no record of in that VRF is created, and an address that IPAM has but nobody holds (no interface, or an interface without a live host) is bound to the new interface. Addresses outside every network, unplaced, or held by another host are left out. When the MAC has addresses and none of them can be created or bound, there is no proposal, because the outside and conflict rules speak first.
- **`ipam.reconcile.discovered_address`:** an address in a known network that a current fact names without any MAC address, that no other fact pairs with a MAC address, and that intent has no record of in that VRF.

The suggested commands create a host with the suggested name, the assignment mode `dynamic` and the tag `discovered`, an interface `eth0` carrying the MAC address (when there is one), and the addresses. A person's approval applies them as they are; a policy may set another `host_mode` (section 6).

### 4.6 Address unrecorded and address mismatch

Both rules concern a device whose MAC address belongs to an interface of intent. They are evaluated per interface, VRF and address family, for observed addresses that lie in a known network of that VRF. Nothing is raised when the interface's intended address in that VRF and family is among the addresses seen, when the host is locked or `unmanaged`, or when every observed address already belongs to a host (that is a conflict, section 4.8). Both rules share the kind `address_mismatch`.

| Rule | When | Severity | Suggested commands |
|---|---|---|---|
| `ipam.reconcile.address_unrecorded` | The interface has no intended address in this VRF and family | `info` | Add the observed address to the interface: create it, or bind it when IPAM has it unassigned |
| `ipam.reconcile.address_mismatch` | The interface has exactly one intended address and it is not seen | `warning`, `info` for a `dynamic` host | Renumber the intended address to the observed one. None when the observed address exists in intent already without a host |
| `ipam.reconcile.address_mismatch` | The interface has several intended addresses and none is seen | `warning` | None |

When several addresses are seen, the proposal names the first in address order.

### 4.7 Orphaned intent

`ipam.reconcile.orphaned_address` proposes to deprecate an active address that a source saw before and that no source has seen for the orphan age (7 days). It needs a recorded sighting, so an address that was never seen is never proposed. The address must be `active`, and its host, if it has one, must be neither locked nor `unmanaged`; an address without a host qualifies. The severity is `info`. The proposal has no evidence, since the evidence is an absence; `params` hold the last sighting, its time and its source, and the suggested command sets the status of the address to `deprecated`.

The rule measures time since the last sighting by any source, and it tells "gone" from "not scanned" with the scopes the probes apply (`scan.scopes`, see [scanning.md](scanning.md)): an address is proposed only when a probe scope covers it, that is a probe that is not stopped, whose VRF is the address's VRF or that names none, with a prefix that contains the address and no exclusion that does. An address outside every applied scope is "not scanned" and gets no proposal, however long it went unseen. With no probe scope at all, every address counts as scanned, as before probes reported scopes. A connector that stops reporting still ages the addresses it alone saw into orphans when a probe covers them.

### 4.8 Conflicts

A conflict is a contradiction between observations, or between an observation and intent (IPAM-23). Conflicts carry no commands, because the cause is a device or a decision that IPAM cannot settle. A person resolves the cause and then rejects the proposal to close it; approving one answers 409 `ipam.proposal.nothing_to_apply`. A conflict whose cause disappears expires by itself. Only live claims make a conflict; a stopped guest's configured address is a dormant claim (section 3.3.1).

| Rule | When | Severity |
|---|---|---|
| `ipam.reconcile.conflict_shared_address` | Current facts pair two or more MAC addresses with one address in one VRF. Not raised when all of them are interfaces of one known host | `critical` |
| `ipam.reconcile.conflict_networks` | One MAC address is seen with addresses of one family in two or more networks, and not all of those networks are the networks of the addresses intended for its interfaces | `warning` |
| `ipam.reconcile.conflict_address_taken` | An address that intent assigns to an interface with a MAC address is seen with a MAC address that belongs to none of that host's interfaces | `warning` |

A probe keeps one fact per address and method, so a second device on the same address shows up there only through another method or another source.

**The guard rail: edge addresses are never a conflict.** No device holds a network's network or broadcast address (IPv4 up to /30) or its subnet-router anycast address (IPv6 up to /126; IPv6 has no broadcast address, and a /31, /32, /127 or /128 has no edge address). A sighting of one, typically a host answering a ping of the network address, is a scan artifact: the reconciler sets it aside before any rule runs, so it raises no conflict, no discovered host and no address mismatch, and the reconciliation view lists no row for it. The findings list it as information (`scan_artifact`, section 12). A conflict on such an address that an earlier version opened is deleted at the next run.

**Resolving an address conflict.** The two address conflicts (`conflict_shared_address` and `conflict_address_taken`) carry the parameter `hosts`, the hosts of intent in the conflict (for a taken address the intended host first), and the taken address also `dormant_hosts`, the intended host when its own claim on the address is only dormant (its MAC address is seen there only from a stopped guest). Beside Dismiss (the rejection of section 5.2), the side panel of the conflict on the Discovery page and in the reconciliation view offers (it leads with the MAC addresses on the address, the intended one first, and the OS field the view knows for it):

| Action | What it does |
|---|---|
| Decommission `<host>`, for each host of the conflict | `POST /api/v1/hosts/{id}/decommission` (rights of deleting the host): the host releases its addresses, its facts raise nothing, and the conflict is deleted at the next run; the address is then free for the other device, whose address proposal binds it. A host of `dormant_hosts` is preselected. The dialog removes the DNS names of the released addresses unless the operator keeps them |
| Keep both | `POST /api/v1/proposals/{id}/keep` (section 5.2): the conflict is intended, such as a dormant fallback guest, and stays quiet while the same devices share the address |

A merge ("the new host replaced the old one; carry over the old host's history, tags and custom fields") is not offered: tags and custom fields could be copied with one host update, but a host's history is keyed by its identifier and cannot move to another host without rewriting history rows, which the audit trail forbids. Decommission the old host and copy what is worth keeping by hand.

### 4.9 Outside known networks

`ipam.reconcile.outside_prefixes` proposes a network for addresses seen outside every known network of their VRF (section 3.3). The suggested network is the /24 (IPv4) or /64 (IPv6) around the address, made longer until it contains no prefix that exists in the VRF; prefixes that contain it, such as a supernet, do not block it. Addresses inside a network already suggested in the same run join its proposal. Sightings from the MAC address of an `unmanaged` host are left out. The severity is `warning`, and the suggested command creates the prefix with the role `network` and the tag `discovered`. Such an address produces no discovered-host proposal until its network exists; after the network is approved, the next run proposes the hosts.

### 4.10 VLAN discovered and prefix VLAN mismatch

The networks of the network controllers (`network` facts, section 2.2) are compared with the VLANs and prefixes of intent. A network matches the prefix whose range equals its subnet; when several VRFs have such a prefix, the one of the default VRF, and none when that does not settle it. The VLAN of a network belongs to the site of its prefix, or is global when the prefix has no site or the network has none; a global VLAN with the same VLAN id counts for every site.

- `ipam.reconcile.vlan_discovered` (kind `vlan_discovered`, severity `info`): a tagged network whose VLAN id has no live VLAN at its site or globally. The command creates the VLAN with the network's name, at that site, with the tag `discovered`. Networks of several controllers with the same site and VLAN id share one proposal, named after the first.
- `ipam.reconcile.prefix_vlan_unset` (kind `prefix_vlan_mismatch`, severity `info`): a prefix that matches a tagged network and has no VLAN. `ipam.reconcile.prefix_vlan_differs` (same kind, severity `warning`, parameter `current`): the prefix is linked to a VLAN with another VLAN id. The commands link the prefix to the VLAN with the network's VLAN id at the prefix's site (or a global one); when that VLAN does not exist yet, they create it first, with the same identifier the VLAN proposal of the same run suggests.

The untagged default network suggests nothing, nor does a network without a subnet suggest a link, nor a prefix whose matching networks disagree on the VLAN id. An approval applies the commands as the intent stands at that moment (section 5.1), so the two proposals can be approved in either order: approving the link first creates the VLAN and links the prefix, and the VLAN proposal expires on the next run; approving the VLAN first lets the link name it. A batch approval (section 5.1) decides them in the order of its ids the same way: the VLAN before the link approves both, the link before the VLAN approves the link and skips the VLAN proposal with `ipam.proposal.nothing_to_apply`. A rejected VLAN proposal leaves the link proposal open, and the other way round: they are subjects of their own. Adoption policies never adopt either kind (section 6.4).

### 4.11 Names: placeholders, the name authority and the operator's choice

Every source that names a device gives a name candidate: an inventory host's name, a network controller's client name, the name of a DHCP lease, a DNS record, a name a probe found (mDNS, LLMNR, reverse DNS, SNMP). The code is `tenko_ipam::reconcile::names`.

**Placeholders.** Some sources make up a name for a device that has none. Such a name is a **placeholder**: it never names a host (neither a discovered host nor a rename), never conflicts with a real name, and the facts view shows it as "no name" with its source. A connector marks its own placeholders (`name_placeholder` on an inventory host and on a client of a network controller in the plugin protocol; the UniFi connector does, see [connectors-unifi.md](connectors-unifi.md#43-the-inventory)), and ingest marks the known forms of every source by a rule (`tenko_core::observe::is_placeholder_name`), so a fact stored before the mark existed is marked at its next refresh and the reconciler applies the rule to every fact it reads. The forms, compared without case on the first label:

| Form | Example | Who makes it up |
|---|---|---|
| empty or whitespace | | any source |
| `unknown`, `localhost` | `Unknown`, `localhost.localdomain` | DHCP clients, guest agents |
| a MAC address with separators | `00:00:5e:00:53:01`, `00-00-5E-00-53-01`, `0000.5e00.5301` | network controllers, DHCP clients |
| an IP address | `192.0.2.10`, `2001:db8::10` | network controllers, reverse lookups |
| an IPv4 address with dashes, alone or after `host-` or `ip-` | `host-192-0-2-10`, `192-0-2-10`, `ip-192-0-2-10` | UniFi, cloud images, Tenko's own fallback |
| an IPv6 address with dashes after `host-` | `host-2001-db8--10` | Tenko's own fallback |
| `host-` and twelve hexadecimal digits | `host-00005e005301` | Tenko's own fallback |

The `host-` forms may carry the `-2`, `-3` suffix Tenko adds to a taken name. A placeholder under a domain (`host-192-0-2-10.example.net`, a DNS record of a host that carries a placeholder) is one too.

**Grouping.** Real candidates are grouped by their first label without case, so `postgresql` from Proxmox VE and `postgresql.example.net` from DNS are one name; the group takes the spelling of its best source. The DNS names of the host's own addresses (the records the DNS actuator wrote from intent) are left out of a host's candidates: they echo intent and are no observation.

**The name authority.** When the groups differ, an ordered list of kinds of sources decides. The kinds are `proxmox`, `home_assistant`, `windows` and `unifi` (connectors by their plugin), `dns` (records of the zones, reverse lookups of a probe), `mdns`, `llmnr`, `dhcp` (leases, DHCP snooping), `scan` (any other probe method) and `other` (any other connector). The rule in force for a device is the rule of the site of its network (the host's own site for a host of intent), else the global rule, else the default order Proxmox VE, Home Assistant, Windows, DNS, mDNS, LLMNR, UniFi, scan. The kinds a rule leaves out rank after it, in that order followed by DHCP and other connectors. The group whose best source ranks highest wins; a tie goes to the newer sighting, then to the name. A host's **preferred source** (below) goes before every rule for that host. The proposals say what decided in `params`: `name_source` (the kind of the winning source), `name_rule` (`default`, `global`, `site:<id>` or `host`), `rule_site` (the site whose rule was in force) and `other_names`.

Administrators set the rules in Settings → Reconciler, Name authority, or through the API: `GET /api/v1/settings/reconciler/name-authority` answers the default order, the global rule, the rules of sites and the hosts that prefer a source; `PUT` with `{"order": [...]}` sets the global rule and `DELETE` removes it; `PUT` and `DELETE .../sites/{site}` do the same for a site (404 `ipam.not_found` for an unknown site); `DELETE .../hosts/{host}` forgets a host's preferred source. An empty order or a kind listed twice answers 422 `ipam.name_authority.invalid`. A change runs the reconciler within the debounce, which supersedes the open proposals whose decision changes.

**Discovered hosts.** A discovered host takes the decided name. When the sources give more than one name, the proposal's `choices` list every name with its sources and their last sightings, the summary names the others and what decided, and a change of the names or of what decided supersedes the proposal.

**Host name proposals** (kind `host_name`, severity `info`, key `host_name/host:<host id>`) rename a host of intent, never a locked, `unmanaged` or decommissioned one. The candidates are the names of the facts that name the host's MAC addresses or addresses. The command renames the host to the decided name (with a suffix when it is taken), and `choices` list every name.

| Rule | When |
|---|---|
| `ipam.reconcile.placeholder_name` | The host's name is a placeholder (adopted before a real name arrived) and a real name arrives: a one-time cleanup |
| `ipam.reconcile.preferred_name` | The host prefers a source, and that source names it otherwise |
| `ipam.reconcile.name_conflict` | The sources give two or more names and the host does not carry the one the authority decides |

A single source naming a host otherwise than its intent raises nothing: intent wins (section 4.4).

**The operator's choice.** The Discovery page shows every name of such a proposal with its sources and last sighting, and offers "Use this name from <source>" for each besides Dismiss. It approves the proposal with `{"choice": "<name>"}` (section 5.1): the host takes that name, the other names are recorded as rejected in the audit record, and the decision is kept (`ipam.name_choices`) so that the same names do not open a proposal again; only a name no source gave before does. Choosing the name the host already has changes no intent and only closes the proposal. "Remember for this host" (`remember: host`) makes the host prefer the chosen source from then on; "Always prefer <source>" (`remember: source`, administrators only) puts the source first in the rule that decided, the site's rule when one was in force, else the global rule. Both show in the rules page, where a preference can be forgotten. An approval without a choice records the proposed name the same way, and so does an adoption.

### 4.12 The WLAN rules, the exception and the policy

Two rules read the clients of the network controllers' SSIDs (the SSID view, [topology.md](topology.md) section 6.2; U7 of the UI plan, UI-R8). They run where the topology is computed, because they need what only a controller's topology read carries (the SSIDs with their VLANs, the guest flag, the access point and the band of each client), and their findings join the findings index as the source `topology` (section 12): derived again with the view's findings and at least every 30 seconds, never stored. They raise no proposal and carry no command: the decision is a move or an exception. The code is `tenko_ipam::topology::wlan`.

| Rule (the finding's `code`) | Finding kind | A finding to review when |
|---|---|---|
| `ipam.topology.wlan_class` | `wlan_class` | a host classed as IoT is on a WLAN whose VLAN has no IoT role |
| `ipam.topology.wlan_prefix` | `wlan_prefix` | a host's address, as the controller reports it, lies outside every network of intent of its SSID's VLAN (the same address family only) |

**The classification reads only the host's class and the network's role.** A host is classed as IoT when it carries the tag `class:iot`; a VLAN has the IoT role when the VLAN object or one of its network prefixes carries the tag `role:iot` (tags without case, set like any other tag of IPAM-08). Nothing else is guessed: not the vendor, not the name, not the SSID's name. The VLAN of a client is the one the controller puts it in, else its SSID's; the VLAN object is the one of that VLAN id at the host's site, else the global one. Not judged: a client that is no host of intent, an `unmanaged` or decommissioned host, and for the address rule a VLAN without a VLAN object or without networks of the address's family.

**A finding** has the area topology, the severity review, the host as its subject (with its MAC address, the reported address, and the network that holds that address when there is one) and the parameters `host`, `ssid`, `vlan`, `vlan_name`, `prefix` (the VLAN's networks), `mac`, `ip`, `class`, `role` (`iot` or `other`), `access_point` and `band`. Its action is `move_host`: the move of the host (the move flow of [moves.md](moves.md), no move code of its own); **Keep on this WLAN** is the other. Its identifier is `topology:wlan:<digest of the rule, the host and the SSID>`, stable while the pair is.

**Keep on this WLAN** stores an exception for one host on one SSID (`ipam.wlan_exceptions`, key host and SSID: the reason, who and when). It is written only by `PUT /api/v1/topology/ssids/{ssid}/exceptions/{host}` with its audit record `ipam.wlan_exception.keep` in the same batch, and both rules skip the pair from then on; other hosts on the SSID and the same host on another SSID are judged as before. A stored row instead of a rejection with a kept set (section 4.3) because there is no proposal to reject, and because the row depends on nothing a connector reports: it survives a restart and every re-read of a controller. `DELETE` on the same path removes it (`ipam.wlan_exception.clear`).

**The per-SSID policy** decides whether the rules read an SSID at all: `track` or `ignore`, stored per SSID name (`ipam.wlan_policies`) by `PUT /api/v1/topology/ssids/{ssid}/policy` and audited as `ipam.wlan_policy.set`; `DELETE` returns to the default (`ipam.wlan_policy.clear`). The default is `ignore` for an SSID a controller marks as a guest network (`guest` of the connector protocol, UniFi's `is_guest`) and `track` for every other. An ignored SSID raises nothing; its clients still show in the SSID view.

Writes need `update` on VLANs for a policy and `update` on the host for an exception, take an optional `If-Match` with the row's revision (412 `ipam.revision_mismatch`), and refuse an SSID of no or more than 32 octets or with control characters, and a reason over 1,024 bytes (422 `ipam.topology.invalid`). Nothing here writes to a network controller (CONN-08, CONN-09).

## 5. Decisions

### 5.1 Approve

`POST /api/v1/proposals/{id}/approve` needs the right `approve` on proposals and, for each command of the proposal, the right that command needs on its own (for example `create` on hosts and addresses). It takes:

- `dry_run=true`: plans the commands and answers with the plan and the warnings, and writes nothing.
- `acknowledge=<code>,...`: acknowledges plan warnings, exactly like any other change. A warning that needs it and does not get it answers 409 `ipam.plan.unacknowledged`.
- `If-Match: "<revision>"`: the `ETag` of the proposal. A proposal that changed since answers 412 `ipam.proposal.revision_mismatch`.
- An optional body `{"choice": "<name>", "remember": "host" | "source"}` for a proposal that offers names (`choices`, section 4.11): the host takes the chosen name instead of the proposed one. A name the proposal does not offer, or a choice on a proposal that offers none, answers 422 `ipam.proposal.choice_invalid`. `remember: source` also needs administration of the system (403 otherwise). Without a body the proposed name applies, as before.

The commands are planned as the approving person with the same planner and checks as any other change, so a taken name answers 409 `ipam.name_taken` and so on. The commands, the proposal's new state (`accepted`, `decided`, `results`), the removal of its open-key row and all audit records then commit in one batch inside one inline job (`job_id` in the answer): all of it or nothing. If the intent changed between planning and writing, Tenko plans again. A decided proposal answers 409 `ipam.proposal.not_open`. A proposal without commands answers 409 `ipam.proposal.nothing_to_apply`; reject it once it is resolved.

The commands are applied as the intent stands at the approval: a VLAN the proposal would create that exists by now (the same VLAN id at the same site, or a global one) is left out, and a prefix link that would have named the new VLAN names the existing one. The rights are checked for these commands. When nothing is left, the approval answers 409 `ipam.proposal.nothing_to_apply`, and the next run expires the proposal.

### 5.2 Reject

`POST /api/v1/proposals/{id}/reject` needs `approve` on proposals. The body is `{"reason": "..."}` and the reason is optional: it is trimmed, a blank reason counts as none, and it has at most 1,024 bytes and no control characters other than line breaks and tabs (400 `ipam.validation` otherwise). `If-Match` works as for approval. The proposal becomes `rejected`, and the rejection memory (section 4.3) is written in the same batch inside an inline job.

**Keep both.** `POST /api/v1/proposals/{id}/keep` closes an open address conflict like a rejection, with the same body and `If-Match`, and stores the exception of section 4.3. It needs `approve` on proposals. A proposal that is not an address conflict answers 409 `ipam.proposal.not_keepable`.

**Many at once.** `POST /api/v1/proposals/approve` and `POST /api/v1/proposals/reject` decide up to 500 proposals in one request. The body is `{"ids": [...]}`; the approval also takes `choices`, the body of the single approval keyed by proposal id (`{"ids": [...], "choices": {"<id>": {"choice": "db"}}}`), and a proposal not named there takes its proposed name. The rejection also takes the `reason` of the single route, which goes to every proposal (a bad reason is 400 `ipam.validation` for the whole request). Each proposal is decided in order with the logic of the single route and independently of the others: one that is no longer open, lies outside the caller's scope, has nothing to apply or is refused by any other check of the single route is `skipped` with that route's error code and message, and the rest are applied. The answer lists every id as `approved`, `rejected` or `skipped` and gives the three counts. The rights are those of the single route, checked for each proposal (a principal that may not approve proposals at all gets 403 at once), and there is no `dry_run`, `If-Match` or `acknowledge`: a plan that needs an acknowledgment is skipped (`ipam.plan.unacknowledged`). Each decision writes the audit records of the single route and nothing else; there is no record of the batch. An empty list is 422 `ipam.proposal.batch_empty` and more than 500 ids is 422 `ipam.proposal.batch_too_large`. In the web UI an administrator or operator selects rows of the inbox and approves or rejects them in one step.

### 5.3 Run now

`POST /api/v1/proposals/reconcile` needs `approve` on proposals without a scope and runs the reconciler once, now, on the server that answers; a principal whose grant to decide proposals is limited to a prefix or a site gets 403 `auth.out_of_scope`, since a run spans the whole installation ([access.md](access.md) section 10). It returns the report of section 3.2. A server without a reconciler answers 503 `ipam.reconciler.unavailable`.

### 5.4 Audit actions

| Action | Written when | By |
|---|---|---|
| `ipam.observation.ingest` | An ingest wrote something; records the source and the counts | `system:reconciler` |
| `ipam.observation.purge` | Retention deleted facts, stale sightings or closed proposals; records `facts`, `sightings` or `proposals`, and the `cutoff` | `system:reconciler` |
| `ipam.reconcile.run` | One batch of a run; records what it wrote (`proposals`, `opened`, `refreshed`, `superseded`, `expired`, `deleted`, `bounded`, `sightings`), the last batch also `batches` and `unwritten` (section 3.2) | `system:reconciler` |
| `ipam.proposal.open` | A proposal was opened (earlier versions; the run record counts it now) | `system:reconciler` |
| `ipam.proposal.supersede` | A proposal was replaced by a newer one (earlier versions) | `system:reconciler` |
| `ipam.proposal.expire` | A proposal expired (earlier versions) | `system:reconciler` |
| `ipam.proposal.approve` | A person approved; names the proposal and the objects changed | The person |
| `ipam.proposal.reject` | A person rejected; records the reason | The person |
| `ipam.proposal.keep` | A person kept an address conflict; records the MAC addresses kept and the reason | The person |
| `ipam.proposal.adopt` | A policy applied a proposal; records `policy_prefix` | `system:reconciler` |
| `ipam.proposal.adopt_failed` | A policy's attempt failed; a failed record with the error | `system:reconciler` |
| `ipam.adoption.set` | A person set a policy; records the old and the new value | The person |
| `ipam.adoption.clear` | A person removed a policy; records the old value | The person |
| `ipam.name_authority.set` | A rule of the name authority was set, by an administrator or by an approval with `remember: source`; records the old and the new order | The person |
| `ipam.name_authority.clear` | A rule of the name authority was removed; records the old order | The person |
| `ipam.name_preference.clear` | A host's preferred source was forgotten | The person |
| `ipam.topology_root.choose`, `ipam.topology_root.clear` | A person chose the root of the topology map or forgot the choice ([topology.md](topology.md) section 6.1); records the old and the new source | The person |
| `ipam.wlan_exception.keep`, `ipam.wlan_exception.clear` | A person kept a host on a WLAN or removed the exception (section 4.12); on the host, with the SSID and the reason | The person |
| `ipam.wlan_policy.set`, `ipam.wlan_policy.clear` | A person set or removed the policy of an SSID; records the SSID and the old and the new policy | The person |

An approval of a proposal that offers names adds to `ipam.proposal.approve` the context `choice` (the name the host took), `rejected` (the other names on offer), `source` (the kind of source of the chosen name) and `remember` (`host` or `source`, when given).

## 6. Adoption policies

A prefix can carry an adoption policy that lets the reconciler apply some proposals without a person (IPAM-15, "auto-adopt in network Z"). Adoption is on by default; the `adopt` setting of the reconciler switches it off for a server, and then every proposal waits for a person. The reconciler is no four-eyes boundary: each adoption is checked, when it is applied, against the rights the person or token that set the policy in force holds then (IAM-01, [access.md](access.md) section 3.4). An adoption that would change something outside that principal's scope, or whose principal was disabled since, is refused and recorded on the proposal as a failed adoption. An example policy:

```json
{
  "mode": "adopt_hosts",
  "only_dhcp_pools": true,
  "vendors": ["00:00:5e"],
  "min_sightings": 2,
  "host_mode": "dynamic"
}
```

### 6.1 Fields and modes

| Field | Meaning | Default |
|---|---|---|
| `mode` | What is adopted: `manual`, `adopt_hosts` or `adopt_all` | `manual` |
| `only_dhcp_pools` | Every address the commands create, bind or renumber to must lie in a DHCP pool of its network | `false` |
| `vendors` | Only devices whose vendor matches one entry (section 6.2). At most 32 entries of 1 to 64 characters; empty means any vendor | empty |
| `min_sightings` | Only after one source counted this many sightings of the device, 1 to 1,000 | 1 |
| `host_mode` | The assignment mode of the hosts that adoption creates | `dynamic` |

Unknown fields are refused. An invalid value answers 400 `ipam.adoption.invalid` and names the field.

| Mode | Adopts |
|---|---|
| `manual` | Nothing; every proposal waits for a person |
| `adopt_hosts` | Discovered-host proposals that carry a MAC address |
| `adopt_all` | Discovered-host proposals with or without a MAC address, and the address proposals of hosts that are all `dynamic` and not locked |

The policy that decides is the one in force for the proposal's prefix, the most specific network of its address. A proposal without a prefix, such as a discovered host that has only a MAC address, is never adopted.

### 6.2 Constraints

All constraints must hold.

- **`only_dhcp_pools`:** the proposal must have address commands, and each of their addresses must lie in a range with the role DHCP pool in its network.
- **`vendors`:** an entry that is an OUI (`00:00:5e`, `00-00-5E` or `00005e`) matches the first three octets of the device's MAC address. Any other entry is text, compared without case with a vendor name that a source reports. The vendors come from the current `vendor` facts of the device's MAC address, from any source: the OUI table of a probe, the vendor a network controller reports for a client, and the manufacturer an inventory such as Home Assistant reports for a device. One matching entry and one matching vendor are enough.
- **`min_sightings`:** the most counted sightings among the evidence. A sighting counts at most once per refresh interval, so three sightings take at least 30 minutes.

### 6.3 Inheritance

The policy in force for a prefix is its own, else the one of the nearest prefix of the same VRF that contains it and has one, else the default `manual`. A nearer policy replaces a farther one as a whole; policies are not merged. A prefix can set `manual` to opt out of a policy above it.

`GET /api/v1/prefixes/{id}/adoption` returns `policy` (the prefix's own, `null` when it inherits), `updated`, `effective` (the policy in force) and `source` (the prefix it comes from, `null` for the default). `PUT` sets the own policy, with the policy as the body, and `DELETE` removes it so that the prefix inherits again; both answer with the same view. The `ETag` and the `If-Match` value are the revision of the prefix's own policy, and `"0"` means that the prefix has none. A stale value answers 412 `ipam.revision_mismatch`. A deleted prefix answers 409 `ipam.object_deleted`. Setting the policy a prefix already has changes nothing. A change runs as an inline job and a run follows within the debounce interval, which applies the new policy to the proposals that are open.

### 6.4 What is never adopted

Whatever the mode, a policy never adopts conflicts, orphaned intent, outside-prefix, VLAN-discovered, prefix-VLAN or host name proposals, address changes of `static` and `reserved` hosts (intent wins), anything that touches a locked or `unmanaged` host, a proposal with no commands, a proposal without a prefix, or a proposal whose last adoption failed.

### 6.5 Failures

Each adoption is planned and applied like an approval, as an inline job, by the principal `system:reconciler`. The planner treats that principal as automation, so a lock refuses it with 423 `ipam.host.locked`. A successful adoption sets the state `accepted`, `decided` to `system:reconciler` and `adopted_by` to the prefix whose policy applied, and writes `ipam.proposal.adopt`.

When the planner refuses, the proposal stays open. Its `adoption_error` holds the error code (for example a reservation inside a DHCP pool, when the policy's `host_mode` is `reserved`), the audit action `ipam.proposal.adopt_failed` records the refusal, and the run counts an adoption failure. The policy does not try that proposal again: a person decides it, or a change of evidence supersedes it with a new proposal that the policy may try. The failure is recorded once, not on every run.

## 7. Moves

The device move job (IPAM-19) waits for the device to show up at its new address. Its observation step, `ipam.move.observe`, is a manual task, so a person can still confirm it. The reconciler confirms it as `system:reconciler`, with a note such as "198.51.100.10 seen at 2026-10-10T08:00:00Z by inventory:<connector id>" (the address the device was seen at), when an observation meets all of these conditions:

- The job is waiting at its observation step. A sighting that arrives while the job still waits for an earlier manual task, such as the layer 2 change, cannot confirm anything yet; the next run confirms it from the facts that are still current.
- It names the move's new address in the target VRF. The VRF is the source's own, or is placed as in section 3.3. A DHCP lease fact (`dhcp:<node>`, given by the lease view) of a `dynamic` host counts at any address of the target network, because a dynamic device gets an address of the pool rather than the planned one; it must come from the interface's MAC address. For a `reserved` host only the new address counts: the host is reserved when the submit planned it so or when it is so now ([moves.md](moves.md) section 5).
- It comes from the MAC address of the moved interface, when the interface has one. A sighting of another device at that address does not count. When the interface has none, a sighting from a MAC address that intent gives to an interface of another host that is not decommissioned may be that host's and does not count either, also when the same MAC address is recorded on this host or on a decommissioned one (IPAM allows a MAC address on several interfaces); a person can confirm such a move by hand. A sighting without a MAC address, or from a MAC address that intent gives only to interfaces of the same host (an alias, or an interface that answers ARP for it) or of decommissioned hosts (a rebuilt machine), or that intent does not know, may be the device itself and counts.
- It is a sighting of a device in use. The addresses that an inventory source reports for a stopped host (`power: stopped`, the dormant claims of section 3.3.1) are its configuration, not a sighting, and do not count.
- It was reported at or after the start of the job. A sighting from before the move does not count.

The reconciler checks this at ingest, so a waiting move completes as soon as the batch arrives, and again in every run, which also covers facts that arrived earlier. While the clock is held (finding `sys.clock.jumped` or `sys.clock.held`) it confirms nothing, as the move's clock does not ([moves.md](moves.md) section 5.4): the times that decide whether a sighting came after the start of the job cannot be trusted then. The step completes and the job goes on to its cleanup step. With Tenko DHCP on the target, the move's clock (`ipam.moves`, [moves.md](moves.md) section 5.4) also confirms the step when the lease table shows the device's new lease on the target scope, and it sets the step's migration deadline from the device's lease. When the deadline passes first, the job rolls back and the moved object is tagged `move-failed`.

Independently of moves, `Reconciler::ingest` hands the addresses of the ingested observations to the job engine's observation wake-up (`JobEngine::on_observation`), for steps that wait for an observation. It does so only when at least one job is waiting, and not for the addresses of a stopped host or while the clock is held. Unlike a move, which the next run confirms from the facts that are still current, such a step does not get a sighting made while the clock was held again: it waits for the next one. Each address of a `host`, `address`, `services` or `os` observation is handed over as an `address` observation in its placed VRF, with the MAC address when the observation names exactly one; attachments and links are not handed over. The engine wakes the steps whose conditions match: `AddressSeen` now, and `LeaseInPrefix` once Tenko DHCP reports leases.

## 8. What later sources add

| Source | Phase | What it adds |
|---|---|---|
| Probes (WP2.3) | 1 | Delivered, see [scanning.md](scanning.md). `address` facts from the neighbor tables, ICMP, mDNS, LLMNR and SNMP (SCAN-02 to SCAN-05), each with the VRF of the probe, so the placement of section 3.3 needs no guess. `services` facts from the TCP connect scan and mDNS, and `os` facts from mDNS and SNMP (SCAN-04, SCAN-08), which fill the open ports and OS of the computed view. `name` facts from reverse DNS, mDNS, LLMNR and SNMP, `vendor` facts from the OUI table of the probe, and `attachment` and `link` facts from SNMP polling (SCAN-05). A `name` or `vendor` fact is never a sighting of an address: it neither wakes a waiting job nor confirms a move, at ingest or in a run, does not refresh the last sighting of section 2.6, and does not by itself make a discovered host, a suggested network or a conflict. A discovered host takes the name a probe found for one of its addresses when no inventory source names it. The `vendors` constraint of adoption policies reads the `vendor` facts (section 6.2). On-demand scans (SCAN-09) ingest like scheduled ones. The scan scopes tell the orphan rule "gone" from "not scanned" (section 4.7). The raw-socket methods (`arp_sweep`, `tcp_syn`, `os_fingerprint`, `lldp`, `dhcp_snoop`) run on Linux with `CAP_NET_RAW` and add `address`, `services`, `os`, `name`, `vendor`, `attachment` and `link` facts ([scanning.md](scanning.md) section 3.1); on Windows they answer `unsupported` |
| DNS records | 2 | Delivered (section 10): `name` facts of the `ipam` and `manual` A, AAAA and PTR records of the zones, and the DNS findings of the actuator, among them the orphaned `ipam` record |
| DHCP leases | 3 | Delivered (WP8.1, changed by [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md)): the lease tables are the source `dhcp:<node>`, and the lease view presents `address`, `name`, `os` and `vendor` facts (and `network` facts of delegated prefixes) without polling (DHCP-16) and without a row written; after the view has taken a lease change in it wakes the reconciler's light run, which confirms waiting moves; reservations are intent ([dhcp.md](dhcp.md) section 12). The `LeaseInPrefix` wake-up of the job engine is not used by moves, whose observation step is a manual task the reconciler completes |

Phase 3 added the reconciliation view across the four truths (IPAM-21): ghost, rogue, orphan and PTR-mismatch rows with "who wins" rules, built on the same facts and proposals (section 11).

## 9. Tables, endpoints and events

### 9.1 Tables

| Table | Key | Value |
|---|---|---|
| `ipam.obs.facts` | (source key, subject key) | `ObservedFact` |
| `ipam.obs.by_mac` | (MAC address, source key, subject key) | Empty; lists the facts that name the MAC address |
| `ipam.obs.by_ip` | (IP address, source key, subject key) | Empty; lists the facts that name the address |
| `ipam.obs.by_name` | (lowercase name, source key, subject key) | Empty; lists the facts that name the host |
| `ipam.obs.last_seen` | Intent object (address or interface) | `IntentSighting`: time, source key and observation |
| `ipam.proposals` | Proposal id | `IntentProposal` |
| `ipam.proposal_keys` | Subject key | The id of the open proposal of that key |
| `ipam.proposal_rejections` | Subject key | `Rejection`: fingerprint, proposal, who and when, reason, and for a kept conflict the MAC addresses kept |
| `ipam.adoption` | Prefix id | `StoredPolicy`: policy, who set it and when |
| `ipam.reconciler_settings` | None (one row) | `ReconcilerSettings` (section 3.1.1) |
| `ipam.name_authority` | Site id, or none for the global rule | `StoredAuthority`: the order of kinds of sources, who set it and when (section 4.11) |
| `ipam.name_choices` | Host id | `HostNameChoice`: the name chosen, the names on offer, the kind of source, whether the host prefers it, who and when |
| `ipam.topology_root` | None (one row) | `RootChoice`: the source the map follows, the keys of the candidates on offer, who and when ([topology.md](topology.md) section 6.1) |
| `ipam.wlan_policies` | SSID | `StoredWlanPolicy`: track or ignore, who and when (section 4.12) |
| `ipam.wlan_exceptions` | (host id, SSID) | `WlanException`: the reason, who and when (section 4.12) |

The index tables follow their fact in the same batch. `ipam.obs.facts` and its three index tables hold the facts of the sources that have no table of their own: the probes, the network controllers, the inventory connectors and the zones' records. The facts of `dhcp:<node>` are not in them (section 2.1).

### 9.2 Endpoints

| Endpoint | Operation id | Authorization |
|---|---|---|
| `GET /api/v1/observations` | `list_observations` | `read` on observations |
| `GET /api/v1/observations/{subject}` | `get_observation` | `read` on observations |
| `GET /api/v1/proposals` | `list_proposals` | `read` on proposals |
| `GET /api/v1/proposals/{id}` | `get_proposal` | `read`; returns an `ETag` |
| `POST /api/v1/proposals/{id}/approve` | `approve_proposal` | `approve` on proposals, plus the right each command needs |
| `POST /api/v1/proposals/{id}/reject` | `reject_proposal` | `approve` on proposals |
| `POST /api/v1/proposals/{id}/keep` | `keep_proposal` | `approve` on proposals |
| `POST /api/v1/proposals/approve` | `approve_proposals` | `approve` on proposals, plus the right each command needs, checked for each proposal |
| `POST /api/v1/proposals/reject` | `reject_proposals` | `approve` on proposals, checked for each proposal |
| `POST /api/v1/proposals/reconcile` | `reconcile_proposals` | `approve` on proposals |
| `GET /api/v1/prefixes/{id}/adoption` | `get_adoption_policy` | `read` on the prefix |
| `PUT /api/v1/prefixes/{id}/adoption` | `set_adoption_policy` | `update` on the prefix |
| `DELETE /api/v1/prefixes/{id}/adoption` | `clear_adoption_policy` | `update` on the prefix |
| `GET /api/v1/settings/reconciler` | `get_reconciler_settings` | administrators; returns an `ETag` |
| `PUT /api/v1/settings/reconciler` | `update_reconciler_settings` | administrators; `If-Match` |
| `GET /api/v1/settings/reconciler/name-authority` | `get_name_authority` | administrators (section 4.11) |
| `PUT`, `DELETE /api/v1/settings/reconciler/name-authority` | `set_name_authority`, `clear_name_authority` | administrators |
| `PUT`, `DELETE /api/v1/settings/reconciler/name-authority/sites/{site}` | `set_site_name_authority`, `clear_site_name_authority` | administrators |
| `DELETE /api/v1/settings/reconciler/name-authority/hosts/{host}` | `clear_name_preference` | administrators |
| `GET /api/v1/topology/ssids` | `list_topology_ssids` | `read` on observations |
| `PUT`, `DELETE /api/v1/topology/ssids/{ssid}/policy` | `set_wlan_policy`, `clear_wlan_policy` | `update` on VLANs |
| `PUT`, `DELETE /api/v1/topology/ssids/{ssid}/exceptions/{host}` | `keep_on_wlan`, `clear_wlan_exception` | `update` on the host |

`GET /api/v1/proposals` takes the filters `kind`, `state` and `severity` (each repeatable or comma-separated), `prefix` (proposals about the prefix, its addresses and its networks), `subject` (a MAC address, an IP address, an object identifier, or text of the subject name or key) and `sort` (`created`, `updated`, `severity`, `kind`, `state`, `last_seen`; `-created` by default), with the usual paging. A list is empty for a principal who may not read the kind.

### 9.3 Live updates

Changes of `ipam.proposals` and `ipam.adoption` are events of the `ipam` topic. Changes of `ipam.obs.facts` and `ipam.obs.last_seen` are table-level events of the `discovery` topic: they name the changed table and no object, because a poll can change many facts at once. Like every event they carry references, not bodies, so a client refetches what it shows. A lease change is no change of `ipam.obs.facts`: it is an event of the `dhcp` topic. The findings index reads the leases through the lease view when it refreshes the findings of the reconciliation view, and announces its own changes on the `findings` topic (section 12.4).

## 10. The DNS actuator

With the DNS module, the reconciler drives the DNS actuator of IPAM (IPAM-13, plan sections 2.5 and 2.6): the A or AAAA and PTR records of every address with a DNS name, and the reverse zones of the managed prefixes, written through the zone service with the origin `ipam`. What the actuator writes and how it chooses zones is in [dns.md](dns.md) section 7; this section is the reconciler's side.

- **The DNS source.** Before each run, the reconciler reads the `ipam` and `manual` A, AAAA and PTR records of every primary zone from the store (the engine is never asked) and ingests them as `name` facts of the source `dns:<zone>`, one complete batch per zone, so a deleted record's fact expires at the next run. An RFC 2317 zone reports under its parent's name. A name is not a sighting (section 8): the facts show in the computed view and name the hosts the reconciler proposes; retention purges them like any other.
- **The findings.** The planner runs on the same view as the rules and its findings become proposals of the rules `ipam.reconcile.dns_*` ([dns.md](dns.md) section 7): `dns_no_zone` (orphaned intent, info: names without a zone in Tenko, or answered from a zone that is not a primary), `dns_record_held` (conflict, warning: an RRset IPAM wants held by another origin, among them an `ipam` record a person took over), `dns_orphaned_record` (orphaned intent, info: an `ipam` record without intent, with `dns_orphans = propose`), `dns_delegation` (orphaned intent, info: the RFC 2317 lines for a parent zone elsewhere, or one IPAM no longer keeps), `dns_reverse_orphaned` and `dns_reverse_no_servers` (orphaned intent, info), `dns_ptr_refused` (conflict, warning: an address whose PTR has no place, with what is in the way). They carry no commands and are never adopted; they expire when their cause is gone.
- **The writes.** After the proposals and the adoptions, while `dns_actuator` is on, the actuator plans again from a fresh view and writes: reverse zones to create and to adopt first, then one batch per zone, audited as `dns.record.actuate` by `system:reconciler`. A hand-deleted `ipam` record comes back in the next run (a change to `dns.rrsets` schedules one). Its changes are the `dns` part of the run's report.
- **The dry run.** The same planner, without writing, gives the move preview its DNS change ([moves.md](moves.md) section 2): the records the move removes and writes.
- **Moves in flight.** While a move job runs, its old address stays active and its new one is `planned`. Once the job's automatic DNS step has started, the planner publishes the new address instead of the old one, so a run in between keeps what the step wrote; when the job rolls back, the step's compensation and the planner both return to the old address.

## 11. The reconciliation view

The reconciliation view (IPAM-21, IPAM-23) puts the four truths of an address side by side and lists where they disagree, with the rule that says which truth wins. It is computed when read from one read view (`tenko_ipam::reconcile::view`) and writes nothing: it reads intent, the facts, the DHCP lease rows and the open proposals; a person acts through the proposals, the zones and the intent.

### 11.1 The four truths

| Truth | What it is | Where it comes from |
|---|---|---|
| Intent | the live address of intent, its host, the host's mode, the interface's MAC address, the DNS name | the IPAM tables |
| Lease | the current facts of the sources `dhcp:<node>`: MAC addresses, sources, the latest sighting, the lease's end | the lease tables through the lease view ([dhcp.md](dhcp.md) sections 12.3 and 15.3) |
| DNS | the owner names of A and AAAA records with the address, the targets of its PTR records, the zones | the `name` facts of the sources `dns:<zone>` (section 10); a source whose zone ends in `.arpa` gives PTR names |
| Scan | the current facts of the probes and the connectors: MAC addresses, sources, the latest sighting | the observation layer (section 2) |

An address's VRF comes from the fact when the source reports one (DHCP, probe addresses), else from the networks of intent that contain it; an address whose VRF cannot be told, and an address IPAM does not track (loopback, link-local, multicast), is left out.

### 11.2 The lists and who wins

| Kind | A row when | Who wins (`rule_id`) |
|---|---|---|
| `ghost` | an active address on an interface of a `reserved`, `static` or `dynamic` host that no current fact shows (neither the address nor the interface's MAC address anywhere), and that nothing has shown for longer than the default lease time of the enabled Tenko scope of its network (the server's when the scope sets none), or than the reconciler's orphan age (`orphan_after_secs`) where no Tenko scope serves it; only where DHCP or a probe could see it (a Tenko scope, or a probe scope that covers it, or no probe scope known) | `intent_managed` (intent, IPAM-16) for `reserved` and `static` hosts; `lease_dynamic` (the lease) for `dynamic` hosts |
| `rogue` | a current lease or sighting inside a network of intent, at an address without intent, of a device whose MAC address no interface carries | `newest_sighting`: the newer of the lease and the scan; the row links the open discovered-host proposal (IPAM-15, `discovered_host/mac:<mac>` or `discovered_host/ip:<vrf>/<ip>`) |
| `orphan` | a DNS record of an address that no host holds | `orphan_rule` (intent) for a record IPAM wrote, linking Phase 2's `dns_orphaned_record` proposal; `manual_record` (DNS) for a static record (origin `manual`: a person, a zone file or a flip to primary brought it), which stays as written |
| `ptr_mismatch` | a PTR name that is not the address's DNS name of intent or, without one, not a name of its forward records | `intent_managed` when a managed host holds the DNS name; `forward_record` (DNS) otherwise |
| `conflict` | two or more MAC addresses on one address across the leases and the sightings, unless they all belong to one host's interfaces, an address the `dhcp` role abandoned on a conflict (WP8.5), or a lease of a MAC address none of the host's interfaces carries at an active or planned address of a `reserved` host whose interface has a MAC address (another client at a reservation); a stopped guest's configured address is a dormant claim and no sighting here, and the facts of decommissioned hosts are left out (section 3.3.1) | `never_automatic`: no winner, never resolved automatically (IPAM-23) |

A conflict is not also listed as a rogue. An `unmanaged` host is never a ghost, and its leases and sightings agree with intent as long as they carry its MAC address. A row carries `rule` (the rule in English) beside `rule_id`; the web UI shows its own text of the rule.

The same address can have a row of several kinds (an orphaned record and a PTR mismatch at once). Rows are ordered by address, then kind (conflict, ghost, rogue, orphan, PTR mismatch).

### 11.3 The OS field and the vendors

Every row and the host summary carry the OS guess that wins by precedence, with its source, truth and confidence: an inventory's own statement (`Observed::Host.os`, confidence 100), then a probe's guess (`Observed::Os` of a probe source, the active scan), then the DHCP fingerprint's guess (`Observed::Os` of `dhcp:<node>`, [dhcp.md](dhcp.md) section 15); within a rank the higher confidence, then the newer sighting, then the source. For a host, the guesses of its own addresses count and those of every address where a current fact sees one of its MAC addresses (a pool lease of a host whose intent names another address). The vendors are the current vendor facts of the MAC addresses: the probes' OUI names and the DHCP vendor class.

### 11.4 Reading it

| Endpoint | Operation | Notes |
|---|---|---|
| `GET /api/v1/ipam/reconcile` | `get_ipam_reconcile` | read of observations; filters `prefix` (rows of addresses inside it, in its VRF), `host` (the host's addresses, its MAC addresses and the rows it is named in; the answer then carries `host`, the host's truths with the OS field, every guess and the vendors) and `kind`; paging with `limit` (1 to 1,000, 100 by default) and `cursor`; a scoped reader gets the rows whose address lies in its scope |

`tenko ipam reconcile [--prefix ID_OR_CIDR] [--host ID_OR_NAME] [--kind ghost|rogue|orphan|ptr_mismatch|conflict] [--limit N] [--all] [--json]` prints the rows as a table (address, kind, intent, lease, DNS, scan, winner, rule and the proposal) and, with `--host`, the host's OS field and vendors first. The web UI has the page IPAM → Reconciliation (`/ipam/reconcile`), the evidence view of one network (section 12.6); the host page shows the OS field and the vendors in its observations section.

The system status (`GET /api/v1/system/status`) carries the warning `ipam.lease_conflict` while the view has conflict rows, with their count and up to five addresses and their MAC addresses (`params.count`, `params.addresses`).

### 11.5 Tests

`crates/tenko-ipam/tests/reconcile_view.rs` seeds one case of every kind beside quiet hosts and checks that the view lists exactly those, with their rules, the proposal link, the filters, the paging and the refusals, and the OS precedence (the DHCP guess, then a probe's, then an inventory's). E28 (`crates/tenko/tests/acceptance_reconcile.rs`) does the same through the binary: intent through the API, leases through the `dhcp` role in relay mode on loopback with Windows's and Android's options 55 and 60, records written by hand, and the sample connector's inventory sighting for the scans (a probe's own sighting of a non-loopback address needs a network the test does not have); the unmanaged TV's OS field comes from its lease, the health view names the conflict, and `tenko ipam reconcile` prints the same rows.

## 12. The findings model

A finding is anything Tenko noticed that a person may need to decide on (U1 of the UI proposal; IPAM-10, IPAM-15, IPAM-19, IPAM-21, IPAM-23). The same idea lives in six sources under their own names: the open proposals (section 4), the utilization alarms ([ipam.md](ipam.md) section 3), the rows of the reconciliation view (section 11), the jobs that wait for a person at a manual step, the health conditions of `GET /api/v1/system/status`, and the topology (its root and the WLAN rules). The findings model gives each of them one shape: a `kind`, a `severity`, a `subject` (an address, a host, a prefix, a record, a job, a node or a device known by its MAC address), the `evidence` by reference (the source's record and the API path that reads it), a default `action` the UI maps to a button, `since`, the `area` of the UI it belongs to and the `source`. Every surface (the dashboard, the status bar, the rail badges, the lists) reads the same index through one query and one subscription, so a count never differs between two screens. The sources keep their own tables and routes; nothing about them changes.

### 12.1 Severities

| Severity | Meaning | Counted |
|---|---|---|
| `act` | Something is broken or waits for a person now. Only these color the dashboard, the rail and the status bar | yes |
| `review` | A decision is open | yes |
| `info` | Worth knowing; listed where it lives | never as a problem |

### 12.2 The mapping

| Source | Finding kind | Severity | Default action | Area |
|---|---|---|---|---|
| Open conflict proposal (every rule of the kind `conflict`, `dns_record_held` among them) | `conflict` | act | `resolve` (pick the device that stays) | discovery |
| Open discovered host | `unknown_device` | review | `adopt` (adopt or ignore) | discovery |
| Open orphaned DNS record (`dns_orphaned_record`) | `orphaned_record` | review | `delete_record` | discovery |
| Open orphaned address (`orphaned_address`) | `orphaned_address` | review | `decide` | discovery |
| Open address mismatch | `intent_differs` | review | `open_host` | discovery |
| Open outside-prefixes, VLAN, host-name or other DNS proposal | `outside_prefixes`, `vlan`, `host_name`, `dns` | review | `decide` | discovery |
| Utilization alarm `critical` / `warning` | `utilization` | act / review | `open_prefix` | ipam |
| Job with a step waiting for a person (a manual task, or the undo task of a rollback) | `job_waiting` | act | `open_manual_step` | jobs |
| View row `conflict`, while no open conflict proposal is about its address | `conflict` | act | `resolve` | ipam |
| View row `orphan` of a static record (no proposal) | `orphaned_record` | review | `delete_record` | dns |
| View row `ptr_mismatch` | `ptr_mismatch` | review | `fix_ptr` | dns |
| View row `ghost` (intent wins, or the lease for a dynamic host) | `ghost` | info; review once unseen for `ghost_review_after_secs` | none; `decommission` | ipam |
| View row `rogue` whose discovered-host proposal was decided | `unknown_device` | info | none | ipam |
| A sighting of a network's edge address (section 4.8) | `scan_artifact` | info | none | ipam |
| Health condition: error / warning / informational (the severities of `GET /system/diagnostics`); low disk (`node.disk.low`) at the severity it names, `act` and `error` to act on and `review` to review ([observability.md](observability.md) section 4) | `health` | act / review / info | `open_status`; none for a disk short of room (`node.disk.low`, `sys.store.disk_reserve`, `sys.store.disk_unknown`), whose text says what to free on the host | by its code: `dns.*` dns, `dhcp.*` dhcp, `ipam.*` ipam, `connect.*` connectors, `cluster.*` and the store nodes, the rest settings |
| Something that the findings come from cannot be read (section 12.4): the code `sys.store.codec`, whatever the cause | `health` | act | none; the node's log says why | nodes |
| The topology root's sources disagree and no choice covers the candidates ([topology.md](topology.md) section 6.1; source `topology`) | `topology_root` | review | `use_root` | topology |
| An IoT-classed host on a non-IoT WLAN; a host's address outside its SSID's VLAN (section 4.12; source `topology`) | `wlan_class`, `wlan_prefix` | review | `move_host`, with Keep on this WLAN | topology |

Rules that keep the counts honest:

- **An open proposal is never information**: it waits for a person's decision. Every proposal belongs to the Discovery area, the inbox that lists them, so `sources.proposal` of the counts and the Discovery badge equal the open proposals that `GET /proposals?state=open` lists.
- **Nothing is listed twice.** A view row that an open proposal stands for is left out: a rogue with its discovered-host proposal, an orphan with its orphaned-record proposal, and a conflict row of an address that an open conflict proposal is about (the proposal is the finding). The health warning `ipam.lease_conflict` is left out because its conflict rows are findings of their own.
- **The utilization alarm** is to act on at its critical threshold and to review at its warning threshold, so a network filling up is seen before it is full without coloring the status bar.
- **Sources without severities** (the view's rows, jobs) get theirs from the table above.

### 12.3 Ghost aging

A ghost (section 11.2) is intent that nothing has shown for longer than its lease time. While it is young it is information: a device that is off for a weekend is no problem. Once it has been unseen for `[ipam.findings] ghost_review_after_secs` (30 days by default, 1 to 365 days) it becomes a finding to review with the action `decommission` (`POST /api/v1/hosts/{id}/decommission`). There is no stored "first unseen" time: the age is derived from the observation history, from the ghost's last sighting (the newest fact within retention, or the reconciler's last sighting of the address or its interface), or, for an address never seen, from the creation of the address. Its `since` is that time, and its identifier stays the same as it ages.

### 12.4 The index, the API and the topic

The index lives in memory on every controller (`tenko_ipam::findings::FindingsIndex`, driven by `tenko_api::findings::FindingsService`); there is no stored table. At the start it reads the open proposals, the alarm rows, the jobs in the states `waiting` and `rolling_back`, and the view; then it follows the store journal:

- each changed proposal, alarm row and job is read once and its finding replaced or removed;
- a change of a table the view reads (the `ipam`, `dhcp` and `scan` namespaces) schedules a refresh of the view's findings, debounced by two seconds and at most once per `[ipam.findings] reconcile_refresh_secs` (30 by default); the view is also refreshed once a minute, for what ages with time;
- the health conditions are set by every read of the status, and by a findings request when they are older than 15 seconds;
- a lag behind the journal or a gap reloads the index.

**What cannot be read is said.** Before the first good load the endpoints answer an error, never an empty list; after it the last list always answers with 200.

| Answer | When | Worth a retry |
|---|---|---|
| 503 `findings.unavailable` | This server runs no index | No |
| 503 `sys.not_ready`, `reason` `starting` | The first load has not ended; a request waits at most 5 s for it | Yes, in seconds |
| 503 `sys.store.shutting_down` | The node ends before a good load | Yes, after its restart |
| 503 `sys.store.stopped` | The store stopped on a storage failure before a good load | Only after its restart |
| 500 `sys.store.storage`, 500 `sys.internal` | The first load failed on the disk, or on a panic | Yes, after a minute |
| 500 `sys.store.codec` or `sys.store.storage`, `GET /findings/{id}` only | That finding cannot be read | Not until the record is readable |

A failed load is tried again after 1 s, then after twice the time, at most a minute. `GET /health/ready` does not wait for the findings.

After a good load the list has one finding more while it may lack something, the **marker** (code `sys.store.codec`, to act on): "Tenko could not read everything its findings come from. Findings may be missing or out of date here. The node's log says why." It is up while

- a stored proposal, alarm or job, or a row of their key tables, does not decode. Its own finding stays as it last was, or is missing after a start. A row of an alarm or of a job hides no other finding. The record of an open proposal, and a row of `ipam.proposal_keys`, also make the reconciliation view unread, which reads both. The marker goes when the row is written again or deleted; no timer tries a row again;
- the reconciliation view cannot be read. The view is all or nothing, since without one fact a live host reads as a ghost: its findings stay as they were, and after a start they are missing until the view has been read. A lease view ([dhcp.md](dhcp.md) section 12.3) that was never built, or that has not reached a revision that a refresh asked for 30 s ago, counts as unread too. The first load waits for its first build until 4 s after the load began;
- a load after a good one failed, or the store stopped.

The marker does not speak for two sources. When the topology's findings cannot be derived they stay as they were, or are missing after a start, and only a debug line of the log says so. When the system status cannot read one of the parts its warnings come from (the signed zones, the transfer and update settings, the Kerberos account, the switch ports left down), the health findings of that part go as if they were resolved.

The marker names nothing of what is unread, since it goes to everybody who may read the system or something of the proposals, prefixes, jobs or observations. It passes every filter except `severity`: a list of `review` or `info` only does not carry it. While it is up, `GET /findings/{id}` reads the one record of a proposal, an alarm or a job that the index lacks. One that is no finding now, and one outside the caller's scope, answers 404. Only the record of a proposal or a job names its scope, and the error of one that cannot be read says that it exists: a caller who may read all proposals, or all jobs, gets the error, and one with a narrower right gets the 404 of an identifier that nothing has. A finding of the view answers 500 `sys.store.codec` until the view has been read once since the start, then 404 when it is not listed.

The system status and the diagnostics have the marker, or the error of the first load, as one warning more, an error. The log has one warning per code of a failed load and of an unread view, and one per table when its unread rows change, with their count and the first five identifiers; for `ipam.proposal_keys` only the count, since such a key can hold a MAC address.

The counts are cached until the next change, so a read of the counts costs a copy; on 10,000 open proposals the first count stays well under its budget of 50 ms (`findings::tests::the_counts_of_ten_thousand_proposals_stay_within_budget`).

| Endpoint | Operation | Notes |
|---|---|---|
| `GET /api/v1/findings` | `list_findings` | filters `severity`, `kind`, `subject`, `area`, `source` (repeatable or comma-separated), `prefix` (a prefix identifier), `site` (a site identifier: its prefixes) and `q` (text of the summary, the subject or the code); ordered by severity, then the newest first; paged with `limit` (1 to 1,000) and `cursor` |
| `GET /api/v1/findings/counts` | `count_findings` | `total` and `problems`, `areas` (one member per area: ipam, dns, dhcp, discovery, topology, jobs, connectors, nodes, settings, each with `act`, `review` and `info`) and `sources`; the rail badges and the status bar read it |
| `GET /api/v1/findings/{id}` | `get_finding` | one finding; 404 `findings.not_found`; 500 when it cannot be read |

A principal sees the findings whose source it may read: a proposal's where it may read the proposal (a scoped reader: where the proposal's subject lies in its scope), an alarm's where it may read the prefix, a job's where it may read the job, a view row's where it may read observations, a health condition's where it may read the system. The counts count what the principal sees.

Identifiers are derived from the source's and stay the same while the source lasts: `proposal:<id>`, `alarm:<prefix id>`, `job:<id>`, `reconcile:<digest of the view row's key>`, `health:<digest of the code and its parameters>`, `topology:root:<digest of the candidates>` and `topology:wlan:<digest of the rule, the host and the SSID>`. A topology finding keeps the time this controller first saw it as its `since`.

The topic `findings` of `GET /api/v1/events` carries one event per change of the index, kind `findings.changed`, with the proposals, prefixes and jobs whose findings changed among `objects` (none for a change of the view, of health or of the marker, nor for a load of the index) and `params.revision`, the store revision the index applied. It is published after the index applied the change, so a client that reloads on the event reads the new state. These events come from the index, not the journal, and are not replayed: a client reloads the counts when it connects.

### 12.5 Tests

`crates/tenko-ipam/src/findings/tests.rs` covers the mapping per source and severity, the ghost aging, the counts per severity, area and source, the conflict listed once, and the budget of the counts. `crates/tenko-ipam/tests/findings.rs` runs the reconciler: the guard rail for IPv4 (network and broadcast address) and IPv6 (the subnet-router anycast address is an artifact, the last address an ordinary one), an open conflict on the network address closed with its reason on the proposal, a ghost that ages into a finding to review, and the index following a proposal through change sets. `crates/tenko-api/src/routes/findings/tests.rs` checks that the counts equal the open proposals of the Discovery list, that a decision reaches the counts and the `findings` topic, the filters and the paging, and that a principal counts only what it may read. What cannot be read has its tests in the second part of the last two files, on a store that fails, panics, stops or lags (`routes/findings/testkit.rs`).

### 12.6 In the web UI

**Discovery** (`/discovery`) is the findings list for every kind, the one entry point that answers "what needs my decision?" (UI-Q2 of [the UI plan](plans/ui-plan.md)). It reads `GET /api/v1/findings` and follows the `findings` topic: one table of 28 px rows grouped by severity in the order act, review, info. A group row says its count and, when every row of the group shares the rule of the reconciliation view that decided it, says that rule once instead of on every row; an info group of more than ten rows starts closed, and the open or closed state of each group is kept for the session. Each row shows the glyph and the kind, the subject as a link, one line of evidence (the MAC addresses of a conflict, the proposal's rule in words, the share of a network over its alarm, when a ghost was last seen), since when, and the default action of the finding as a button: Resolve and Decide open the side panel, Adopt and Delete the record approve the proposal through the plan dialog, Decommission opens the host's decommission dialog, the other actions are links (the job, the network, the host, the address whose PTR record to fix, the page of a health condition). The facts under the title ("1 to act on · 5 to review · 23 info") come from the one client store of `GET /findings/counts` that the rail badges and the status bar read. The filter bar takes the severity (`severity`, also set by the status bar's links), one chip per kind with its count, the network (`prefix`) and a text query (`q`), all in the URL. Selecting a finding of a proposal docks the proposal's panel (`/discovery/<proposal id>`); a finding of the reconciliation view docks its evidence (`/discovery/<finding id>`, read with `GET /findings/{id}` and the view's row); a job, an alarm or a health condition opens its own page. The proposal list with its states, the decided proposals and the decisions on many at once is the Proposals tab (`/discovery/proposals`).

**Reconciliation** (IPAM → Reconciliation, `/ipam/reconcile`) is the evidence view of one network: the rows of `GET /ipam/reconcile` for the network it is opened from (`prefix`, which names the VRF) or a host, in one table grouped by severity and then kind. The severity of a row is that of its finding (the view's own, its proposal's, or the open conflict proposal about its address, read from `GET /findings?prefix=…&source=reconcile,proposal`), so an aged ghost is to review here as it is in Discovery; a row without a finding takes its kind's (section 12.2). Each group row carries a short line of what the group means and the rule once when its rows share it; the explanation of the five kinds is behind the info button. The truth that wins is a small check glyph in its column, never a colored fill; the outcome is said once in the column header when every row shares it. The OS field, the vendors and the rule are columns of the column menu. Each kind is read page by page with a "Show more" row at the end of its last group. A row click docks the side panel Discovery uses (`?row=<key>`).
