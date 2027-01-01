# Observability: metrics and traces

This document describes the metrics and the traces of a Tenko DDI controller: where the metrics are served, who may read them, how the gauges are computed, every series with its labels, how to scrape them with Prometheus, what they cost, the live metrics of the start page, and the OpenTelemetry traces exported over OTLP with their span catalog, and the diagnostics a bug report carries. It is for administrators who monitor Tenko and for reviewers. Requirements are cited by ID and defined in [REQUIREMENTS.md](REQUIREMENTS.md) (OPS-05, OPS-20, OPS-21); the endpoint is in the [OpenAPI document](api/openapi.json). Where this document and the code disagree, the code is right and the document has a defect.

Contents:

1. [Where the metrics are served](#1-where-the-metrics-are-served)
2. [Who may read them](#2-who-may-read-them)
3. [How values are computed](#3-how-values-are-computed)
4. [Series](#4-series)
5. [Scraping with Prometheus](#5-scraping-with-prometheus)
6. [Cost](#6-cost)
7. [Dashboard](#7-dashboard)
8. [Traces](#8-traces)
9. [Diagnostics for bug reports](#9-diagnostics-for-bug-reports)
10. [Not covered yet](#10-not-covered-yet)

## 1. Where the metrics are served

| Where | Authentication | Settings |
|---|---|---|
| `GET /api/v1/metrics` on the API listener, over the TLS mode of the server | A token with the `metrics` scope, or a principal that reads the system (section 2) | Always on |
| `GET /metrics` on a separate loopback listener, plain HTTP | None | `[metrics] listen`, off by default |

Both answer the same text in the OpenMetrics format (`application/openmetrics-text; version=1.0.0; charset=utf-8`): per family a `# TYPE`, a `# HELP` and, for values with a unit, a `# UNIT` line, then its samples; counters carry the `_total` suffix, histograms their cumulative `_bucket` samples with `le` in seconds, `_sum` and `_count`; the text ends with `# EOF`.

**The loopback listener.** `[metrics] listen` takes an address with a port, such as `127.0.0.1:9464` or `[::1]:9464`. Only loopback addresses are accepted (`tenko config check` refuses any other, because the listener has no authentication); it serves for a scraper or an agent on the same host. It starts in the `api` step with one log line that names the bound address, answers `GET /metrics` only (every other path is 404), and stops with the server. If the port is taken the server does not start (`start.metrics.bind`).

```toml
[metrics]
listen = "127.0.0.1:9464"
gauge_interval_secs = 30
```

## 2. Who may read them

Reading the metrics is the read of the metrics object (owner decision S3-Q7, [access.md](access.md) sections 3.5 and 7):

- A token with the `metrics` scope reads `GET /api/v1/metrics` and nothing else. This is the token for a scraper: create a service account and a token with that scope for it.
- A principal whose roles read the system (the session or personal token of a user with a global role: administrator, operator, viewer or auditor) reads it too.
- A token without the `metrics` scope (a scoped token with grants or with `audit:read` only) gets 403 `auth.forbidden`; a request without credentials gets 401.

```json
POST /api/v1/access/service-accounts
{"name": "prometheus", "display_name": "Prometheus", "roles": []}

POST /api/v1/access/service-accounts/<id>/tokens
{"name": "prometheus", "expires_in_days": 90, "scopes": ["metrics"]}
```

The answer carries the secret (`tnk_...`) once. The token's lifetime is capped by the security profile (TGL-05); renew it before it expires.

The metrics reveal sizes, counts, versions and the health of connected systems, never object names, addresses or secrets. Label values are path templates, ids of controllers, nodes and connector instances, names of audit export sinks and leader services, and the key provider.

## 3. How values are computed

- **Counters and histograms** (requests, refusals, connections, request durations) are updated on the request path and are always current.
- **Gauges** are set by a timer every `[metrics] gauge_interval_secs` seconds (default 30, 5 to 3600), and once at start. The timer reads the status interfaces of the services (the store, Raft, the job engine, the connector host, the node sessions, the leader supervisor, the key service, the audit export cursors, the backup records, the TLS listener); a scrape returns the values of the last round and computes nothing again. A source that cannot be read in a round keeps its last values.
- **At scrape time** only `tenko_uptime_seconds` and `tenko_build_info` are computed.
- **Once per second** (section 7), whether or not anyone watches the start page, the sampler sets the gauges that read memory only: the event-stream subscribers, the store revision, audit head, journal and data, the Raft role, term and lag, the store files and the coalescer queue, the jobs (from their state index) and the connected nodes with their buffers. The others keep the timer's values.

- **The host** (section 4, "The host") is read by the node itself, at most once every five seconds, whoever asks: the gauge timer, the samples of the start page and `GET /api/v1/system/status` share the latest reading. The node keeps the latest value only and no history; the time series of the CPU, the memory and the disk is the one Prometheus builds from its scrapes. Between two readings every consumer sees the same value. The gauges take the reading of the timer's round (or of a second of the sampler), so the CPU share a scrape reads spans about `gauge_interval_secs`, and the gauge is left out until the second round.

A gauge that has no value is left out: for example `tenko_backup_age_seconds` before the first good backup, `tenko_tls_certificate_expiry_seconds` without a certificate (TLS mode c), and every timer gauge before the first round. A family is still listed with its `# TYPE` and `# HELP` lines.

Gauges whose label values are only known at run time (members, nodes, connector instances, sinks, services) have a bounded number of series: 9 members, 256 connected nodes, 64 connector instances, 8 audit export sinks, 32 leader services and 4 key providers. A label value that is not seen in a round leaves the text (a disconnected node, a removed instance); values beyond the bound are not reported.

Counter series are fixed when the server starts. `tenko_http_requests_total` has one series per documented operation (its path template and method), plus the routes `ui` (the web UI) and `other` (an API path that matched no documented operation, or a method the operation does not document) for every method, times the status labels; a series appears in the text once it is not zero.

## 4. Series

Request and process counters:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_http_requests_total` | counter | `route`, `method`, `status` | HTTP requests by path template (`/api/v1/prefixes/{id}`, `ui` or `other`), method (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `OTHER`) and status (`200`, `201`, `202`, `204`, `303`, `304`, `400`, `401`, `403`, `404`, `405`, `409`, `410`, `412`, `413`, `415`, `422`, `428`, `429`, `500`, `501`, `503`, `other`) |
| `tenko_http_request_duration_seconds` | histogram | `class` | Time from the request to the response head, by route class: the first path segment after `/api/v1/` (`auth`, `prefixes`, `hosts`, `system`, `events`, `cluster`, `connectors`, `jobs`, `metrics` and so on), `ui` or `other`. Buckets from 250 µs to 10 s: 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10 |
| `tenko_http_refused_total` | counter | `reason` | Requests refused before the handler: `rate_limit_ip`, `rate_limit_principal`, `csrf` |
| `tenko_http_idempotent_replays_total` | counter | | Responses replayed for a repeated `Idempotency-Key` |
| `tenko_http_connections_total` | counter | `outcome` | Connections of the API listener: `accepted`, `over_limit`, `proxy_only`, `tls_failed`, `proxy_header_failed` |
| `tenko_sse_events_total` | counter | | Events published to server-sent event subscribers (set by the timer) |
| `tenko_store_commit_duration_seconds` | histogram | | Time from a write's proposal on this controller to its commit: on the leader the coalescer's queue and the Raft commit, on another member the forward to the leader and the apply here. Observed once per committed write. Buckets from 100 µs to 10 s: 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10 |
| `tenko_store_commit_stage_duration_seconds` | histogram | `stage` | Where the time of a commit goes on the controller whose coalescer proposed the entry (usually the leader; a former leader whose entry commits after it stepped down also counts `commit`, `apply` and `wake`), for the writes queued there: `queue` from a write's enqueue to the hand-over of its Raft entry (the wait for one of the entries in flight, a hand-over of leadership and the packing of the entry), once per write; then once per entry `append` to the flush of its log record, `commit` to the Raft commit (at once on one voter, else the quorum's answer), `apply` to the end of the apply, and `wake` to the answer the writers get. The same buckets |
| `tenko_ipam_ingest_batches_total` | counter | | Observation batches of connectors and probes that the reconciler ingested on this controller |
| `tenko_ipam_ingest_facts_total` | counter | | Observations (facts) in those batches |
| `tenko_dns_zone_write_retries_total` | counter | | Zone writes on this controller (records API, dynamic updates, DHCP names, zone changes) planned again because the zone changed meanwhile |
| `tenko_dns_zone_write_exhausted_total` | counter | | Zone writes on this controller refused because the zone kept changing over every attempt |

Gauges set by the timer:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_sse_subscribers` | gauge | | Open server-sent event streams |
| `tenko_store_revision` | gauge | | Last applied store revision |
| `tenko_audit_head` | gauge | | Sequence number of the newest audit record |
| `tenko_store_journal_entries` | gauge | | Change sets in the store journal |
| `tenko_store_data_bytes` | gauge | | Bytes of live data in the store |
| `tenko_store_disk_pressure` | gauge | | The pressure on the store's disk: 0 above the margin, 1 below it, 2 below the reserve ([cluster.md](cluster.md) section 12.12) |
| `tenko_store_stopped` | gauge | | 1 while the store's Raft core stopped on a storage failure (`sys.store.stopped`), else 0 |
| `tenko_store_file_bytes` | gauge | `file` | Bytes on disk of the store: `log` (the Raft log), `state` (the state file), `snapshots` |
| `tenko_store_state_file_ratio` | gauge | | The state file over the live data; a re-seed is due when it stays above about 2 (ADR 0002) |
| `tenko_store_coalescer_queue_batches` | gauge | | Write batches waiting in the coalescer for a Raft entry |
| `tenko_raft_role` | gauge | `role` | 1 for this member's current role, 0 for the others: `leader`, `follower`, `learner`, `candidate`, `shutdown`, `memory` |
| `tenko_raft_term` | gauge | | The Raft term this member knows |
| `tenko_raft_lag_entries` | gauge | `node` | Log entries a member is behind the leader: every member on the leader, this member on a follower |
| `tenko_jobs` | gauge | `state` | Jobs that are not finished: `queued`, `running`, `waiting`, `rolling_back` |
| `tenko_connector_health` | gauge | `instance`, `health` | 1 for the current health of the remote system of each connector instance, 0 for the others: `healthy`, `degraded`, `unreachable`, `unknown` (no check yet) |
| `tenko_nodes_connected` | gauge | | Nodes connected to this controller |
| `tenko_node_buffer_batches` | gauge | `node` | Observation batches waiting in the disk buffer of each connected node |
| `tenko_leader_service` | gauge | `service`, `state` | 1 for the current state of each leader-only service on this controller, 0 for the others: `idle` (another controller leads), `running`, `restarting`, `finished` |
| `tenko_kek_protection` | gauge | `provider` | The protection of the active key-encryption key: 0 memory, 1 a plain file, 2 DPAPI in machine scope or `systemd-creds` with the host key, 3 DPAPI in user scope or `systemd-creds` with a TPM2 |
| `tenko_audit_export_lag_seconds` | gauge | `sink` | Age of the oldest audit record an enabled sink has not received; 0 when it is current |
| `tenko_backup_age_seconds` | gauge | | Seconds since the last good backup |
| `tenko_tls_certificate_expiry_seconds` | gauge | | Seconds until the served certificate expires |
| `tenko_host_cpu_busy_ratio` | gauge | | The share of the host's CPU time that was busy since the previous reading, 0 to 1; read on Linux only, and left out until a second reading exists |
| `tenko_host_memory_bytes` | gauge | `kind` | The host's physical memory: `total` and `available` (what a program can use without swapping, `MemAvailable`); read on Linux only |
| `tenko_host_disk_bytes` | gauge | `kind` | The file system of the data directory: `total` and `available` (the space available to the node) |
| `tenko_node_disk_low` | gauge | | The severity of the warning `node.disk.low`: 0 none, 1 `review`, 2 `act`, 3 `error`; also while the finding is hidden behind the store's own disk warning, so it is 3 while the store refuses writes at its margin or cannot read its free space |

**The host.** The node reads the machine under it every five seconds at most (`crates/tenko-api/src/host.rs`): the CPU, the memory and the free space of the file system that holds the data directory. A reading that cannot be made is left out, never an error: the gauge has no value, the field of the status is absent and the tile of the start page shows no number.

- **CPU and memory are read on Linux.** The CPU share is the busy part of the ticks of the first line of `/proc/stat` since the previous reading, so a node has no CPU figure until its second reading, or when the counters went backwards, or when the previous reading is more than five minutes old. The memory is `MemTotal` and `MemAvailable` of `/proc/meminfo`: the host's, whatever limit a container's control group sets. On Windows the node reads the disk only, and a Windows administrator watches the CPU and the memory with the tools of the host.
- **The disk is read on every platform,** on the file system of the data directory: its size and the space available to the process.
- **The status.** `GET /api/v1/system/status` carries the same reading under `host`: `cpu_percent` (0 to 100), `memory_total`, `memory_available`, `disk_total`, `disk_available` (bytes) and `sampled_at`; a figure that was not read is absent, and the whole object is absent when nothing was. The status also carries `metrics.history_bytes`, the memory the dashboard's history holds (section 7).
- **The store's disk.** `store.disk` in the status holds `free_bytes`, `free_unknown` (the free space could not be read), the store's two lines `reserve_bytes` and `margin_bytes`, `pressure` (`normal`, `margin` or `reserve`), and `compacting`, `snapshotting` and `snapshot_failed` ([cluster.md](cluster.md) section 12.12). The warnings `sys.store.disk_reserve` (below the margin or the reserve, with `free` and `needed` in bytes), `sys.store.stopped` (the store stopped on a storage failure, with the cause) and `sys.store.disk_unknown` are findings to act on; `sys.store.snapshot_failed` is one to review. The gauges `tenko_store_disk_pressure` and `tenko_store_stopped` carry the pressure and the stop.
- **The warning `node.disk.low`.** Every controller reads its store's disk once a minute on the monotonic clock (`crates/tenko-api/src/host/disk_watch.rs`) and keeps a day of readings. It watches the *headroom*: the free space of the store's data directory above the store's margin ([cluster.md](cluster.md) section 12.12), the room left before the store refuses ordinary writes. The margin grows with the data, so the headroom shrinks faster than the free space. A rate is the headroom lost over the last hour or the last day, measured from the newest reading at least that old, so a rate exists only an hour or a day after a start, and a window that lost less than 64 MiB has none. The time left is the headroom over a rate. A reading taken while the store compacts its state file or builds a snapshot measures that work (a second copy beside the first), not what the disk holds: the rates skip it, and the line (free space under 1.1 times the margin) reads it, so a store busy at every minute leaves the rates blind but never the line. The headroom *still shrinks* while the last 10 minutes lost at least a twelfth of the last hour's loss. Readings and decisions use the monotonic clock; a missed minute is not made up.

  | Severity | Raised when any holds | Cleared when all hold for 10 minutes |
  |---|---|---|
  | `review` | under 7 days at the day's rate; the file system's level: less than 10 percent of its size or less than 1 GiB available, whichever is more | no day's rate, or over 14 days; 10 percent above the level |
  | `act` | under 24 hours at the day's rate; under 24 hours at the hour's rate while the headroom still shrinks, for 15 minutes | no hour's rate or over 48 hours; no day's rate or over 48 hours |
  | `error` | under 2 hours at the hour's rate while the headroom still shrinks, for 15 minutes; free space under 1.1 times the margin | no hour's rate or over 4 hours; free space at least 1.21 times the margin |

  A low level alone is to review: what needs action is decided by the rates and the store's line, which `error` raises whatever the disk's size. The 10 percent bands are the store's own: a store that entered its margin leaves it only 10 percent above. A severity is raised at once and cleared only after its clear has held for 10 minutes; the warning shows the highest. A write shorter than about five minutes (a backup, a download) raises nothing: the headroom counts as still shrinking while it goes on and for the 10 minutes after, and `act` and `error` by the hour's rate both wait 15 minutes of that. A write that goes on longer counts as a fill, and raises `error` when it leaves less than twice its size above the margin. A fill that is already under about 2 h 15 min when its hour's rate first shows gets `error` up to 15 minutes late; the line raises `error` at once. A fill in bursts more than 10 minutes apart never holds: within the first day after a start it goes from nothing to `error` at the line; the day's rate catches it once a day of readings exists. While the store's pressure is not normal, or it cannot read its free space, the finding `node.disk.low` is not shown: the store's own `sys.store.disk_reserve` or `sys.store.disk_unknown` stands instead, the rules run on, the gauge keeps the severity, and the log says that the store's warning stands in its place. While the store cannot read its free space it holds its margin, and the gauge reads 3 without a severity being raised, so no `error` outlasts the gap. The params are `severity` (`review`, `act` or `error`), `cause` (`hour`, `day`, `line` or `level`: the rule that raised the severity shown, which its sentence follows; a rate that eased while its severity clears has no time to say, and the text then says the store's line while the free space is under 1.21 times the margin, else the file system's level), `free` and `margin` (the store's reading), `bytes` and `seconds_left` (the headroom lost per hour or day, and the time left), `available`, `total` and `limit` (the file system's level), `raised_at` (when the warning was first raised; the finding's "since") and `path`, the data directory. A finding to act on for `act` and `error`, one to review for `review`; in the diagnostics `error` is an error and the others are warnings. The text says when and why ("At the last hour's rate, 2.1 GB an hour, changes are refused in about 5 hr. 14.6 GB free."), then what to do: free space outside Tenko's store (the system journal, backups, which you have the service account move to another disk, and copies under `upgrade-backups/` of versions you will not go back to, which you have it delete) and never delete anything under `store/` (cluster.md section 12.12, on a full disk). No page frees disk space, so the findings `node.disk.low`, `sys.store.disk_reserve` and `sys.store.disk_unknown` name no action. The warning is read where a person or a scraper looks: the start page, the findings, the status, the diagnostics and the gauge `tenko_node_disk_low`; behind "Show all metrics" the disk tile turns to the warning style from `act` up.

Computed at scrape time:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_uptime_seconds` | gauge | | Seconds since the API started |
| `tenko_build_info` | gauge | | Always 1 |

The `dns` role, while it runs on the node ([dns.md](dns.md) sections 8 and 12.8), counted on the shard of the answering thread:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_dns_queries_total` | counter | `proto`, `view`, `rcode` | Queries answered, by transport (`udp`, `tcp`, `dot`, `doh`), view (`default` or `named`) and RCODE (`noerror`, `formerr`, `servfail`, `nxdomain`, `notimp`, `refused`, `notauth`, `badvers`, `badcookie`, `other`); a query the forwarder answers is counted with the RCODE it relayed, a cache hit as any answer of the query path |
| `tenko_dns_query_duration_seconds` | histogram | `proto` | Time from a query's arrival to its answer (for a forwarded query, from the hand-over to the forwarder). Buckets from 50 µs to 2 s: 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2 |
| `tenko_dns_cache_hits_total` | counter | `view` | Forwarded queries the cache answered on the query path, by view (`default` or `named`) ([dns-resolver.md](dns-resolver.md) section 3) |
| `tenko_dns_cache_misses_total` | counter | `view` | Forwarded queries the cache could not answer (no entry, or an expired one) |
| `tenko_dns_cache_stale_total` | counter | | Stale answers (RFC 8767): an expired entry answered while the upstreams failed, were slower than `stale_answer_ms`, or gave an answer that failed validation |
| `tenko_dns_cache_entries` | gauge | | Entries in the cache |
| `tenko_dns_upstream_queries_total` | counter | `rule`, `upstream`, `transport`, `outcome` | Exchanges with upstream resolvers, by forwarding rule (its suffix, `default` for `[dns] forwarders`, `stub:<zone>` and `stub-source:<zone>` for stub zones), upstream (`address:port`), transport (`plain`, `dot`, `doh`) and outcome (`ok`, `servfail`, `timeout`, `unreachable`, `malformed`); a series appears with the first exchange ([dns-resolver.md](dns-resolver.md) section 4) |
| `tenko_dns_upstream_rtt_seconds` | histogram | `rule`, `upstream` | Round-trip time of the answered exchanges with an upstream per rule; the buckets of `tenko_dns_query_duration_seconds` |
| `tenko_dns_upstream_health` | gauge | `rule`, `upstream` | Computed at the scrape: 1 while the upstream answers, 0.5 while it fails, 0 in back-off; no series before the first exchange or after the rule's upstreams change |
| `tenko_dns_connections` | gauge | `proto` | Open DoT and DoH connections (`dot`, `doh`), while `[dns.tls]` serves either ([dns-resolver.md](dns-resolver.md) section 7.5) |
| `tenko_dns_connections_refused_total` | counter | `proto` | DoT and DoH connections closed at once: over `[dns.tls] max_connections` or `per_client`, or, behind a proxy, from a peer that is not a trusted proxy |
| `tenko_dns_tls_handshake_failures_total` | counter | `proto` | DoT and DoH TLS handshakes and PROXY protocol headers that failed or took longer than `[dns.tls] handshake_timeout_secs` |

`proto` is `dot` and `doh` for queries that come over DNS over TLS and DNS over HTTPS, also when a reverse proxy ends their TLS; the last three families are registered only when DoT or DoH is on.

The policy and the rate limiter of the role ([dns-resolver.md](dns-resolver.md) sections 5 and 6), registered when the role starts:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_dns_blocked_total` | counter | `list` | Queries the policy blocked, by block list name or RPZ zone name (`other` beyond 1,024 names), since the process started; a series appears with the first list or zone of its name. The node status lists the same counts for the enabled lists and zones (`blocked`) |
| `tenko_dns_rrl_dropped_total` | counter | `kind` | Responses response rate limiting dropped, by kind (`answer`, `nodata`, `nxdomain`, `referral`, `error`, `update`) |
| `tenko_dns_rrl_slipped_total` | counter | | Responses response rate limiting sent as an empty truncated answer (the slip), so that a real client retries over TCP |
| `tenko_dns_client_limited_total` | counter | | Queries the per-client query limit dropped before the lookup |

A rising `tenko_dns_rrl_dropped_total` with a steady query rate is a reflection attempt being refused; a rising `tenko_dns_client_limited_total` is one client asking faster than `[dns.limits] client_qps`.

Zone transfers, dynamic updates and signing ([dns.md](dns.md)), registered when the role starts:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_dns_zone_serial` | gauge | `zone` | The SOA serial served per zone |
| `tenko_dns_xfr_total` | counter | `kind`, `outcome` | Transfers and NOTIFY messages, by kind (`axfr_out`, `ixfr_out`, `axfr_in`, `ixfr_in`, `notify_out`, `notify_in`) and outcome (`ok`, `current`, `refused`, `failed`) |
| `tenko_dns_xfr_bytes_total` | counter | `direction` | Octets of transfer messages, `in` or `out` |
| `tenko_dns_updates_total` | counter | `outcome`, `auth` | Dynamic updates (RFC 2136), by outcome (`ok`, `prerequisite`, `refused`, `notauth`, `formerr`, `failed`) and signature (`none`, `tsig`, `gss`) |
| `tenko_dns_update_duration_seconds` | histogram | | Time from the arrival of an update to its answer |
| `tenko_dns_tkey_total` | counter | `outcome` | TKEY negotiations (GSS-TSIG): `established`, `continue`, `deleted`, `mechanism`, `token`, `skew`, `kvno`, `limit`, `unknown_context` |
| `tenko_dns_gss_contexts` | gauge | `state` | GSS-TSIG security contexts the node holds: `negotiating`, `established` |
| `tenko_dns_gss_establish_seconds` | histogram | | Time from a TKEY query's arrival to the established context |
| `tenko_dns_signing_runs_total` | counter | `outcome` | DNSSEC signing runs: `ok`, `failed` |
| `tenko_dns_signing_duration_seconds` | histogram | | Duration of signing runs |

The recursive resolver ([dns-resolver.md](dns-resolver.md) and [dnssec.md](dnssec.md)), registered while recursion is on:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_dns_recursion_total` | counter | `outcome` | Resolutions the engine ended: `answered`, `servfail`, `budget`, `timeout`, `local` |
| `tenko_dns_recursion_duration_seconds` | histogram | | Time from the hand-off to the answer of a recursed query |
| `tenko_dns_recursion_subqueries` | histogram | | Queries sent to authorities per recursed query (buckets 1 to 32, the work budget) |
| `tenko_dns_recursion_unwanted_total` | counter | | Answers on the socket of a query to an authority that matched no outstanding query |
| `tenko_dns_authority_queries_total` | counter | `transport`, `outcome` | Exchanges with authoritative servers, by transport (`udp`, `tcp`) and outcome (`ok`, `referral`, `lame`, `timeout`, `unreachable`, `malformed`, `tc`, `badcookie`, `no_cookie`); `tc` and `no_cookie` are UDP answers that were followed over TCP, counted beside the outcome of the exchange |
| `tenko_dns_authority_rtt_seconds` | histogram | | Round-trip time of answered exchanges with authorities |
| `tenko_dns_validation_total` | counter | `state`, `reason` | DNSSEC validation outcomes, by state (`secure`, `insecure`, `bogus`, `indeterminate`) and, for `bogus`, the reason (`signature`, `expired`, `not_yet_valid`, `missing_key`, `missing_rrsig`, `nsec`, `cap`, `algorithm`, and the limits of a client query `fetch_cap`, `quota`, `wall_clock`, `unparsed`; empty otherwise) |
| `tenko_dns_validation_verifications_total` | counter | | Signature verifications the validator ran |
| `tenko_dns_validation_key_sets` | gauge | | Zones with a validated DNSKEY set in the validator's table |
| `tenko_dns_trust_anchor_keys` | gauge | `zone`, `state` | Trust anchor keys by zone and RFC 5011 state, set from the rows at the scrape |
| `tenko_dns_denial_total` | counter | `kind` | Answers synthesized from validated denial records: `nxdomain`, `nodata`, `wildcard`, `nxdomain_cut` |
| `tenko_dns_failure_cache_hits_total` | counter | | Answers from the resolution failure cache |
| `tenko_dns_infra_entries` | gauge | `kind` | Entries of the infrastructure cache, computed at the scrape: `zone`, `server` |
| `tenko_dns_priming_total` | counter | `outcome` | Root priming runs: `ok`, `failed` |

The health of the role is in `GET /api/v1/nodes/{id}/dns` and in the warnings of `GET /api/v1/system/status`: `dns.role.not_serving` (the role stopped answering), `dns.role.lagging` (its index is more than 1,000 revisions behind the store) and `dns.recursion.forwarders_unused` (`[dns] forwarders` get no query while the recursion runs; `docs/dns-resolver.md` section 10.1).

The query log of the role ([dns-resolver.md](dns-resolver.md) section 8), registered when the role starts:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_dns_log_dropped_total` | counter | | Query log entries dropped instead of waiting: the ring between the query path and the writer was full, or a batch could not be written (a full or failing disk). Rising while queries are answered means the log is losing entries, not the node answers |

The node's status (`GET /api/v1/nodes/{id}/dns`, member `query_log`) adds the log's state (`on` or `stopped` by the kill switch), its settings and its counters since the role started: `written`, `dropped` and `write_errors` (batches that could not be written; the error itself is logged at most once a minute). The node command `dns.stats` carries the same counters in its detail. The logging-ring drop counter of OPS-20 is this counter.

The `dhcp` role ([dhcp.md](dhcp.md)), registered when the role starts:

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `tenko_dhcp_packets_total` | counter | `family`, `type`, `outcome` | Packets handled, by family (`v4`, `v6`), message type (`discover`, `request` and so on) and outcome (`answered`, `nak`, `dropped`, `ignored`) |
| `tenko_dhcp_exchange_duration_seconds` | histogram | `step` | Time of a DORA step: `offer` (DISCOVER to OFFER) and `ack` (REQUEST to ACK, the commit included) |
| `tenko_dhcp_commit_duration_seconds` | histogram | | Time from the hand-off of a lease change to its commit |
| `tenko_dhcp_naks_total` | counter | | NAKs sent |
| `tenko_dhcp_declines_total` | counter | | DECLINEs received |
| `tenko_dhcp_dropped_total` | counter | `reason` | Requests dropped: `malformed`, `filtered`, `no_scope`, `pool_full`, `queue`, `store_refused`, `rate_limited`, `untrusted_relay`, `limited` |
| `tenko_dhcp_limited_total` | counter | `limit` | Requests refused by a limit: `leases_per_mac`, `addresses_per_duid`, `prefixes_per_duid`, `offers_per_second`, `conflicts_per_mac`, `conflict_share`, `bindings_per_scope` |
| `tenko_dhcp_options_left_out_total` | counter | `family` | Options left out of OFFER, ACK, ADVERTISE and REPLY messages that had no room for them, by family (`v4`, `v6`); the health row `dhcp.options.left_out` names them (`docs/dhcp.md` section 9.5) |
| `tenko_dhcp_leases` | gauge | `state` | Leases in the role's table by binding state |
| `tenko_dhcp_pool_utilization` | gauge | `scope` | The share of a scope's pool addresses that are leased, 0 to 1 |
| `tenko_dhcp_ddns_total` | counter | `outcome` | Leases the DDNS worker handled, once per batch (a failed lease again on each retry): `written`, `removed`, `refused`, `failed`, `skipped` |
| `tenko_dhcp_ddns_queue` | gauge | | Leases waiting for the DDNS worker, a failed lease waiting for its retry included, at most one per address (a lease that changed again while it waits for its retry counts twice); absent on a member where the worker does not run |
| `tenko_dhcp_ddns_oldest_seconds` | gauge | | Seconds the oldest waiting lease has waited since it changed, a failed lease waiting for its retry included; it grows while a flood fills every batch or the store refuses the writes (`docs/dhcp.md` section 13.5). It moves at each step of the worker, counts from the worker's start (after a restart or a change of leader every lease starts at 0), and is absent where the worker does not run |
| `tenko_dhcp_conflicts_total` | counter | | Addresses a probe found in use before an offer |
| `tenko_dhcp_probe_duration_seconds` | histogram | | Duration of the conflict probes |
| `tenko_dhcp_renewals_cached_total` | counter | | Renewals answered from the stored lease without a commit |
| `tenko_dhcp_store_refused_total` | counter | | Lease writes the store refused |
| `tenko_dhcp_expired_total` | counter | | Leases the expiry service marked expired |
| `tenko_dhcp_history_rows` | gauge | | Rows in the lease history |
| `tenko_dhcp_history_purged_total` | counter | | Lease history rows retention purged |
| `tenko_dhcp_derived_written_total` | counter | | Lease changes whose history rows the asynchronous writer wrote |
| `tenko_dhcp_derived_dropped_total` | counter | | Lease changes whose history rows were dropped because the queue was full |
| `tenko_dhcp_derived_rebuilt_total` | counter | | History rows rebuilt from the lease table at start |
| `tenko_dhcp_derived_queue` | gauge | | Lease changes waiting for the asynchronous writer |

The health of the role is in `GET /api/v1/nodes/{id}/dhcp` and in the warnings of `GET /api/v1/system/status` ([dhcp.md](dhcp.md) section 10.6), among them `dhcp.role.lagging`: the role decides on rows the store has left, because a change it has not applied waited more than 60 s or the lease fence refused a scope's leases decided on an old row of it within the last 600 s. Scopes changed since then lease nothing new; read the log for the dhcp role's lines and restart the service. `dhcp.role.worker_ended` and `dhcp.role.scope_unreachable` say what the readiness probe says with `dhcp_worker_ended` and `dhcp_scope_unreachable`. The report's `heard` says when a request of each scope's network last reached the node, also while the scope is off ([dhcp.md](dhcp.md) section 9.9).

**The findings of a Windows takeover.** The gauge `tenko_migrate_findings{code}` counts, per finding code, the mirrored sources (`migrate.mirror.*`) or the scopes (`migrate.takeover.*`) that have the finding ([MIGRATION.md](MIGRATION.md), "Windows DHCP"). While a node cannot read these findings, the gauge keeps the values of the last good read and no series says so. The warnings of `GET /api/v1/system/status` then carry the one error `migrate.findings.unread` in place of all of them: none is judged, so one that is gone may still stand. An alert on this gauge must therefore also watch the status for that code.

Every controller reports its own values: in a cluster, scrape each controller. The Raft lag of every member and the leader services in state `running` come from the leader.

## 5. Scraping with Prometheus

Through the API listener with a token of the `metrics` scope, verifying the certificate of the internal CA (its root is `<data_dir>/tls/ca-root.pem` on the controller; `tenko ca-root` fetches it):

```yaml
scrape_configs:
  - job_name: tenko
    scheme: https
    metrics_path: /api/v1/metrics
    scrape_interval: 30s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/tenko.token
    tls_config:
      ca_file: /etc/prometheus/tenko-ca-root.pem
    static_configs:
      - targets: ["ddi.example.test:8443"]
```

From the same host through the loopback listener:

```yaml
scrape_configs:
  - job_name: tenko-local
    metrics_path: /metrics
    static_configs:
      - targets: ["127.0.0.1:9464"]
```

A scrape interval shorter than `[metrics] gauge_interval_secs` returns the same gauge values more than once; the counters and histograms are current at every scrape.

## 6. Cost

The counters and histograms are those of `tenko_core::metrics` (OPS-21): each family keeps one stripe of cells per shard (the number of logical CPUs rounded up to a power of two, at most 32), each stripe on its own cache lines, and an update is one or two relaxed atomic additions on the calling thread's stripe, without a lock, an allocation or formatting. A read sums the stripes. The memory of a family is its series times the shards times 8 bytes; the two request families, the largest by far, use at most 8 shards (the API serves thousands of requests per second at most), about 0.42 MiB in all. The measurements are in `bench/phase1-metrics/` (M8: the cost on a UDP responder's hot path; the zero-allocation check) and `bench/phase1-server/` (M9: the idle memory of the controller).

## 7. Dashboard

The start page shows administrators live metrics of the controllers (OPS-20): numbers with an SI suffix, charts that name their window and their scale, no dial gauges. The figures arrive on the event stream, not by polling.

**The page (U3, [ui-plan.md](plans/ui-plan.md) section 5.1).** The start page answers "Is anything wrong, and what?" in five blocks in reading order. The header's subtitle says the node (`node.name` of `GET /api/v1/system/status`, the machine's host name), its uptime as people say it (17 h 17 min), the free disk of the data directory's file system of its total (`host` of the status), the store's size and the version. The needs-attention strip lists the findings to act on (`GET /api/v1/findings?severity=act`) with their default action, low disk among them (`node.disk.low` from `act` up), and one line for the findings to review, or one "All clear" line. What the page does not know it shows as unknown. An answer is known when the last read of it that ended was good, the account reads everything, and it was asked for at most 60 seconds ago. Only then does the page say "All clear", "Healthy", a zero or how many connectors are healthy. A read fails with an error, after 15 seconds without an answer, and with a page of a proxy in Tenko's place. For the findings a line of the strip then says so with "Try again" and a panel says "Unknown", while the findings that were read before stay; every other number is a dash or left out until the next good answer. An open page reads everything again every 25 to 30 seconds, the session of the account first, and sooner after an event or when the event stream opens, so an alarm whose event was lost, or a changed right, shows within 45 seconds. An account that does not read every finding (the auditor, an account with grants only, a session weaker than the account needs), or a server without the findings index, gets the line "Not every finding is shown" in place of "All clear" or below the findings it sees, and a dash in place of a zero. For such an account, and for a refusal with Tenko's own code, the rail and the status bar stay quiet: the start page says it. The health row has a metric block each for the IPv4 and IPv6 addresses in use, the findings, the jobs and connectors (Standard and Hardened) and the utilization alarms, each a link. For administrators the DNS panel shows the queries per second over the last 30 seconds with p50 and p99, the response codes of the last 30 seconds, the cache hit ratio, blocked queries, upstream and sub-queries, the DNSSEC outcomes and the encrypted connections or "Not served"; the DHCP panel shows the active leases, leases granted with the REQUEST to ACK p99, NAKs and DECLINEs and DDNS, or, while no scope with a pool serves clients (`dhcp.scopes` is 0), an empty state that says so. The system panel shows the host's CPU and memory while the node reads them, the controller's metrics (commit p99, replication lag, node buffers, live clients) under Lab or while the cluster has more than one node, and the nodes connected while it has; with one node the controller's metrics live on the Cluster page, as its tiles. Under Hardened a security panel lists the denied and failed `auth.` records of the last 24 hours and the number of audit records by people and by Tenko. Then come the fullest prefixes per tenant and VRF and the recent changes (repeats grouped, with a "System activity" switch, off by default under Standard and Hardened). The Hidden line at the foot names every metric the page does not draw and why (the host's CPU and memory not read on this host, the controller's metrics with one node, a role no node runs, the blocks outside the profile's set, everything for an account that is not an administrator), and "Show all metrics" draws every block and the tiles below for the session.

**The tiles.** One tile per figure, each a number with an SI suffix and a chart of two days of that figure, behind "Show all metrics" on the start page and, for the controller's eight, on the Cluster page. The chart is one continuous time axis that keeps the newest seconds at an even pace at the right end and packs the hours and days ever tighter toward the left, with a grid of moments in local time that glides left as time passes. It draws each interval's lowest and highest as a band and its mean as a line, hatches the time without data, marks where a controller started, lets a lone burst stand above the scale with a caret, and in a cluster draws a lighter band with a bar under it where not every controller reported. The chart is one tab stop: the arrow keys (with Shift ten at a time), Page Up, Page Down, Home and End move a readout through the buckets (the span, the mean, the lowest and highest, and what is missing), which a screen reader hears together with a text alternative of the whole chart. The charts glide at ten frames a second while the page is visible and stop while it is hidden or a tile is off screen; "Pause motion" beside the Live metrics heading stops them in this browser, and under the operating system's reduced-motion setting a chart is redrawn in place every ten seconds. A server without the history leaves the charts empty.

**The topic.** `GET /api/v1/events?topics=metrics` subscribes to the topic `metrics`; a stream that names no topics does not receive it. A new stream first receives one `metrics.history` event, then the per-second `metrics.snapshot` events. It is admitted by the read of the metrics object, like `GET /api/v1/metrics` (section 2): a stream of a principal that may not read the metrics does not receive the topic and does not count as its listener. The start page opens a stream of its own for the topic while it is shown and closes it when the page goes.

**The one-second rule.** The controller takes one snapshot of the metrics registry every second, whether or not a stream listens, builds this controller's sample against the snapshot before it and folds the sample into its history (below). While at least one stream receives the topic, each tick also asks the other controllers for their samples and publishes one system event: `event: metrics`, no id (it is never replayed; a client that reconnects gets the history again and then the next snapshot), data an `EventData` with `kind` `metrics.snapshot` and the fields `metrics` and `closed` (the buckets of the cluster's history that closed in the tick). The frame is encoded once and shared by every stream, so the cost does not grow with the number of subscribers: the acceptance test in `crates/tenko-api/tests/metrics_stream.rs` opens 100 streams, counts five events on each in five seconds from five aggregations, and prints the CPU time of the process (Windows workstation, 2026-10-14: 31 ms over five seconds with 100 streams on the topic, about 0.6 percent of one core, including the clients in the same process).

**The history.** Each controller keeps 25 figures in five tiers, from one second to one hour, which cover two days. The rings are allocated once at start (about 214 KiB) and the fold of a sample allocates nothing; time without a sample or a figure without a reading leaves a gap, never a zero. The history is in memory and starts empty after a restart. The first event of every stream of the topic is `metrics.history` (`MetricsHistory`): the cluster's history, combined bucket by bucket from every controller's own tiers, built at most once per tick however many streams open, and sent again to the open streams when a peer's history was fetched anew. `GET /api/v1/system/status` reports the memory the history holds in `metrics.history_bytes`; on the controller that serves a cluster's dashboard it includes the peers' tiers and the combined history.

**The sample.** `metrics.nodes` holds one `MetricsSample` per controller, this controller first, and `metrics.cluster` their sum. A sample covers the interval between two snapshots (`interval_ms`, about 1,000; 0 for the first sample after the publisher wakes, which has no rates):

| Field | Source |
|---|---|
| `node`, `at` | The controller and its clock |
| `api.requests_per_second` | The change of `tenko_http_requests_total` over the interval, without the route `ui` (the files of the web UI) |
| `api.p50_ms`, `api.p99_ms` | Interpolated inside the buckets of the change of `tenko_http_request_duration_seconds`, summed over the route classes without `ui` (as Prometheus' `histogram_quantile` does; a quantile in the `+Inf` bucket reads as the highest bound); absent without requests |
| `store.data_bytes`, `store.file_bytes` | `tenko_store_data_bytes` and the sum of `tenko_store_file_bytes` (absent for an in-memory store) |
| `store.commit_p99_ms` | The change of `tenko_store_commit_duration_seconds`; absent without writes |
| `raft.role`, `raft.term`, `raft.lag` | `tenko_raft_role`, `tenko_raft_term` and `tenko_raft_lag_entries` (every member on the leader, this member on a follower) |
| `jobs.running`, `jobs.waiting` | `tenko_jobs` |
| `ingest.batches_per_second`, `ingest.facts_per_second` | The change of `tenko_ipam_ingest_batches_total` and `tenko_ipam_ingest_facts_total` |
| `sse.subscribers` | `tenko_sse_subscribers` |
| `nodes[]` | `tenko_node_buffer_batches` per connected node, with `drops`, the batches the node's buffer dropped as its last heartbeat reported (absent when the node registry does not say) |
| `dns` | Present while the process runs the `dns` role (its `tenko_dns_queries_total` is registered); absent otherwise. The fields below |
| `dns.queries_per_second`, `dns.transports.{udp,tcp,dot,doh}` | The change of `tenko_dns_queries_total`, in all and by `proto` |
| `dns.p50_ms`, `dns.p99_ms` | The change of `tenko_dns_query_duration_seconds`, summed over the transports; absent without queries |
| `dns.rcodes.{noerror,nxdomain,servfail,refused,other}` | The change of `tenko_dns_queries_total` by `rcode`, per second; `other` is every other RCODE |
| `dns.cache.hit_ratio` | The change of `tenko_dns_cache_hits_total` over that of the hits and `tenko_dns_cache_misses_total`, 0 to 1; absent without a lookup |
| `dns.cache.hits_per_second`, `misses_per_second`, `stale_per_second`, `entries` | The change of the hits, the misses and `tenko_dns_cache_stale_total`; the gauge `tenko_dns_cache_entries` |
| `dns.upstreams.queries_per_second`, `dns.upstreams.p99_ms` | The change of `tenko_dns_upstream_queries_total` over every rule, upstream and outcome, and of `tenko_dns_upstream_rtt_seconds` over every upstream (absent without an answered exchange) |
| `dns.blocked[]` | `list` and `per_second` for each `list` of `tenko_dns_blocked_total`, the block lists' counter; empty until a list has blocked a query |
| `dns.connections.dot`, `dns.connections.doh` | `tenko_dns_connections` by `proto`; absent when the role serves neither DoT nor DoH (the family is not registered) |
| `dns.log_dropped_per_second` | The change of `tenko_dns_log_dropped_total` |
| `dns.recursion.subqueries_per_second` | The change of `tenko_dns_authority_queries_total`: every query the resolver sent to an authority, those of the validator included; present while the resolver's families are registered |
| `dns.recursion.validation.{secure,insecure,bogus,indeterminate}` | The change of `tenko_dns_validation_total` by `state`, per second, summed over the reasons |
| `dhcp` | Present while the process runs the `dhcp` role (its `tenko_dhcp_packets_total` is registered); absent otherwise. The fields below |
| `dhcp.leases_per_second` | The change of `tenko_dhcp_packets_total{type="request",outcome="answered"}`: REQUESTs answered with an ACK |
| `dhcp.ack_p99_ms` | The change of `tenko_dhcp_exchange_duration_seconds{step="ack"}`, the commit included; absent without an ACK |
| `dhcp.naks_per_second`, `dhcp.declines_per_second` | The change of `tenko_dhcp_naks_total` and `tenko_dhcp_declines_total` |
| `dhcp.active_leases`, `dhcp.abandoned_leases` | `tenko_dhcp_leases{state}` |
| `dhcp.scopes`, `dhcp.fullest[]` | The series of `tenko_dhcp_pool_utilization{scope}` and the three highest (`scope`, the network, and `utilization`, 0 to 1) |
| `dhcp.ddns.{written,removed,refused,failed,skipped,dropped}`, `dhcp.ddns.queue` | The change of `tenko_dhcp_ddns_total` by `outcome` (`dropped` stays 0: no outcome is counted under it any more); `tenko_dhcp_ddns_queue` |
| `host.cpu_percent`, `host.memory_total`, `host.memory_available`, `host.disk_total`, `host.disk_available` | `tenko_host_cpu_busy_ratio` in percent, `tenko_host_memory_bytes{kind}` and `tenko_host_disk_bytes{kind}`: the latest reading of the host, repeated by the samples between two readings (five seconds); each is absent when it was not read, and `host` is absent when none was |

**The cluster merge.** While a stream listens, a controller of a cluster asks every other member for its newest sample once per tick, in parallel, with a deadline of 500 ms per peer. A peer that does not answer keeps its last good sample in `nodes`, marked `stale: true` (one that has not answered since the publisher woke appears with `stale: true` and no role); a member of an older build answers `UNIMPLEMENTED` and appears with `unsupported: true` and no figures. `cluster` sums the rates, sizes and counts of the current samples (neither stale nor unsupported) and takes the highest quantiles, term and lag per member; the jobs are shared by the cluster, so it takes the highest job counts rather than their sum. The `dns` part of `cluster` is there when a current sample has one: its rates, cache entries and connections summed, its quantiles at their highest, the block lists summed by name, and the hit ratio computed again from the summed hits and misses, and the recursion rates summed. On a single controller `cluster` is its own sample without the node id. The tiles show `cluster`, except the Raft tile, which lists every controller with its role and lag.

**The DNS tiles** follow the others while `cluster` has `dns`: DNS queries (per second, with p50 and p99, and a warning line while the query log drops entries), Cache hit ratio (in percent, with the entries and the stale answers per second), Answers (the share of NOERROR in percent, and each RCODE per second as a mean over the same 30 seconds); the two ratio tiles show the share over the last 30 seconds, Blocked queries (in all per second, the three busiest lists by name), Upstream queries (per second, with the round trip's p99) and Encrypted connections (with DoT and DoH apart; without a number while the role serves neither). The runbook of the home cut-over says what to watch on them ([dns-resolver.md](dns-resolver.md) section 9.4).

**The DHCP tiles** follow while `cluster` has `dhcp`: Leases granted (per second), REQUEST to ACK p99, Active leases (with the abandoned ones), Fullest pool (in percent, the three fullest scopes with a bar each), NAKs and DECLINEs (per second, each apart) and DDNS names written (per second, the outcomes written, removed, refused and failed, the queue). The cluster's `dhcp` sums the rates and counts, takes the highest p99 and keeps the three fullest scopes over every controller. The DHCP cut-over runbook says what to watch on them ([dhcp.md](dhcp.md) section 17.5).

**The host tiles** follow the others while `cluster` has `host`: CPU (the busy share in percent), Memory (the used share in percent and the used and total GiB) and Disk (the available GiB of the total, and the same warning style as the status while `node.disk.low` is `act` or `error`). A tile whose figure was not read, such as the CPU and the memory of a Windows node, shows no number. The cluster's `host` holds, for each figure, the controller that is worst off: the highest CPU share, and the memory and the disk of the controller with the smallest share available.

**The layout.** Every tile has the same shape and height: the title, the figure, a chart area of fixed height (the history chart, with the tile's list under it: the controllers, the RCODEs, the busiest lists) and a footer of two lines. A tile without data draws the empty baseline of its chart, and before the first sample every tile is there without a figure. The controller's eight tiles stand four to a row and the DNS six and the DHCP six three to a row, two to a row on a narrow page and one on a phone, so every row is full.

**The call between controllers.** `Metrics.Snapshot` (`tenko.cluster.v1`, on the cluster port) answers the callee's newest sample: `node_id`, `at`, `encoding` `cbor/1`, the CBOR of the `MetricsSample` in `payload` and, in `closed`, the buckets of the callee's history that closed in its last two ticks. The sample is that of the callee's last tick; the call never takes one on demand, which would reset the baseline of the local rates. `Metrics.History` (same service) answers the callee's whole history, every bucket of its tiers: the caller fetches it in the background when a peer first answers, after a hole in the closed buckets and after the peer restarted, at most once per peer in a retry interval and never per subscription. A controller that does not know `Metrics.History` is shown as one that did not report. The caller must hold a controller certificate, and when it has a node record (every controller that joined) the record must name the role and hold the certificate; a caller without a record is answered only while it is a member of the callee's Raft group and the revocation list does not name it, and is refused with `cluster.node.unknown` otherwise. A controller whose API has not started yet answers `UNAVAILABLE` with `cluster.metrics.unavailable`. The bytes travel over the mutual TLS of the cluster port like every other call.

## 8. Traces

A controller exports OpenTelemetry traces (OPS-05) to an OTLP collector over gRPC when `[telemetry] otlp_endpoint` is set. Without it nothing is built: no tracer provider, no exporter, no thread and no task, and every span in the code is a disabled callsite. The code is `crates/tenko/src/telemetry.rs` (the layer, the provider, the flush), `tenko-api` `middleware::trace` (the request span), `tenko-cluster` `trace` (the context between controllers) and `tenko-connect` `host::client` and `sdk` (the context to plugins).

### 8.1 Configuration

```toml
[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
sampling_ratio = 1.0
```

- `otlp_endpoint`: `http://` or `https://` with host and port, the OTLP/gRPC port of a collector (4317 by convention). `https://` verifies the collector's certificate against the system's root certificates (rustls with aws-lc-rs). Not set (the default): traces are off.
- `sampling_ratio`: the share of traces exported, 0.0 to 1.0 (default 1.0). See 8.4.
- The exporter's timeout is 10 s per export. The SDK also reads the standard OpenTelemetry variables (`OTEL_EXPORTER_OTLP_HEADERS` for headers a collector may need, `OTEL_BSP_*` for the batch processor, `OTEL_RESOURCE_ATTRIBUTES` for more resource attributes); the endpoint and the timeout set here win over theirs.

Any OTLP receiver works: the OpenTelemetry Collector with its `otlp` receiver, or a tracing back end that accepts OTLP over gRPC directly. Run it next to the controller or reach it over TLS; the traces carry no secrets (8.6) but do show the activity of the installation.

The process is the resource: `service.name` is `tenko`, `service.version` the version of the binary, `service.instance.id` the node id of the controller. In a cluster every controller exports its own spans with its own node id, to the collector its own `tenko.toml` names.

When traces are on, the start logs `telemetry: traces are exported over OTLP` with the endpoint (without any `user:password@` part) and the ratio.

### 8.2 Span catalog

Every span is at level `INFO`. Attribute names follow the OpenTelemetry semantic conventions where one exists; the others are under `tenko.`. The bridge from `tracing` adds the source location (`code.file.path`, `code.module.name`, `code.line.number`), the busy and idle time (`busy_ns`, `idle_ns`) and `target`; spans that end in an error have the status `error` (an HTTP status of 500 or more, a gRPC status other than the expected refusals, a failed connector call).

| Span | Where it is created | Attributes |
|---|---|---|
| `http.server.request` (kind server) | `tenko-api` `middleware::trace`, the outermost layer of the router, for API paths only: it covers the CSRF guard, the rate limits, authentication, the quorum gate and the idempotency replay. Not for `/api/v1/health`, `/api/v1/health/ready`, `GET /api/v1/metrics` or the web UI. The span of an event stream (`/api/v1/events`) ends when the response head is sent, not when the stream closes | `http.request.method` (`_OTHER` for a non-standard method), `http.route` (the path template of the request metrics, such as `/api/v1/prefixes/{id}`, or `other`; never the raw path), `http.response.status_code`, `url.scheme` (as the client reached Tenko, behind a trusted proxy the proxy's scheme), `network.protocol.version` (`1.1`, `2`), `tenko.route_class` (the class label of `tenko_http_request_duration_seconds`) |
| `tenko.store.propose` | `tenko-store`, every proposal of a write batch on any member (`propose_encoded`), and on the leader the acceptance of a batch another member forwarded (`accept_forwarded`) | `tenko.store.batch_bytes`, `tenko.store.forwarded` (true when the leader is another controller), `tenko.store.leader` (the leader's node id), `tenko.store.revision` (on success), `tenko.store.outcome`: `ok`, `refused` (a precondition, an idempotency conflict, a shut-down store and the other refusals), `timeout`, `no_quorum`, `forwarded_error` (the forward got no answer of the leader's store) |
| `tenko.store.coalesce` | `tenko-store`, child of `tenko.store.propose` on the leader: from the batch's enqueue in the coalescer to the commit notification | none in Phase 1 (`tenko.store.coalesced_with` is not known to the caller) |
| `tenko.job.step` | `tenko-jobs` `drive::run_execute`, around the `execute` call of a step handler. The root of a trace of its own: the step belongs to its job, not to the request that created it (`tenko.job.id` connects them). The engine's own writes have no span | `tenko.job.id`, `tenko.job.step` (the index), `tenko.job.kind` (the job kind, such as `ipam.edit`), `tenko.job.attempt`, `tenko.job.outcome`: `ok`, `failed`, `timeout`, `manual` (the step waits for a person), `panicked` |
| `tenko.connector.call` (kind client) | `tenko-connect` `host::client`, every call of the host to a plugin; a poll has one span per page, a migration read one span for the whole stream | `rpc.system` (`grpc`), `rpc.service` (such as `tenko.connect.v1.Inventory`), `rpc.method`, `tenko.connector.instance` (the instance id, for calls made for an instance), `rpc.grpc.status_code`, `tenko.connector.outcome` (`ok` or the error code, such as `connect.timeout` or `connect.plugin.unavailable`) |
| `tenko.cluster.rpc` (kind client) | `tenko-cluster` `trace::rpc`, a call to another controller | `rpc.system` (`grpc`), `rpc.service` (`tenko.cluster.v1.Cluster` or `tenko.cluster.v1.Metrics`), `rpc.method`, `tenko.cluster.peer` (the callee's node id), `rpc.grpc.status_code` |
| `tenko.cluster.request` (kind server) | `tenko-cluster` `trace::span_for`, the handler of a traced call on the callee, its parent the caller's `tenko.cluster.rpc` | the same as `tenko.cluster.rpc`, with `tenko.cluster.peer` the caller's node id |

Only these spans are exported: the layer passes spans of Tenko's own crates and no log events, so neither the spans of libraries (HTTP, gRPC, Raft) nor the text of log lines reach the collector.

A forwarded write reads, on the follower that took the request: `http.server.request` → `tenko.store.propose` (`forwarded = true`) → `tenko.cluster.rpc Cluster/Propose`; on the leader: `tenko.cluster.request Cluster/Propose` → `tenko.store.propose` → `tenko.store.coalesce`; one trace across both controllers.

### 8.3 Propagation

- **API: none inbound.** A `traceparent` on an API request is ignored in Phase 1: every request starts a trace (the context of a proxy or a client is not trusted yet), and no trace id goes back to the client.
- **Between controllers: W3C trace context.** The caller puts `traceparent` and `tracestate` into the gRPC metadata, the callee continues the trace. The cluster port is mutual TLS only, so every caller is a node of the installation and its context is trusted. Traced: the `Cluster` service (`Join`, `Propose`, `ReadIndex`, `Members`, `Digest`, `Campaign`, `Change`), `Metrics.Snapshot` and `Metrics.History`. Not traced: the `Raft` service (append entries, votes and snapshot chunks; its heartbeats every few hundred milliseconds would drown everything else), the node services (handshake, heartbeats, observations, configuration, commands) and `Cluster.TransferKek`, the key-generation exchange.
- **To plugins: W3C trace context.** Every call of the host carries the context of its `tenko.connector.call` span in the metadata. The SDK's token check puts it into the request extensions as `tenko_connect::sdk::TraceContext { traceparent, tracestate }`, so a plugin that installs a tracer of its own can continue the trace. Plugin processes export nothing in Phase 1 (section 10).

### 8.4 Sampling

The sampler is `ParentBased(TraceIdRatioBased(sampling_ratio))`. The root of a trace (an API request, a job step, a call that arrives without a context) decides by its trace id, and every span below follows its parent: a trace is exported whole or not at all, also across controllers, since the callee follows the caller's sampled flag. With `sampling_ratio = 0.0` no trace is exported while the server runs normally; with `1.0` every trace is.

### 8.5 Shutdown, batching and the log level

Finished spans go to the SDK's batch span processor, which runs on a thread of its own and exports at most every 5 seconds or every 512 spans, whichever comes first (the SDK defaults); it holds at most 2,048 spans and drops new ones while the queue is full (a collector that is down costs memory up to that bound, not more). The exporter's gRPC channel runs on the controller's runtime. At a graceful stop the controller flushes the queue after the server has stopped and before the runtime ends, bounded by 5 seconds, and logs `telemetry: the OTLP traces were flushed` (or that they were not all flushed, when the collector did not answer in time; the spans still queued are then lost).

The trace layer is filtered by the configured log level like the console and the file: traces flow only when `[log] level` is `info` or lower, and `RUST_LOG=warn` (which takes precedence over the configured level) silences traces as well.

### 8.6 Privacy

Span attributes never carry request or response bodies, headers, cookies, tokens, passwords, user names, object names, prefix or address values, secret ids, or anything else from the data. They carry identifiers of the system only: node ids, job ids and kinds, connector instance ids, revisions, sizes, route templates, method names, status codes and outcome codes. Log events are not exported (8.2). The serve test `crates/tenko/tests/serve_telemetry.rs` checks every attribute of every span of a setup, a write and a read against the setup token, the password, the session cookie and the prefix.

### 8.7 Cost

Spans are created with the `tracing` macros. Without the endpoint the layer is absent: each span is a disabled callsite check, nothing is allocated and nothing runs (M9 in `bench/phase1-server/results/2026-10-15-m9-idle-rss.md`: the idle working set of the branch was 0.48 MiB below `main`, within the noise of the pair). With the endpoint, a sampled span is built in the request's task and handed to the batch processor's queue; an unsampled one is not recorded. The quick check `crates/tenko/tests/serve_telemetry_cost.rs` (ignored by default; `cargo nextest run -p tenko --test serve_telemetry_cost --run-ignored only --no-capture`) sends 2,000 `GET /api/v1/prefixes` from one client in sequence to a fresh debug build with the endpoint set (the test collector on loopback, every trace sampled) and without it. Windows workstation, 2026-10-15, four pairs: the server's CPU time over the 2,000 reads was 734 to 828 ms without traces and 750 to 938 ms with them (means 800 and 836 ms, about 18 µs per request, inside the spread of the pairs), and the p99 of `tenko_http_request_duration_seconds{class="prefixes"}` was 0.25 to 0.26 ms without and 0.25 to 0.41 ms with traces (the buckets are 250 and 500 µs wide there). The collector received 2,001 request spans per run.

## 9. Diagnostics for bug reports

"Report a bug" in the account menu of the web UI and `tenko system diagnostics` show the same document, `GET /api/v1/system/diagnostics`: what a bug report needs about the node, redacted by the node before it answers. The product holds no GitHub token and the node sends nothing anywhere. The dialog shows the text in full, then either opens the repository's new-issue page in a new tab with the bug-report template's fields prefilled from the document (the issue is filed under the person's own GitHub account, in their browser) or copies the text to the clipboard. The diagnostics go into the template's log field, cut at 6,000 characters at a line boundary with a note to paste the rest. Under the Hardened profile the dialog offers the copy only and says why: an installation under that profile opens no outbound link from the interface (TGL-30 in [SECURITY-PROFILES.md](SECURITY-PROFILES.md)).

Any signed-in principal that may read `GET /api/v1/system/status` may read the document, with a session or a personal API token (the CLI signs in with a token). Every read is an audit record `sys.diagnostics` on the system object, and the document is answered only after the record committed.

The document (`SystemDiagnostics` in the OpenAPI document) carries:

| Field | Content |
|---|---|
| `version`, `api_version` | The version the server runs as (as `GET /system/status`) and the version of the API crate it was built from |
| `os`, `arch` | The operating system family and the processor architecture of the node (`linux x86_64`) |
| `profile` | The security profile of the installation |
| `roles`, `modules` | The roles the node runs and the product modules of the installation |
| `uptime_seconds` | Seconds since the API started |
| `findings` | The active health findings of `GET /system/status`: the code and a severity (`info`, `warning`, `error`), never the detail text or the parameters, which may name zones, nodes and addresses |
| `log` | The last 20 lines of the node's own log at warn level or above, redacted; the server keeps the last 200 such lines in memory, in the text format of the console, whatever `[log] level` says |
| `text` | The whole document as text, the same in the dialog, on the clipboard, in the CLI and in the issue |

**What is redacted.** Every line of the log goes through the redaction before it leaves the node, with placeholders from the documentation ranges and `example.test`, numbered in order of first appearance within one document, so that the same address is the same placeholder on every line and a story stays readable:

- IPv4 addresses in every notation (plain, with a prefix length, with a port) become `192.0.2.N`, then `198.51.100.N` and `203.0.113.N` when a document names more than 254.
- IPv6 addresses (plain, with a prefix length, in brackets with a port, with a scope id) become `2001:db8::N`.
- MAC addresses in the colon, dash and dotted notations become `00-00-5e-00-00-NN`.
- Zones of the catalog become `zone-N.example.test`, and a host under one of them `host-M.zone-N.example.test`.
- Other host names that end with a known suffix (the private-use and local suffixes such as `.local`, `.lan`, `.home.arpa` and `.internal`, and the common public top-level domains) become `host-N.example.test`, inside URLs too.
- The login names of the installation's accounts, as whole words, become `user-N`.

Left as they are: loopback, unspecified, broadcast and multicast addresses, the documentation ranges themselves, the reserved names of RFC 2606 and RFC 6761 (`example.com`, `.example`, `.test`, `.invalid`, `localhost`), and `github.com`. The redaction is a pure function over text (`tenko_api::redact`), given the zone names and the account names at construction; it reads no store and no clock. It is a safety net for the log lines, not a guarantee for free text: the issue template still asks the reporter to read what they paste, and the dialog shows the text for that reason.

## 10. Not covered yet

- **Exporters in plugin processes.** A plugin receives the trace context of every call (section 8.3) but the SDK exports no spans; a plugin that wants to continue the trace installs a tracer of its own.
- **Inbound context from a proxy.** The API ignores a `traceparent` it receives; every request starts a trace.
- **Logs and metrics over OTLP.** Only traces use OTLP; the metrics are scraped (sections 1 and 5), the log goes to its sinks.
- **Spans of the DNS and DHCP roles.** The metrics and the tiles of both roles are built (sections 4 and 7); no span covers a query or a lease exchange (section 8.2 lists the spans).
- **Probes.** A node without the controller role exports no traces and reports no metrics samples of its own; its buffers show through the controller it is connected to.
