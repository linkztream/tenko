# DNS contracts

This page lists the contracts of the DNS module that every Phase 2 package builds on (WP4.0 of [phase-2-plan.md](plans/phase-2-plan.md), section 3): the store tables, the API routes with their scopes, the event topic, the error codes, the audit actions, the metric families, the node-sync declaration and the engine traits. It is for the builders of WP4.1 to WP6.5 and for reviewers who check that a package keeps to them. The decisions behind them are in [ADR 0017](adr/0017-dns-data-model-and-serving-path.md). It is temporary: WP4.2 folds it into `docs/dns.md`. Where this page and the code differ, the code is right: `tenko_core::dns` (model, tables, codes, actions, scopes), `tenko_dns` (engine contracts, metrics), `tenko-api` `routes::dns` (routes), `tenko_cluster::node_sync` (node subset, secret purposes).

Contents:

1. [Store tables](#1-store-tables)
2. [Model](#2-model)
3. [API routes and scopes](#3-api-routes-and-scopes)
4. [Event topic](#4-event-topic)
5. [Error codes](#5-error-codes)
6. [Audit actions](#6-audit-actions)
7. [Metric families](#7-metric-families)
8. [Node sync](#8-node-sync)
9. [Engine contracts](#9-engine-contracts)
10. [Data format](#10-data-format)
11. [The recursive resolver (WP10.0)](#11-the-recursive-resolver-wp100)
12. [Kerberos and directory identity (WP13.0)](#12-kerberos-and-directory-identity-wp130)

## 1. Store tables

All in the namespace `dns` of the replicated store; the constants are `tenko_core::dns::tables`.

| Table | Key | Value | Written by | Node role `dns` |
|---|---|---|---|---|
| `dns.zones` | `ZoneId` | `Zone` | the zone service (WP4.2), the reverse-zone planner (WP4.4) | yes |
| `dns.rrsets` | zone, scope, owner name, type (`RrSetKey`) | `RrSet` | the zone service, the actuator, dynamic updates, transfers in | yes |
| `dns.views` | `ViewId` | `View` | the view service (WP6.4): positions from 1 without gaps; `ViewCreate` and `ViewPatch` carry `recursion`, `ViewPatch` also `default_recursion` | yes |
| `dns.forwarders` | `ForwardRuleId` | `ForwardRule` | WP5.1 | yes |
| `dns.acls` | `AclId` | `Acl` | WP4.2 | yes |
| `dns.keys.meta` | key name (`KeyName`) | `KeyMeta` (the secret is a vault secret, purpose `tsig`) | WP4.2 | yes |
| `dns.lists` | `BlockListId` | `BlockList` | WP5.2 | yes |
| `dns.list_versions` | (`BlockListId`, version) | `ListVersion` | the list service (WP5.2) | yes |
| `dns.journal` | (`ZoneId`, `ScopeName`, `Revision`) | `JournalEntry` | the zone service, bounded by entries, bytes and days | yes |
| `dns.sign_state` | `ZoneId` | `SignState` with `DnssecKeyMeta` (private keys are vault secrets, purpose `dns.dnssec`; the role purpose of node sync is `dnssec`); WP6.3 adds `signed_revision`, `expires` and `rollover_job` | the signer `dns.signer` and the rollover job (WP6.3) | no (controllers only) |
| `dns.transfer_state` | `ZoneId` | `TransferStamp` (`zone`, `serial`, `refreshed`): the last successful refresh of a secondary zone, read tolerantly (an unknown field is ignored) | the transfer service `dns.transfer` with each transfer and each copy found current; the zone's delete removes it | no (controllers only) |
| `dns.journal_bytes` | (`ZoneId`, `ScopeName`) | `u64`: the bytes of the scope's journal entries as stored | the zone service with every journal write; a reset of the journal removes it | no (controllers only) |

Keys of owner names sort by labels from the root down with the octet 0x01 between labels, so a name and everything below it are one key range (`DnsName::subtree_prefix`).

## 2. Model

`tenko_core::dns`, with serde and `ToSchema`:

| Type | What |
|---|---|
| `DnsName` | Canonical lowercase name without the trailing dot, `.` for the root; labels of `a-z`, `0-9`, `-`, `_`, `/` (RFC 2317) and a leftmost `*` |
| `ScopeName`, `Rtype` | A zone scope (`default` always exists); a record type, printed as its mnemonic or `TYPEnnn` |
| `Rdata`, `RecordData` | The stored uncompressed wire form of a record's data; its typed view of A, AAAA, CNAME, DNAME, MX, NS, PTR, SOA, SRV, TXT, CAA, DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, TLSA, SVCB, HTTPS and RFC 3597 data for every other type |
| `RrSet`, `RrSetKey` | The records of one owner and type in one scope, with `origin` (`manual`, `ipam`, `dynamic`, `dhcp`, `ad`, and `transfer` for what zone transfers write, read-only to every other writer, WP6.1; WP6.3 adds `dnssec`, the rows of the signer, which no other writer changes) and the TSIG key of a dynamic update |
| `Zone` | Name, `ZoneKind` (primary, secondary, stub, forward, rpz), tenant, scopes, `SerialPolicy`, `SoaDefaults`, `TransferPolicy`, `UpdatePolicy`, `DnssecPolicy`, `SecondarySource`, `reverse_of`, `catalog` (RFC 9432, WP6.1: on a secondary zone its members become secondary zones; on a primary zone Tenko writes the members, the primary zones of its tenant with `transfer.allow`; one primary catalog zone per tenant) |
| `View`, `MatchRule`, `ScopeWeight` | Views with the six tests of DNS-20 and the weighted scopes per zone |
| `ForwardRule`, `Upstream` | Forwarding by longest suffix, plain, DoT or DoH |
| `Acl`, `AclEntry` | Access lists of prefixes, keys and `any`, first match decides |
| `KeyMeta`, `DnssecKeyMeta`, `SignState` | TSIG key metadata; DNSSEC keys and the signing state (WP6.3: `signed_revision`, the store revision whose changes the signed data includes; `expires`, the earliest signature expiry; `rollover_job`, the rollover that runs) |
| `DnssecPolicy` | A zone's signing: `mode` (off, online, imported), `algorithm` (13 default, 15), `denial` (NSEC, NSEC3 with iterations and salt), `signature_validity_days`, `resign_before_days`; WP6.3 adds `csk` (one combined key) and `zsk_rollover_days` (the schedule). See `docs/dnssec.md` |
| `BlockList`, `ListVersion` | Block lists and their compiled versions |
| `JournalEntry` | One serial step of a zone scope, for IXFR |

The rules (`RrSet::check`, `check_node`, `check_apex`, `Zone::validate` and the `validate` of views, rules and lists): the owner is in the zone; no meta type; TTL at most 2^31 - 1; 1 to 4,096 records without duplicates, each valid for its type; one record in a CNAME, DNAME or SOA set; SOA at the apex only, CNAME never there, DS never at the apex; a wildcard owns no NS, SOA or DS; a CNAME stands alone beside RRSIG and NSEC; beside a delegation only DS, RRSIG, NSEC and glue addresses; the apex holds SOA and NS. TXT strings over 255 octets are split on input at character boundaries (DNS-24).

## 3. API routes and scopes

Under `/api/v1`, tag `dns`, registered only while the DNS module runs (OPS-25; otherwise 404 `sys.route_not_found`). Until its package builds it, every operation checks the caller's scope and answers 501 `sys.not_implemented`. Request and answer types are declared in the OpenAPI document.

| Scope | Grants | Held by |
|---|---|---|
| `dns.read` | Read on zones, records, views, forwarders, access lists, block lists | viewer, operator, admin |
| `dns.write` | Create, update, delete and execute on the same kinds | operator, admin |
| `dns.keys` | Every action on TSIG and DNSSEC keys (changes need an interactive session) | admin |

The object kinds of authorization and audit are `zone` (records authorize as their zone), `dns_view`, `dns_forwarder`, `dns_acl`, `dns_key`, `dns_list`; they are global-only for grants in Phase 2.

| Operation | Operation id | Scope | Purpose |
|---|---|---|---|
| `GET /api/v1/dns/zones` | `list_dns_zones` | `dns.read` | List DNS zones |
| `POST /api/v1/dns/zones` | `create_dns_zone` | `dns.write` | Create a DNS zone |
| `GET /api/v1/dns/zones/{id}` | `get_dns_zone` | `dns.read` | Get a DNS zone |
| `PATCH /api/v1/dns/zones/{id}` | `update_dns_zone` | `dns.write` | Change a DNS zone |
| `DELETE /api/v1/dns/zones/{id}` | `delete_dns_zone` | `dns.write` | Delete a DNS zone and its records |
| `PUT /api/v1/dns/zones/{id}/scopes/{scope}/publish` | `set_dns_scope_publish` | `dns.write` | Set which IPAM names a zone scope receives (`docs/dns.md` section 11) |
| `DELETE /api/v1/dns/zones/{id}/scopes/{scope}/publish` | `clear_dns_scope_publish` | `dns.write` | Clear the IPAM names a zone scope receives |
| `GET /api/v1/dns/zones/{id}/records` | `list_dns_records` | `dns.read` | List the RRsets of a zone |
| `POST /api/v1/dns/zones/{id}/records/batch` | `change_dns_records` | `dns.write` | Change RRsets of a zone in one batch |
| `POST /api/v1/dns/zones/{id}/records/import` | `import_dns_zone_file` | `dns.write` | Import a zone file into a zone |
| `GET /api/v1/dns/zones/{id}/records/export` | `export_dns_zone_file` | `dns.read` | Export a zone as a zone file |
| `GET /api/v1/dns/zones/{id}/dnssec` | `get_dns_zone_dnssec` | `dns.read` | Get the signing state and keys of a zone: `DnssecStatus` with the keys, the DS records, the serial last signed, the expiry, `next_resign`, `rollover_job` and `findings` (WP6.3) |
| `POST /api/v1/dns/zones/{id}/dnssec/rollover` | `start_dns_key_rollover` | `dns.keys` | Start a DNSSEC key rollover: 202 with the job `dns.dnssec.rollover`; 409 `dns.dnssec.not_online`, `dns.dnssec.rollover_running` (WP6.3) |
| `GET /api/v1/dns/zones/{id}/transfer` | `get_dns_zone_transfer` | `dns.read` | Get the transfer state of a zone |
| `POST /api/v1/dns/zones/{id}/transfer` | `trigger_dns_zone_transfer` | `dns.write` | Transfer a secondary zone now |
| `POST /api/v1/dns/zones/{id}/compare` | `compare_dns_zone` | `dns.write`, `migrate.read` | Compare a takeover zone with its domain controllers |
| `GET /api/v1/dns/views` | `list_dns_views` | `dns.read` | List DNS views |
| `POST /api/v1/dns/views` | `create_dns_view` | `dns.write` | Create a DNS view |
| `GET /api/v1/dns/views/{id}` | `get_dns_view` | `dns.read` | Get a DNS view |
| `PATCH /api/v1/dns/views/{id}` | `update_dns_view` | `dns.write` | Change a DNS view |
| `DELETE /api/v1/dns/views/{id}` | `delete_dns_view` | `dns.write` | Delete a DNS view |
| `GET /api/v1/dns/forwarders` | `list_dns_forwarders` | `dns.read` | List forwarding rules |
| `POST /api/v1/dns/forwarders` | `create_dns_forwarder` | `dns.write` | Create a forwarding rule |
| `GET /api/v1/dns/forwarders/{id}` | `get_dns_forwarder` | `dns.read` | Get a forwarding rule |
| `PATCH /api/v1/dns/forwarders/{id}` | `update_dns_forwarder` | `dns.write` | Change a forwarding rule |
| `DELETE /api/v1/dns/forwarders/{id}` | `delete_dns_forwarder` | `dns.write` | Delete a forwarding rule |
| `GET /api/v1/dns/acls` | `list_dns_acls` | `dns.read` | List DNS access lists |
| `POST /api/v1/dns/acls` | `create_dns_acl` | `dns.write` | Create a DNS access list |
| `GET /api/v1/dns/acls/{id}` | `get_dns_acl` | `dns.read` | Get a DNS access list |
| `PATCH /api/v1/dns/acls/{id}` | `update_dns_acl` | `dns.write` | Change a DNS access list |
| `DELETE /api/v1/dns/acls/{id}` | `delete_dns_acl` | `dns.write` | Delete a DNS access list |
| `GET /api/v1/dns/keys` | `list_dns_keys` | `dns.keys` | List TSIG keys |
| `POST /api/v1/dns/keys` | `create_dns_key` | `dns.keys` | Generate or import a TSIG key |
| `GET /api/v1/dns/keys/{key}` | `get_dns_key` | `dns.keys` | Get a TSIG key |
| `DELETE /api/v1/dns/keys/{key}` | `delete_dns_key` | `dns.keys` | Delete a TSIG key |
| `GET /api/v1/dns/lists` | `list_dns_lists` | `dns.read` | List block lists |
| `POST /api/v1/dns/lists` | `create_dns_list` | `dns.write` | Create a block list |
| `GET /api/v1/dns/lists/{id}` | `get_dns_list` | `dns.read` | Get a block list |
| `PATCH /api/v1/dns/lists/{id}` | `update_dns_list` | `dns.write` | Change a block list |
| `DELETE /api/v1/dns/lists/{id}` | `delete_dns_list` | `dns.write` | Delete a block list |
| `POST /api/v1/dns/lists/{id}/fetch` | `fetch_dns_list` | `dns.write` | Fetch and compile a block list now |
| `PUT /api/v1/dns/lists/{id}/file` | `upload_dns_list` | `dns.write` | Upload the file of a block list (`text/plain`, at most `[dns.lists] max_upload` MiB) |
| `GET /api/v1/nodes/{id}/dns` | `get_node_dns_status` | `dns.read` | Get the DNS role of a node |
| `POST /api/v1/nodes/{id}/dns/cache/flush` | `flush_node_dns_cache` | `dns.write` | Flush a node's DNS cache |
| `GET /api/v1/nodes/{id}/dns/cache` | `list_node_dns_cache` | `dns.read` | List what a node's DNS cache holds (a page in canonical name order, audited as `dns.cache.read`) |
| `GET /api/v1/nodes/{id}/dns/log` | `read_node_dns_log` | `dns.read` | Read a node's DNS query log |
| `GET /api/v1/dns/blocking/stats` | `get_dns_blocking_stats` | `dns.read` | The figures of the blocking view from the query log of the node that answers (audited as `dns.blocking.stats`) |
| `POST /api/v1/dns/blocking/pause` | `pause_dns_blocking` | `dns.write` | Pause the block lists for some minutes or until resumed |
| `DELETE /api/v1/dns/blocking/pause` | `resume_dns_blocking` | `dns.write` | End the pause of the block lists |
| `POST /api/v1/dns/blocking/allow` | `allow_dns_name` | `dns.write` | Add a name to an uploaded allow list and compile its next version |

The node routes sit beside the node's other routes, as the scan configuration of the Discovery module does, and also need the action on the node.

## 4. Event topic

`dns` (`GET /events?topics=dns`): events of every `dns.*` table, references only; a change of `dns.zones` names the zone. The `kind` values of the events the DNS services publish are `dns.zone.changed`, `dns.zone.serial`, `dns.transfer` and `dns.signing` (`tenko_core::dns::events`). A principal reads the topic with `dns.read`.

## 5. Error codes

`tenko_core::dns::codes`, stable once merged:

| Code | Status | When |
|---|---|---|
| `dns.zone.not_found` | 404 | No such zone |
| `dns.zone.exists` | 409 | A zone of this name exists |
| `dns.zone.invalid` | 400 | The zone settings break a rule (`field`, `reason`) |
| `dns.record.invalid` | 400 | A record or RRset breaks a rule of its type (`name`, `type`, `reason`) |
| `dns.record.conflict` | 409 | RRsets of one owner conflict (`name`, `type`, `reason`) |
| `dns.record.origin` | 409 | The writer may not replace an RRset of another origin |
| `dns.record.changed` | 409 | An RRset does not stand at the revision that its change expects, or the job engine answers a batch that expects one with an earlier job of its idempotency key (`scope`, `name`, `type`); nothing of the batch is written |
| `dns.zonefile.invalid` | 422 | A zone file does not parse (`line`, `reason`) |
| `dns.view.not_found`, `dns.view.invalid` | 404, 400 | Views |
| `dns.view.in_use` | 409 | A view named by a forwarding rule, or a zone or zone scope named by a view (`id`, `by`; WP6.4) |
| `dns.forwarder.not_found`, `dns.forwarder.invalid` | 404, 400 | Forwarding rules |
| `dns.acl.not_found`, `dns.acl.in_use` | 404, 409 | Access lists |
| `dns.acl.run_list`, `dns.zone.run_list` | 409 | An entry added to a takeover run's list while it lets the run's zones transfer without TSIG (`zones`); a zone write that would attach that list or turn `require_tsig` off beside it, which only the run's flip does (`list`) |
| `dns.key.not_found`, `dns.key.exists` | 404, 409 | TSIG keys |
| `dns.list.not_found`, `dns.list.invalid` | 404, 400 | Block lists |
| `dns.update.refused` | 403 | A dynamic update was refused (key, ACL, prerequisite). WP6.2: carried by the audit record `dns.update.refuse` of a refusal by the policy, the TSIG key, an origin rule or ownership, or of a wildcard, NS, DNAME, DS or locator name that the signer may not write, or of a DHCP server's update at a wildcard (dns.md section 13.2); on the wire the client gets REFUSED with the reason in the extended error (a failed prerequisite answers its own RCODE and is not audited) |
| `dns.update.service_name` | 403 | A dynamic update would change a protected name (a built-in service name such as `wpad`, or a label of the zone's `protected_labels`; dns.md section 13.2) that has no owner, in any zone, and its signer is not privileged (dns.md section 13.11): the code of the audit record `dns.update.refuse`; on the wire REFUSED with the reason in the extended error |
| `dns.update.record_type` | 403 | A dynamic update would add a record of a type that is not on the list of dns.md section 13.2, or of more octets than an ordinary message of a transfer holds, to a zone that has Kerberos settings and that a client may transfer without a TSIG key, or to any zone with Kerberos settings one that may not fit in a message of a signed transfer, and its signer is not privileged: the code of the audit record `dns.update.refuse`; on the wire REFUSED with the reason, which names the type and the size, in the extended error |
| `dns.transfer.refused` | 403 | A zone transfer was refused (ACL, key); also the last error of a primary that refused a transfer in |
| `dns.node.not_dns` | 409 | The node does not run the `dns` role |
| `dns.module.disabled` | 409 | The DNS module is switched off (for the role and the services; the routes answer 404) |
| `dns.zone.secondary` | 409 | The records come from zone transfers and are read-only: a secondary zone, the members of a primary catalog zone (WP6.1) |
| `dns.transfer.failed` | — | A transfer in failed (no answer, a malformed or incomplete answer, the store refused it); the last error of a primary in the transfer state |
| `dns.transfer.tsig` | — | The answer of a primary failed TSIG verification, or its key cannot be read; the last error of a primary in the transfer state |
| `dns.dnssec.not_online` | 409 | The zone is not signed online, so its keys cannot roll (`zone`, `mode`) (WP6.3) |
| `dns.dnssec.rollover_running` | 409 | A key rollover of the zone runs (`zone`, `job`) (WP6.3) |
| `dns.dnssec.signing_failed` | 500 | A key is missing from the vault or does not load; the signer's error (`zone`, `reason`) (WP6.3) |
| `dns.default_zone.invalid` | 409 | The default zone of a tenant (`dns.default_zone`) is missing, not primary, a reverse zone or another tenant's (`zone`, `reason`) ([dns.md](dns.md) section 7) |
| `dns.blocking.log_off` | 409 | The node's query log is off, so the blocking view has nothing to count (`node`) |

## 6. Audit actions

`tenko_core::dns::audit`, one record in the batch of each change:

| Action | What |
|---|---|
| `dns.zone.create`, `dns.zone.update`, `dns.zone.delete`, `dns.zone.export` | Zones; a zone file export (MIG-15) |
| `dns.record.change`, `dns.record.import`, `dns.record.actuate` | RRsets changed by the API or UI, imported from a zone file, changed by the actuator of IPAM |
| `dns.key.create`, `dns.key.delete`, `dns.key.rollover` | TSIG keys; DNSSEC rollovers |
| `dns.update.apply`, `dns.update.refuse` | Dynamic updates (RFC 2136): an update that changed the zone, in the commit of the change (the client, the key, the zone, the counts of prerequisites and updates, the records added and removed, the RRsets changed, the serial; never the data); a refusal (the client, the key, the zone, the code `dns.update.refused`, the reason; a client's first in the hour, the rest summarized, as `docs/dns.md` section 10.10 says) (WP6.2) |
| `dns.view.create`, `dns.view.update`, `dns.view.delete` | Views |
| `dns.forwarder.create`, `dns.forwarder.update`, `dns.forwarder.delete` | Forwarding rules |
| `dns.acl.create`, `dns.acl.update`, `dns.acl.delete` | Access lists |
| `dns.list.create`, `dns.list.update`, `dns.list.delete`, `dns.list.compile`, `dns.list.fetch`, `dns.list.upload` | Block lists, their compiled versions, a fetch started by hand and an uploaded file |
| `dns.transfer.trigger`, `dns.cache.flush` | A transfer started by hand; a node's cache flushed |
| `dns.cache.read` | A page of a node's cache read (the names clients asked, personal data like the query log) |
| `dns.log.read`, `dns.log.stop`, `dns.log.start` | A page of a node's query log read (personal data); the log stopped or started again (the kill switch) |
| `dns.blocking.stats`, `dns.blocking.pause`, `dns.blocking.resume`, `dns.blocking.allow` | The figures of the blocking view read (personal data like the log); the block lists paused (with the minutes) or resumed; a name added to an allow list from the blocking view (the name and the list) |
| `dns.zone.transfer_out`, `dns.zone.transfer_in` | A zone transferred out to a client (the client, the key, the kind, the serials; a client's first refusal in the hour, the rest summarized each minute); a transfer in written, a catalog zone's members written, an expired copy removed (WP6.1) |
| `dns.dnssec.enable`, `dns.dnssec.disable`, `dns.dnssec.key_create`, `dns.dnssec.key_state`, `dns.dnssec.rollover` | The signer started to sign a zone or removed its rows; a DNSSEC key generated; a key's state changed; a step of a rollover (WP6.3). The request of a rollover is `dns.key.rollover` |

The system component of the DNS services' own writes is `dns`.

## 7. Metric families

`tenko_dns::metrics` (counters get `_total` from the encoder, docs/observability.md):

| Family | Type | Labels |
|---|---|---|
| `tenko_dns_queries` | counter | `proto`, `view`, `rcode` |
| `tenko_dns_query_duration_seconds` | histogram (50 µs to 2 s) | `proto` |
| `tenko_dns_cache_hits_total`, `tenko_dns_cache_misses_total` | counter | `view` |
| `tenko_dns_cache_stale_total` | counter | |
| `tenko_dns_cache_entries` | gauge | |
| `tenko_dns_upstream_queries_total` | counter | `rule`, `upstream`, `transport`, `outcome` |
| `tenko_dns_upstream_rtt_seconds` | histogram | `rule`, `upstream` |
| `tenko_dns_upstream_health` | gauge (computed at the scrape: 1 up, 0.5 failing, 0 in back-off) | `rule`, `upstream` |
| `tenko_dns_rrl_dropped` | counter | `kind` |
| `tenko_dns_rrl_slipped` | counter | |
| `tenko_dns_client_limited` | counter | |
| `tenko_dns_blocked` | counter | `list` |
| `tenko_dns_zone_serial` | gauge | `zone` |
| `tenko_dns_signing_runs` | counter | `outcome` |
| `tenko_dns_signing_duration_seconds` | histogram (1 ms to 5 min) | |
| `tenko_dns_log_dropped` | counter | |
| `tenko_dns_xfr` | counter | `kind` (`axfr_out`, `ixfr_out`, `axfr_in`, `ixfr_in`, `notify_out`, `notify_in`), `outcome` (`ok`, `current`, `refused`, `failed`) |
| `tenko_dns_xfr_bytes` | counter | `direction` (`out`, `in`) |
| `tenko_dns_updates` | counter | `outcome` (`ok`, `prerequisite`, `refused`, `notauth`, `formerr`, `failed`), `auth` (`none`, `tsig`, `gss`: how the update was signed; WP13.2) (WP6.2; registered by the role, `tenko_dns::update::register_metrics`) |
| `tenko_dns_update_duration_seconds` | histogram (1 ms to 5 s) | (WP6.2: from the arrival of an update to its answer) |

## 8. Node sync

Declared for Phase 5 and consumed by no node in Phase 2 (plan section 2.10): `Subset::new(node, &[Role::Dns]).role_tables()` lists every `dns.*` table except `dns.sign_state`, `dns.transfer_state` and `dns.journal_bytes`, and `purpose_allowed("tsig" | "dnssec", &[Role::Dns])` holds (`tenko_cluster::node_sync`). The configuration stream of `Config.Watch` does not carry the role tables yet. The node commands `dns.cache.flush`, `dns.log.read`, `dns.stats` and the report `dns.status` are WP4.3's, behind the node-command interface, and `dns.cache.list` (a page of the cache, `tenko_dns::status::CacheListArgs`) sits beside `dns.cache.flush`; `Dns.Update` is Phase 5.

## 9. Engine contracts

`tenko_dns`:

| Trait | Contract | Reference implementation |
|---|---|---|
| `Codec` | Parse the header, the question, OPT (cookie) and TSIG (positions for the MAC) into a `Request`; build an `AnswerBuf` with EDNS, the extended RCODE, cookies, extended errors and the truncation rules; allocation-free | `DomainCodec` on `domain` 0.12.3; a `hickory-proto` codec in the differential test |
| `ZoneFeed` | An image (`DnsData`) at a revision, then deltas in revision order or a reset; never a store handle | `MemFeed` |
| `Index` | Lookup by lowercase wire name and type: answer, CNAME, DNAME, delegation with DS, NODATA, NXDOMAIN with the closest encloser and the SOA, wildcard synthesis, scopes per view, glue, NSEC covering, CNAME chains followed inside the index (`resolve`, at most 8) | `MemIndex` |
| `Resolver` | The one lookup path of every transport; answers or hands the query to the forwarder | (WP4.1, WP4.3, WP5.1) |
| `Upstream` | One exchange with one upstream, plain, DoT or DoH | (WP4.3, WP5.1) |
| `PolicyEngine` | RPZ and block list verdicts with the extended error | `NoPolicy` |
| `RateLimiter` | RRL and per-client limits | `Unlimited` |
| `QueryLogSink` | The non-blocking query log, counting drops | `NullLog` |
| `UpdateSink` (WP6.2) | Takes an UPDATE (opcode 5) off the query path: the responder answers it `Reply::Forward`, `Responder::forward` hands it over with the transport's reply path (`server::Hooks::updates`); `submit` must not block. The path verifies TSIG, checks the policy (`tenko_dns::update::policy`, the zone's `UpdatePolicy` under the profile in force, TGL-09), tests the prerequisites against the `Index`, and commits the updates of one zone as one change set through the zone service with `Origin::Dynamic` and the key's name (`RrSet::key`); NOERROR only once the index holds the commit (2 s, then SERVFAIL "Not Ready"), SERVFAIL when the store refuses. On the single node the change set is a function call; `Dns.Update` of a remote node is Phase 5 | `tenko_dns::update::UpdatePath` |

The tests that hold the contracts: `crates/tenko-dns/tests/alloc.rs` (no allocation in parse, build and lookup, after proving the counter sees one), `tests/differential.rs` (the same requests and octets from both codecs over 18 answers), `tests/index.rs` (the reference index and feed), `crates/tenko-core/tests/dns_model.rs` (properties of the model) and the fuzz target `dns_codec`; for the update path `tests/update.rs` and the fuzz target `dns_tsig`.

## 10. Data format

The format of the data directory is 3 from WP4.0 on (an empty migration, docs/upgrades.md section 4): a format 2 binary cannot decode the `dns` namespace, the DNS object kinds or the system component `dns`. The tables later Phase 2 packages add in the namespace need no format of their own.

## 11. The recursive resolver (WP10.0)

The contracts of Slice 10 ([dns-recursion-plan.md](plans/dns-recursion-plan.md) section 3, [ADR 0021](adr/0021-recursive-resolution-and-validation.md)). Built at 501 or as references by WP10.0; the packages WP10.1 to WP10.5 build on them.

**Model** (`tenko_core::dns::recursion`, re-exported from `tenko_core::dns`): `TrustAnchor { zone, keys: [AnchorKey], last_query, next_query }` with `AnchorKey { key_tag, algorithm, digest_type, data: Ds | Dnskey (wire form), state: AnchorState, source: Shipped { release } | Operator | Rfc5011, added_at, state_since, last_seen }` and `AnchorState = Start | AddPend | Valid | Missing | Revoked | Removed` (Valid and Missing are trusted); `NegativeTrustAnchor { id: NtaId, zone, expires_at, reason, created_by, created_at }` (not the root, a reason of 1 to 500 characters, at most seven days; `expiry_for` refuses a missing expiry under Hardened); `ResolutionMode = Recurse | Forward | Refuse` on `View.resolution` (absent: the profile's default); `RuleMode = Forward | Recurse` and `validate: bool` (true) on `ForwardRule` (a recurse rule names no upstream, no transport other than plain, no TLS name and always validates); `SecurityState = Secure | Insecure | Bogus | Indeterminate | Unvalidated` with `render(ClientFlags, ede) -> Rendering` (SERVFAIL for bogus unless CD, AD for secure with AD or DO, the DNSSEC records for DO only, the extended error); `ExtendedError` with the codes of RFC 8914 the resolver answers with as constants (1, 2, 3, 5 to 13, 15, 17, 18, 20 to 23, 27). Tests: `crates/tenko-core/tests/dns_recursion_model.rs` (unit and property tests).

**Tables** (no format bump, additive): `dns.trust_anchors` (key: the zone, `DnsName`; value `TrustAnchor`), `dns.ntas` (key `NtaId`; value `NegativeTrustAnchor`), `dns.ntas.by_zone` (key (`DnsName`, `NtaId`); value `()`), all three in `tables::NODE_TABLES`, so in the `dns` role's `Subset::role_tables`. `dns.views` and `dns.forwarders` rows gain their fields with defaults; Phase 2 rows decode unchanged.

**Routes** (`crates/tenko-api/src/routes/dns/recursion.rs`; the node routes built by WP10.1, the trust anchors and the negative trust anchors by WP10.2):

| Endpoint | Check | Body and answer |
|---|---|---|
| `GET /dns/trust-anchors`, `GET /dns/trust-anchors/{zone}` | Read on `zone` (`dns.read`) | `Page<TrustAnchorItem>`, `TrustAnchorItem` |
| `POST /dns/trust-anchors` | Create on `dns_key` (`dns.keys`, interactive) | `TrustAnchorAdd { zone, ds, dnskey, replace_root }`, 201 `TrustAnchorItem` |
| `DELETE /dns/trust-anchors/{zone}` | Delete on `dns_key` (`dns.keys`, interactive) | 204 |
| `POST /dns/trust-anchors/{zone}/refresh` | Execute on `dns_key` (`dns.keys`) | 202 `DnsCommandAccepted` |
| `GET /dns/ntas` | Read on `zone` (`dns.read`) | `Page<NtaItem>` |
| `POST /dns/ntas`, `DELETE /dns/ntas/{id}` | Create, Delete on `dns_key` (`dns.keys`, interactive) | `NtaCreate { zone, expires_at, reason }`, 201 `NtaItem`; 204 |
| `GET /nodes/{id}/dns/recursion` | Read on the node and `zone` | `RecursionStatus` |
| `POST /nodes/{id}/dns/recursion/prime` | Update on the node, Execute on `zone` | 202 `DnsCommandAccepted` |
| `GET /nodes/{id}/dns/infra` | Read on the node and `zone` | `InfraParams { suffix, limit, cursor }`, `Page<InfraCutItem>` |
| `POST /nodes/{id}/dns/infra/flush` | Update on the node, Execute on `zone` | `InfraFlushParams { suffix }`, `InfraFlushed { entries }` |

A path spells the root `root` (a URL turns the segment `.` into a dot segment); a zone named `root` is written `root.`. `ForwarderCreate` and `ForwarderPatch` gain `mode` and `validate` (`upstreams` defaults to none), `ViewCreate` and `ViewPatch` gain `resolution` (and `default_resolution` on the patch); `validate: false` is written (WP10.2); `mode: recurse` and a view's `resolution` are written (WP10.4), and `ViewItem` carries `profile_resolution`, the profile's default a view without one follows. `DnsCacheEntry` of `GET /nodes/{id}/dns/cache` loses `dnssec_ok` and `checking_disabled` and gains `state`, `ede` and `signature_expiry`.

**Error codes**: `dns.trust_anchor.not_found` (404, `zone`), `dns.trust_anchor.invalid` (400, `field`, `reason`), `dns.trust_anchor.root_protected` (409, `zone`: removing or replacing the root's anchor outside Lab), `dns.nta.not_found` (404, `id`), `dns.nta.invalid` (400, `field`, `reason`: the root, no expiry under Hardened, over seven days, no reason), `dns.recursion.disabled` (409, `node`); `dns.forwarder.invalid` gains the reasons of a recurse rule.

**Audit actions**: `dns.trust_anchor.add`, `dns.trust_anchor.remove`, `dns.trust_anchor.state` (by the trust anchor service, component `dns`), `dns.trust_anchor.refresh`, `dns.nta.create`, `dns.nta.delete`, `dns.nta.expire` (by the leader service), `dns.recursion.prime`, `dns.infra.flush`, `dns.recursion.unwanted_flush`.

**Health findings** (`tenko_core::dns::findings`, in `GET /system/status`): `dns.recursion.priming_failed`, `dns.validation.clock`, `dns.trust_anchor.stale`, `dns.trust_anchor.pending` (informational), `dns.nta.active` (one per negative trust anchor), `dns.forwarder.strips_dnssec`.

**Events** on the topic `dns`: `dns.trust_anchor` (a key's state, an anchor added or removed) and `dns.nta` (created, deleted, expired); the topic maps the `dns.` namespace, so no SSE change is needed.

**Metric families** (`tenko_dns::metrics::RECURSION_ALL`; registered by the role when recursion is on, `register_recursion`; the trust anchor gauge by the controller, `register_trust_anchors`):

| Family | Kind | Labels |
|---|---|---|
| `tenko_dns_recursion` | counter | `outcome` (`answered`, `servfail`, `budget`, `timeout`, `local`) |
| `tenko_dns_recursion_duration_seconds` | histogram (50 µs to 2 s) | |
| `tenko_dns_recursion_subqueries` | histogram (1 to 32, no unit) | |
| `tenko_dns_authority_queries` | counter | `transport` (`udp`, `tcp`), `outcome` (`ok`, `referral`, `lame`, `timeout`, `unreachable`, `malformed`, `tc`, `badcookie`, `no_cookie`) |
| `tenko_dns_authority_rtt_seconds` | histogram (50 µs to 2 s) | |
| `tenko_dns_validation` | counter | `state`, `reason` (the values: [observability.md](observability.md)) |
| `tenko_dns_validation_verifications` | counter | |
| `tenko_dns_infra_entries` | gauge, set before a scrape | `kind` (`zone`, `server`) |
| `tenko_dns_denial` | counter | `kind` (`nxdomain`, `nodata`, `wildcard`, `nxdomain_cut`) |
| `tenko_dns_failure_cache_hits` | counter | |
| `tenko_dns_recursion_unwanted` | counter | |
| `tenko_dns_priming` | counter | `outcome` (`ok`, `failed`) |
| `tenko_dns_trust_anchor_keys` | gauge, set at the scrape | `zone`, `state` |

**Node commands** (local on the one node, as `dns.stats` is; Phase 5 sends them over the cluster channel): `dns.recursion.status`, `dns.recursion.prime`, `dns.infra.list`, `dns.infra.flush`.

**Engine contracts** (`tenko_dns::recursion`): `Authority` (one exchange with one authority: 0x20, cookies, a fresh port, EDNS 1,232 with DO, TCP on TC, on a cookie refused twice and on a missing cookie, one retry without EDNS on FORMERR, one with the new cookie on BADCOOKIE) with the oracle `MemAuthority` scripted from zone data (referrals with NS, DS and glue, AA answers, CNAME, wildcards, NODATA and NXDOMAIN with the SOA and NSEC, and the quirks silent, FORMERR to EDNS, broken 0x20, TC on UDP, REFUSED, SERVFAIL, a server cookie; every query logged); `InfraCache` (zone cuts with their DS state and validated key set, name servers with the origin of each address, server capabilities, lameness (at most 16 zones per address), cookies, unwanted counts), implemented by `tenko_dns::infra::Infra`; `Validator` (an answer and a `ChainContext` in, a `Validation` out; `KeyFetch` for the sub-queries; `ValidationCaps` of the KeyTrap class) with `Unvalidating`; `TrustAnchors` and `AnchorResolver` with `MemAnchors` (the shipped root anchor, negative trust anchors, scripted DNSKEY sets); `DenialCache` (scoped by `DenialScope`: the view and the rule or stub zone that routes the name) with `NoDenial`; `FailureCache` (5 s doubling to the bound), implemented by `tenko_dns::cache::Failures`; `WorkBudget` (32 queries, 8 restarts, depth 6, 3 attempts, 10 s, fetch policy 3, 2, 1, 0), `RecursionSettings`, `LOCAL_ZONES`. `tenko_dns::forward` gains the route of a `recurse` rule and `tenko_dns::pool::PoolKey::Delegation(CutId)`. The answer cache's key is view, type, class and name; its entry holds the state, the RRSIG positions, the extended error and the signature expiry (`cache::Verdict`, `Cache::insert_with`); `tests/alloc.rs` binds the secure, the plain and the bogus hit. The shipped anchors and hints are `tenko_dns::recursion::shipped` (generated by `scripts/root-anchors.mjs` from `crates/tenko-dns/anchors/`, checked by `tests/root_anchors.rs`; `tenko --version` names them).

**Configuration** `[dns.recursion]` (`crates/tenko/src/config.rs`, `deploy/tenko.example.toml`): `enabled`, `hints`, `outbound`, `timeout_ms`, `budget_queries`, `budget_restarts`, `budget_depth`, `budget_ms`, `infra_entries`, `infra_ttl_secs`, `qname_minimization`, `aggressive_nsec`, `denial_entries`, `failure_cache_max_secs`, `trust_anchor_signaling`, `key_sentinel`, `fresh_port_per_query`, `unwanted_flush`, `local_zones_except`, `rfc5011_hold_down_secs` (Lab only); read and validated, consumed from WP10.1 on.

**CLI** (`crates/tenko/src/client/dns_recursion.rs`): `tenko dns trust-anchor list|add|remove|refresh`, `tenko dns nta list|add|remove`, `tenko dns recursion status|prime|infra|flush-infra`, `tenko dns forwarder create --recurse`, `tenko dns view create|update --resolution`.

## 12. Kerberos and directory identity (WP13.0)

The contracts of Slice 13 ([identity-plan.md](plans/identity-plan.md) section 4, [ADR 0026](adr/0026-kerberos-and-directory-identity.md)). Declared at 501 or as types by WP13.0; the packages WP13.1 to WP13.8 build on them. The new crates of section 4.2 (`tenko-krb`, `tenko-directory`) are made by the lead after the spike; every type of section 4.1 lives in `tenko-core` or `tenko-auth`, where the plan puts it.

**Model** (`tenko_core::dns::identity`, re-exported from `tenko_core::dns`): `Realm` (the canonical upper-case form, 1 to 253 ASCII characters without whitespace, `@`, `/` or `\`; `domain()` is the lower-case form of the MS-KILE salt and the KDC lookup); `PrincipalName` (`component/component@REALM` in the string form of RFC 1964 section 2.1.1 with its escapes, at most 8 components and 1,024 characters, the realm always present; `is_computer`, `host_label` for the `ms-self` claim rule, `principal_matches(pattern, principal)` with `*` for the entries' patterns); `Sid` (the string form `S-1-<authority>-<sub-authorities>` with a 48-bit authority and at most 15 sub-authorities, the packet form of [MS-DTYP] 2.4.2.2 for the PAC; `rid`, `parent`, `is_domain_sid`; the RIDs 512, 516 and 519 as constants); `KerberosUpdate { realms, ownership: windows | none, owner_hold_days (14, at most 3,650), privileged: [Sid], update_proxy: Option<Sid> }` on `UpdatePolicy.kerberos` (validated with the zone, primary zones only; `UpdatePolicy::windows_mode` gives `none`, `nonsecure_and_secure`, `secure_only` or `tsig`); `AclEntry::Kerberos { realm, principal: Option<pattern>, from: Option<prefix>, deny }` with `Acl::allows_principal(client, principal)` (a Kerberos entry matches a GSS-TSIG request only; `Acl::allows` passes it by; the pattern is 1 to 256 characters without `@`, whitespace or control characters, checked by `AclEntry::validate` when a list is written); `RrSet.principal: Option<PrincipalName>` (a cold field with a serde default, left out when absent: a 0.0.11 row decodes and writes back byte for byte, `crates/tenko-core/tests/fixtures/rrset-0.0.11.cbor.hex`); `NameOwner { sid: Option<Sid>, principal, since, hold_until }` with `NameOwnerKey { zone, scope, name }` (`is_owner` by SID when both have one, by principal otherwise; `hold_passed`); `KrbAccount { realm, name, spns, kdcs, owned, rotation_days (30, 0 off, at most 365), versions: [KeyVersionMeta { kvno, etypes: [aes128-cts-hmac-sha1 | aes256-cts-hmac-sha1], state: current | previous | pending, created }], last_rotation, last_check }` (metadata only; `computer_salt`, `principal`, `current`, `holds_kvno`); the secret purpose `KRB_PURPOSE` (`krb`). The aging timestamp is not added (DNS-29's package). Tests: `crates/tenko-core/tests/dns_identity_model.rs` (unit and property tests) and the module's own.

**Model** (`tenko_auth::directory`): `UserSource { local | external { provider, subject } }` on `UserRecord.source` (absent in 0.0.11 records: local); `SessionSource { local | oidc { provider } | ldap { provider } | negotiate { provider } }` on `SessionRecord.source` and `SessionRecord.directory_checked_at`; `ProviderId`, `ProviderState { draft | verified | disabled }`, `DirectoryProvider { oidc: OidcSettings | ldap: LdapSettings | negotiate: NegotiateSettings }` (tagged `kind`) in `ProviderRecord { id, name, provider, state, created_at, updated_at, last_success, last_error }`; `OidcSettings { issuer, client_id, client_secret: SecretRef, scopes, username_claim, groups_claim, mfa: none | trust_amr { values, hardware_key }, ca, button_label }`; `LdapSettings { urls, transport: ldaps | start_tls | plain, trust: LdapTrust, bind: Option<LdapBind { dn, secret }>, base_dn, user_filter, group_mode: token_groups | member_of | search, recheck_minutes, grace_minutes, suffixes, default }`; `LdapTrust { system | pem { certs } | imported { certs, fingerprints, confirmed_by, confirmed_at } }` (certificates only, 1 to 16; a PEM block that holds a key is refused); `NegotiateSettings { realm }`; `DirectoryMapping { id: MappingId, provider, group: sid | dn | claim, role, scope: Option<ScopeRule> }` (`admin` and `auditor` take no scope); `OidcFlow { provider, state, nonce, pkce_verifier, return_path, created_at, expires_at }` (ten minutes, single use); the secret purposes `auth.oidc` and `auth.ldap`. `PasswordLogin` gains an optional `provider`.

**Tables**: `dns.name_owners` (key `NameOwnerKey`; value `NameOwner`) and `dns.krb_accounts` (key `Realm`; value `KrbAccount`), both in `tables::NODE_TABLES`; `auth.providers` (`ProviderId` to `ProviderRecord`), `auth.mappings` (`MappingId` to `DirectoryMapping`), `auth.oidc_flows` (the SHA-256 of the flow cookie's secret to `OidcFlow`), `auth.external_ids` ((`ProviderId`, subject) to `UserId`, unique).

**Data format**: 6 (`crates/tenko/src/upgrade/migrations/v6.rs`, an empty migration, fixture `crates/tenko/tests/fixtures/datadir/v6/`): the `kerberos` entry of an access list is a new variant of a stored enum that `POST /dns/acls` accepts from the contracts on, which a format 5 binary cannot decode (`docs/upgrades.md`, the table of common changes). The tables of the slice are additive and the new fields carry serde defaults, so the later packages add no second format. The same format 6 covers the contracts of the Windows takeover (the `migrate` namespace of tables, audit actions and error codes, the object kinds `mirror` and `takeover` and the token scope `mirror:<id>`, [dhcp-contracts.md](dhcp-contracts.md) section 13): both sets of contracts share the one empty migration and its fixture.

**Routes** (`crates/tenko-api/src/routes/dns/kerberos.rs`, `auth/providers.rs`, `access/mappings.rs`; every one answers 501 `sys.not_implemented` after its check until its package builds it):

| Endpoint | Check | Body and answer | Package |
|---|---|---|---|
| `GET /dns/kerberos` | Read on `dns_key` (`dns.keys`) | `KerberosStatus { account, findings, contexts }` | WP13.3 |
| `POST /dns/kerberos/adopt`, `POST /dns/kerberos/import` | Create on `dns_key` (`dns.keys`, interactive) | `KerberosAdopt { realm, name, password, spns, kdcs, rotation_days }`, `KerberosImport { realm, keytab, spns, kdcs }`; 201 `KerberosStatus` | WP13.3 |
| `POST /dns/kerberos/check` | Execute on `dns_key` | 200 `KerberosStatus` | WP13.3 |
| `POST /dns/kerberos/rotate` | Update on `dns_key` (interactive) | 202 `DnsJobStarted` | WP13.3 |
| `DELETE /dns/kerberos` | Delete on `dns_key` (interactive) | 204 | WP13.3 |
| `GET /dns/zones/{id}/owners` | Read on the zone (`dns.read`) | `OwnerParams { scope, name, owner, limit, cursor }`, `Page<NameOwnerItem { scope, name, sid, principal, since, how, hold_until, revision }>` | WP13.4 |
| `PUT /dns/zones/{id}/owners/{name}`, `DELETE /dns/zones/{id}/owners/{name}` | Update on the zone (`dns.write`), `If-Match` optional | `NameOwnerAssign { scope, principal, sid }`, 200 `NameOwnerItem`; `OwnerScopeParams { scope }`, 200 `NameOwnerReleased { owner, claimable, revision }` | WP13.4 |
| `GET /auth/providers`, `GET /auth/providers/{id}` | Read on `settings` | `[ProviderItem]`, `ProviderItem` | WP13.5 |
| `POST /auth/providers`, `PATCH /auth/providers/{id}`, `DELETE /auth/providers/{id}` | Update on `settings` (interactive) | `ProviderCreate { name, provider, secret }`, `ProviderPatch { name, provider, secret, state }`; 201 and 200 `ProviderItem`, 204 | WP13.5, WP13.6, WP13.7 |
| `POST /auth/providers/{id}/test` | Update on `settings` (interactive) | `ProviderTest { user_name, password }`, `ProviderTestResult { subject, display_name, groups, roles, verified }` | WP13.6 |
| `POST /auth/providers/ldap/chain` | Update on `settings` (interactive) | `LdapChainRequest { url, transport }`, `LdapChainResult { certificates: [ChainCertificate], verifies, compare_commands }`; stores nothing | WP13.6 |
| `GET /auth/providers/public` | public | `PublicProviders { items: [PublicProvider { id, label, kind, suffixes }] }` | WP13.5 |
| `GET /auth/oidc/{id}/start`, `GET /auth/oidc/{id}/callback` | public | the flow cookie `tenko_oidc` and a 303 to the provider; the callback's page with the session cookie | WP13.5 |
| `GET /auth/negotiate` | public | 401 `WWW-Authenticate: Negotiate`, then the session | WP13.7 |
| `GET /access/directory-mappings`, `POST /access/directory-mappings` | Read, Update on `settings` (the change interactive) | `MappingFilters { provider }`, `Page<MappingItem>`; `MappingCreate { provider, group, role, scope }`, 201 `MappingItem` | WP13.5 |
| `DELETE /access/directory-mappings/{id}` | Update on `settings` (interactive) | 204 | WP13.5 |

No object kind is added: the account authorizes as DNS key material, the providers and the mappings as settings (administrators, an interactive session for every change); the lead and the owner may give them kinds of their own when a package needs scoped grants over them. The four public operations are in `deploy/security/rules/public-operations.txt`.

**Error codes**: `dns.krb.account.not_found` (404), `dns.krb.account.exists` (409), `dns.krb.account.invalid` (400, `field`, `reason`), `dns.krb.account.not_owned` (409), `dns.krb.keytab.invalid` (422), `dns.krb.kdc.unreachable` (503), `dns.krb.password.refused` (422), `dns.gss.refused` (the code of a refused negotiation); `dns.owner.not_found` (404), `dns.owner.off` (409), `dns.owner.protected` (409), `dns.owner.invalid` (400, `field`, `reason`); `auth.provider.not_found` (404), `.invalid` (400), `.exists` (409), `.unverified` (409), `.unavailable` (503), `.plain_refused` (409), `.chain_changed` (502, also a finding), `.chain_unverified` (a finding); `auth.directory.no_mapping` (403), `.account_disabled` (403), `.overage` (403), `.mapping_not_found` (404), `.mapping_invalid` (400), `.mapping_duplicate` (409); `auth.oidc.flow_invalid` (400), `.token_invalid` (401), `.provider_error` (502), `.discovery_failed` (502). Each has its text in `ui/i18n/en.d/identity.xlf` and `sv.d/identity.xlf`.

**Audit actions**: `dns.krb.account.adopt`, `.import`, `.rotate`, `.check` (on failure or change), `.delete`, `dns.gss.refuse` (a client's first in the hour, the rest summarized each minute); `dns.owner.assign`, `dns.owner.release`; `auth.provider.create`, `.update`, `.delete`, `.verify`, `auth.mapping.create`, `.delete`, `auth.directory.revoke`. `dns.update.apply` and `dns.update.refuse` gain the principal, its SID and the ownership decision, and `auth.login.*` the method and the provider, when WP13.2 and WP13.5 write them.

**Health findings** (`tenko_core::dns::findings`): `dns.gss.clock_skew`, `dns.gss.kvno_unknown`, `dns.gss.rotation_failed`, `dns.gss.self_test_failed`, `dns.gss.spn_missing`, `dns.gss.spn_duplicate`, `dns.gss.weak_etype`, `dns.gss.context_limit`.

**Metric families** (`tenko_dns::metrics`, `register_gss`, registered by the role from WP13.2 on):

| Family | Kind | Labels |
|---|---|---|
| `tenko_dns_tkey` | counter | `outcome` (`established`, `continue`, `deleted`, `mechanism`, `token`, `skew`, `kvno`, `limit`, `unknown_context`) |
| `tenko_dns_gss_contexts` | gauge, set before a scrape | `state` (`negotiating`, `established`) |
| `tenko_dns_gss_establish_seconds` | histogram (50 µs to 2 s) | |

The label `auth` (`none`, `tsig`, `gss`) on `tenko_dns_updates` is declared since WP13.2 (`update::UPDATES`, the values in `update::AUTHS`). `tenko_auth_logins_total{method,outcome}` and `tenko_auth_directory_request_seconds{provider,kind}` are declared by the package that counts into them (WP13.5): it adds families the running roles serve.

**Configuration** `[dns.gss]` (`crates/tenko/src/config/gss.rs`, `deploy/tenko.example.toml`): `context_max_secs`, `contexts_max`, `negotiating_max`, `per_client_max`, `skew_secs`, with the defaults of plan section 3.3 and the Home profile's bounds ([dns.md](dns.md) section 13.10); read and validated, consumed from WP13.2 on.

**CLI** (`crates/tenko/src/client/dns_kerberos.rs`, `client/auth.rs`, `client/access.rs`): `tenko dns kerberos status|adopt|import|check|rotate|delete`, `tenko auth provider list|create|show|update|delete|test|ldap-chain`, `tenko access mapping list|create|delete`; each prints the 501 problem details of its route until the route is built.

**UI** (route stubs with empty pages): `/dns/kerberos` (the tab Kerberos of the DNS area, for administrators like the TSIG keys), `/settings/providers` (the settings tab Sign-in providers), `/settings/access/mappings`.

**The lab**: `deploy/compose/lab-ad` with the services `samba`, `tenko` and `client` and the README that says what each later package fills in.
