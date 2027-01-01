# Cluster: nodes, enrollment and the node transport

This page describes how Tenko DDI connects its data-plane nodes to its controllers: how an administrator enrolls a node with a single-use token, which certificates the internal CA issues and how they renew, how a node is revoked, the gRPC protocol the two sides speak and how its version is negotiated, how heartbeats show the health of a node, how the observations of a probe travel through a disk buffer that survives outages, and which ports and settings an installation needs. It also describes how several controllers form one cluster that replicates the store. It is for an administrator who adds a probe to a site or a controller to an installation, and for a developer who works on the transport. It describes the behavior of the `tenko-cluster` crate, of `tenko node`, `tenko cluster` and the node process of `tenko serve` in the `tenko` crate, of the Raft store in `tenko-store`, and of the `/nodes` and `/cluster` routes in `tenko-api`; where this page and the code differ, the code is right. The requirements are OPS-03, OPS-04, OPS-08 and OPS-28 in [REQUIREMENTS.md](REQUIREMENTS.md). The messages are defined in the `.proto` files in [`crates/tenko-cluster/proto/tenko/cluster/v1/`](../crates/tenko-cluster/proto/tenko/cluster/v1/), package `tenko.cluster.v1`; their comments are part of the contract.

Controllers run the API, the web UI and the store. Data-plane nodes run `probe` today and `dns` and `dhcp` later. Controllers and nodes talk gRPC over mutual TLS on the cluster port (OPS-04), with certificates from the internal CA of the installation. The mechanism is the same for native, Docker and LXC installations. mTLS is structural: no security profile turns it off, and the transport speaks TLS 1.3 only. Nodes negotiate the protocol version with the controller (OPS-08) and keep working across controller outages (OPS-28): a probe keeps its observations on disk and sends them when a controller is back. Slice 2 (WP2.2) brought the traffic from nodes to controllers: the handshake, heartbeats, certificate renewal and probe observations. Slice 3 (WP3.1a) adds the traffic between controllers on the same port: Raft, joining, forwarded writes and the transfer of the key encryption keys (section 12). Section 13 lists what comes next.

Terms used below: a **controller** is an installation that runs the `controller` role. A **node** is an enrolled data-plane installation with the roles `probe`, `dns` or `dhcp`. The **cluster port** is the TCP port on which controllers accept nodes and each other (8444 by default). The **internal CA** is the certificate authority of the installation; its key lives in the vault of the controllers. An **enrollment token** is a single-use, time-limited secret that lets one node obtain its first certificate.

Contents:

1. [Enrollment](#1-enrollment)
2. [Certificates and renewal](#2-certificates-and-renewal)
3. [Revocation](#3-revocation)
4. [The protocol and its versioning rule](#4-the-protocol-and-its-versioning-rule)
5. [Heartbeats and health](#5-heartbeats-and-health)
6. [Observations and the buffer](#6-observations-and-the-buffer)
7. [Ports and firewall](#7-ports-and-firewall)
8. [Configuration](#8-configuration)
9. [API](#9-api)
10. [Audit actions](#10-audit-actions)
11. [Error codes](#11-error-codes)
12. [The controller cluster](#12-the-controller-cluster)
13. [Changing a node's roles](#13-changing-a-nodes-roles)
14. [What comes next](#14-what-comes-next)

## 1. Enrollment

Enrollment gives a node its id, its certificate and the CA root it trusts. It needs a token from an administrator and runs once per node.

### 1.1 Creating a token

An administrator creates a token with `POST /api/v1/nodes/enrollments`, or with the command below, which uses the credentials of `tenko login`:

```
tenko node enroll-token --roles probe --name probe-dmz --expires-in 3600
```

```json
{"roles": ["probe"], "name": "probe-dmz", "vrf": "<vrf id>", "expires_in_secs": 3600}
```

Every field is optional. The command line flags are `--roles` (comma-separated), `--name`, `--vrf` and `--expires-in`.

| Field | Meaning | Default |
|---|---|---|
| `roles` | The roles the node may take: `probe`, `dns`, `dhcp`; or `controller` alone, for a controller that joins the cluster (section 12.1; beside another role 403 `cluster.enrollment.roles`). Only an administrator who signed in within the last five minutes creates a controller token (403 `auth.step_up_required`; a personal API token cannot) | `["probe"]` |
| `name` | The name the node gets. It must be unique among nodes and among the tokens that can still be used (409 `cluster.node.name_taken`), and has 1 to 63 letters, digits, dots, hyphens and underscores, starting with a letter or digit | The node chooses one, its host name |
| `vrf` | The VRF, by id, of the node's observations when a batch names none (section 6) | The default VRF |
| `expires_in_secs` | Seconds until the token expires, 60 to 604,800 (seven days); at most 3,600 for a controller token | 3,600, or `[cluster] enrollment_ttl_secs` (at most 3,600 for a controller token) |

The answer shows the token once and carries `Cache-Control: no-store`. It holds the stored token record, the SHA-256 fingerprint of the CA root and the command line to run on the node. `tenko node enroll-token` prints the token on standard output and the other lines as notes, so a script can capture the token. The controller keeps only a digest, SHA-256 over a fixed label, the token id and the secret, so a copy of its store reveals no token.

The token text has the form `tnk2.<id>.<secret>.<fingerprint>`, 125 characters: the prefix `tnk2`, the id of the token record as 32 hexadecimal digits, the secret as 43 characters of unpadded base64url, and the SHA-256 of the controller's CA root (its DER encoding) as 43 characters of unpadded base64url. The fingerprint is not secret and is not part of the digest; it is the same fingerprint the answer shows in hexadecimal, carried in the token so that the node can verify the controller without a separate step. Every token a controller creates is a `tnk2` token, since a controller always runs its internal CA (it signs the node certificates). For example:

```
tnk2.0190d1c2000070008000000000000001.QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI.47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU
```

Tokens created up to 0.0.11 have the form `tnk1.<id>.<secret>`, 81 characters, without the fingerprint. A controller still accepts them. Without `--ca-fingerprint`, `tenko node enroll` trusts the CA root on first use with such a token, with a warning, until 0.0.13, which refuses a `tnk1` token without the option (section 1.2). Creating a token opens the cluster port when it starts on demand, and the port closes again once no token is waiting and no node is enrolled (section 7.2).

`GET /api/v1/nodes/enrollments` lists the tokens, newest first, with the state `pending`, `used` or `expired` and the node a used token enrolled; it never shows the token text. Used and expired tokens stay listed for seven days. `DELETE /api/v1/nodes/enrollments/{id}` withdraws a token, whatever its state.

<!-- spelling: alias until 0.0.13 -->
Up to 0.0.11 these names were spelled with one l: the paths `/api/v1/nodes/enrol`, `/api/v1/nodes/enrolments` and `/api/v1/nodes/enrolments/{id}`, the commands `tenko node enrol` and `tenko node enrol-token`, and the variable `TENKO_ENROL_TOKEN`. The old names still work until 0.0.13.

### 1.2 Enrolling the node

On the node, run the command that the token answer printed, or give the token alone, which carries the CA fingerprint. Run it as the account that owns the data directory: on a node installed by `deploy/install.sh` that is, as root, `env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- /var/lib/tenko/updates/current/tenko node enroll … </dev/null 2>&1 | tr -cd '\n[:print:]'` (the account has no `tenko` on its `PATH`). Run as root over that account's files, `node enroll`, `node status`, `node renew`, `node scan` and `cluster join` exit with status 2 and `exec.unsafe_owner` ([backup.md](backup.md) section 3).

```
tenko node enroll --controller https://ddi.example.net:8443 --token tnk2.… \
  --name probe-dmz --address 192.0.2.20
```

| Option | Meaning |
|---|---|
| `--controller URL` | Required. The URL of the controller as administrators open it, `https://`. A plain `http://` URL is refused before the token is read, unless `--insecure-plain-http` is given |
| `--insecure-plain-http` | Sends the token to a plain `http://` controller URL, for a Lab controller only (see below). A `tnk1` token then also needs `--ca-fingerprint` |
| `--token`, `--token-file`, `TENKO_ENROLL_TOKEN` | The token, or a file whose first line is the token, or the environment variable |
| `--ca-fingerprint` | The SHA-256 of the CA root, hexadecimal, colons allowed. The controller prints it at start (TLS mode a) and shows it with every token. A `tnk2` token carries it already: the option is then not needed, and when given it must agree with the token's fingerprint, else the command stops before it contacts the controller. With a `tnk1` token it is the only fingerprint |
| `--name` | The node name; the name of the token wins when it has one. Default: the host name |
| `--roles` | The roles the node runs; each must be allowed by the token. Default: the roles of the token |
| `--address` | The address the controller shows for the node. Default: the address the controller sees the request come from |
| `--data-dir`, `--config` | Where the node keeps its files |
| `--force` | Enrolls a node that is enrolled already. It replaces the files on the node only; the old node stays registered until an administrator revokes it |

**Plain HTTP.** Only a controller under the Lab profile serves plain HTTP (TGL-08), and only
there may a token travel over it, as a choice the operator names with
`--insecure-plain-http`. The CA fingerprint of a `tnk2` token does not protect the token on
that path: it is checked against the root the controller sends, and the token leaves the
node in the request body, in clear text. So **a listener on the path between the node and
the controller obtains the token, and can enroll before the node does: it gets a node
certificate with the token's roles, and with a controller token (`tenko cluster join`)
every key-encryption key of the cluster, which opens every secret in its vault.** With the
flag the command prints this warning:

```
warning: --insecure-plain-http: the enrollment token travels in clear text. Anyone who can
read the traffic between this node and the controller obtains the token and can enroll
before this node does: they get a node certificate with the token's roles, and with a
controller token (tenko cluster join) every key-encryption key of the cluster, which opens
every secret in its vault. The controller accepts this only under the Lab profile
```

The controller decides as well, whatever the node passed: an enrollment that reaches it over
plain HTTP, directly or through a trusted reverse proxy that says so
(`X-Forwarded-Proto: http`), is refused with 403 `cluster.enrollment.plain_http` unless the
stored profile is Lab, and its token is withdrawn if it is not used yet, since it crossed the
network in clear text (`cluster.enrollment.delete` with the reason `plain_http`). The
withdrawal does not stop a listener that uses the token first; only the node's refusal,
before anything is sent, does. Through a trusted reverse proxy (TLS mode c) the scheme must
be stated: a proxy that sends no `X-Forwarded-Proto` and no PROXY protocol version 2 SSL
record leaves it unknown, and the enrollment is refused with 403
`cluster.enrollment.scheme_unknown` under every profile but Lab. The token is kept, since
nothing shows that it crossed the network in clear text; set the header in the proxy
([certificates.md](certificates.md) section 7 says how) and enroll again with the same token.
Under Lab the enrollment is
recorded with `transport: http` in `cluster.node.enroll`, or `transport: unknown` when the
proxy did not state the scheme. A Lab controller that enrolls
nodes over a network someone else can read should turn its built-in TLS on instead: the
token's fingerprint then makes the internal CA safe without public certificates.

The steps:

1. The command refuses a plain `http://` URL without `--insecure-plain-http`. It checks the form of the token, and that `--ca-fingerprint`, when given, agrees with the fingerprint of a `tnk2` token.
2. It fetches `GET /api/v1/system/ca-root` without trusting the server yet and compares the SHA-256 of the root with the fingerprint of the token, or with `--ca-fingerprint` for a `tnk1` token. When they differ the command stops and names the first eight characters of both fingerprints: the token comes from another controller, or something answers in the controller's place. Only a `tnk1` token without the option trusts the root on first use and prints a warning with the fingerprint, which the administrator should compare with the one the controller printed (until 0.0.13). From then on the API connection trusts only that root. When the API certificate is imported or TLS ends at a reverse proxy, that route answers 404 and the system roots verify the API connection instead; the fingerprint is then checked against the CA root in the answer of step 4.
3. The node generates an ECDSA P-256 key, which never leaves the node, and sends a PKCS#10 certificate request with the token, its name, roles, address, software version and the protocol majors it implements to `POST /api/v1/nodes/enroll`. The route is public: the token is the credential.
4. The controller answers with the node id, the certificate, the CA root, the cluster endpoints and the heartbeat interval. The node checks the root against the fingerprint and against the root of step 2 once more and writes its files (section 1.4). If this last check fails, the node is registered on the controller but not set up on the node; the command says so, and the administrator revokes the node.

Then `tenko serve --roles probe --data-dir <dir>` starts the node process. In Phase 1 only the `probe` role runs without the controller role; a node enrolled for `dns` or `dhcp` is registered, but its process refuses to start until those engines exist. A node needs neither the store nor the vault.

The command exits with status 9 when a fingerprint does not match or `--ca-fingerprint` disagrees with the token, 6 when the controller refuses the token (401), 5 for other refusals of the API, 7 when the controller cannot be reached and 2 when the node is enrolled already or the URL is plain `http://` without `--insecure-plain-http`.

### 1.3 What the controller checks

| Check | Error code |
|---|---|
| The token has the right form, its id exists and its secret matches. A wrong secret and an unknown id give the same answer | `cluster.enrollment.invalid_token` |
| The CA fingerprint of a `tnk2` token is this controller's: a token taken to another controller is a misdirected enrollment. A `tnk1` token has none and passes | `cluster.enrollment.wrong_controller` |
| The token is unused | `cluster.enrollment.used` |
| The token has not expired | `cluster.enrollment.expired` |
| Every requested role is allowed by the token | `cluster.enrollment.roles` |
| The request came over HTTPS, or the profile is Lab (the token of a refused one is withdrawn if it is not used yet) | `cluster.enrollment.plain_http` |
| The node and the controller share a protocol major | `cluster.protocol.unsupported` |
| The node name follows the rule of section 1.1 and no other node has it | `cluster.node.name`, `cluster.node.name_taken` |
| The address is an IP address or a host name | `cluster.node.address` |
| The certificate request is valid, signed with its own key, and over an ECDSA P-256 key | `cluster.ca.invalid_csr` |

Only the key of the request counts. The name, the roles and the validity come from the controller, so a request cannot ask for a certificate it was not granted.

Using the token and creating the node commit in one write, with preconditions on the token record, the id counter and the name. A token therefore works exactly once, even when two nodes race with it: the loser gets `cluster.enrollment.used`, `cluster.node.name_taken` or `cluster.enrollment.conflict`. Node ids start at 1001, grow, and are never reused; a controller keeps the `[node] id` of its configuration. The node record holds the id, name, roles, address, VRF, the newest certificate, the serial and end of each certificate the node may still use (at most two, section 2), who enrolled the node and when, the last renewal, `last_seen`, the software version and the protocol state.

Every enrollment, and every refused attempt, is audited as `cluster.node.enroll`. A refusal is a failed record with the error code, the id of the token when it was recognized and the source address; it names no node. A refusal that has no code of its own in the table above, such as a bad name or address, is recorded as `cluster.enrollment.refused`.

### 1.4 Files on the node

The files are in `<data_dir>/node/`.

| File | Contents |
|---|---|
| `identity.json` | Node id, name, roles, the controller URL, the cluster endpoints, the heartbeat interval, the enrollment time and the SHA-256 of the CA root |
| `ca-root.pem` | The CA root that the node trusts on the cluster port |
| `node-cert.pem` | The node certificate, leaf first |
| `node-key.pem` (Unix) or `node-key.dpapi` (Windows) | The private key. On Unix the directory is `0700` and the files are `0600`. On Windows the key is sealed with DPAPI in the machine scope, so a copied data directory does not carry a usable key |
| `status.json` | What the running node process last saw (section 5) |
| `buffer/` | The observation buffer (section 6) |

In a container the data directory must be a volume that survives the container, or the node loses its identity with it.

### 1.5 Example: a probe in the DMZ

The controller is `ddi.example.net`; the probe runs on `probe-dmz.example.net` at `192.0.2.20`. An administrator signs in and creates the token on any machine that reaches the controller:

```
tenko login --url https://ddi.example.net:8443 --user alice
tenko node enroll-token --roles probe --name probe-dmz
```

On the probe, with the token and the fingerprint from the answer, enroll once and start the node process:

```
tenko node enroll --controller https://ddi.example.net:8443 --token <token> \
  --ca-fingerprint <sha256> --address 192.0.2.20 --data-dir /var/lib/tenko
tenko serve --roles probe --data-dir /var/lib/tenko
tenko node status --check --data-dir /var/lib/tenko
```

The firewall lets `192.0.2.20` reach the controller on 8443/TCP for the enrollment and on 8444/TCP from then on (section 7).

## 2. Certificates and renewal

All certificates come from the internal CA, an ECDSA P-256 root with a validity of ten years.

| Certificate | Held by | Lifetime | Contents |
|---|---|---|---|
| CA root | The installation | 10 years | Self-signed. The key is a system secret in the vault |
| Node certificate | Each node | 1 year | The URI subject alternative names `urn:tenko:node:<id>` and `urn:tenko:role:<role>`, one per role; server and client authentication |
| Cluster port certificate | Each controller | 1 year | The same form, with the role `controller` |

Host names play no part. A node accepts a server only when its certificate chains to the CA root of its enrollment and carries the role `controller`; the controller accepts a client only when its certificate chains to the same root, names a node and is not revoked. A controller's revoked certificate is the one exception: it passes the handshake marked, and the port answers every call on it with `cluster.peer.revoked` after taking the generation records the call carries (section 12.11). A controller of another installation is refused (`cluster.tls.foreign_ca`).

A single controller keeps its certificate for the cluster port and its key in the vault. It checks them daily and issues new ones 30 days before expiry (audit action `cluster.node.controller_cert`); the cluster port uses the new certificate for the next connection. A controller in a cluster of controllers keeps its certificate and key under `<data_dir>/node/` instead, like a node (section 12.1), and no copy of the key stays in the vault, which every controller and every copy of a data directory can read. It checks them every six hours, renews them by the rule of a node below and presents the new pair to nodes and peers once every member reports that it applied the renewal (a member of an earlier version, which does not report it, is not waited for; one that stops answering for 20 polls, or lags for ten minutes, is left out with a warning and refuses the new certificate until it applies the renewal).

A node renews its certificate over the mutual TLS channel (`Node.Renew`). It generates a new key and sends a certificate request; the controller issues a certificate with the same node id and roles. The renewal is due when less than a third of the lifetime or fewer than 30 days remain, which for a one-year certificate is about 122 days before expiry. The node checks this with every heartbeat and tries again hourly while a renewal fails; the controller also asks for one in the answer to a heartbeat once fewer than 30 days remain, at most once an hour per connection. The controller renews only a certificate inside that window (a third of its lifetime, or the larger of 30 days and the CA's `renew_before_days`, before its expiry; `cluster.node.renew_not_due` otherwise) and at most once an hour per node (`cluster.node.renew_too_soon`). `tenko node renew` renews at once when the renewal is due, also beside a running node process, which loads the new pair for its next connection.

A renewal keeps two certificates in the node record: the new one and the one the node renewed with. Any other certificate the record held, one an earlier renewal replaced or one whose answer never reached the node, is dropped and no longer accepted (`cluster.node.certificate_unknown`), so the record stays small however often a node renews. The certificate the node renewed with works on until the node shows that it holds the new one: when it connects with it, or when its heartbeat reports the new expiry. From then on the old certificate works for 15 more minutes; afterwards a call or a stream that presents it is refused with `cluster.node.certificate_replaced` (503), and the node connects again with the new certificate. A node whose renewal answer was lost keeps its old certificate and renews with it again an hour later. Both certificates are revoked with the node (section 3), the retired one too until it expires. The hourly maintenance pass cuts a record that still names more than two certificates back to the newest and the one that ends last beside it. A controller's member certificate is not retired this way, since a controller sends no heartbeats: the one it replaced works until it expires. The node swaps its files with `.new` and `.old` copies of the certificate and the key, so a crash never leaves a broken pair: when the current pair does not load, the node falls back to the `.old` pair. The renewal is audited as `cluster.node.renew`.

## 3. Revocation

`DELETE /api/v1/nodes/{id}` (administrators) revokes a node. The controller removes the node record and its name, and puts every certificate serial that the record names on the revocation list, the table `cluster.revocations`. A certificate that looks expired goes on it too, whatever the clock says: the clock may be wrong, and the entry of a controller is the lasting mark of its removal. For a controller the same write removes the certificates the store keeps for it, its cluster-port certificate (`cluster.controller_certs`) and its server certificate (`cluster.server_certs`), with their keys in the vault; the hourly maintenance pass removes those that a removal by an earlier version left behind. The TLS verifier of the cluster port checks that list at every handshake; a revoked certificate fails it with the alert `certificate_revoked` (a controller's passes marked, for the exchange of generation records only: section 12.11). The heartbeat stream of the node gets a directive that says it was revoked, and its connections close about 0.3 s later, on every controller the node is connected to (section 12.6). Every open configuration, command and heartbeat stream of a node also checks once a minute that the node is still enrolled and holds the certificate of its connection, and ends with the refusal a new call would get when it does not. The node then reports the state `revoked` (`cluster.node.revoked`) and tries again every five minutes, which fails the same way. The node's own bookkeeping (`last_seen` on connect, on disconnect and every five minutes, and the agreed protocol) writes the same record, so a revocation or a renewal can find it changed between reading and writing it; the controller then reads the record again and plans the change anew, up to three times, so a heartbeat never makes an administrator see `cluster.node.conflict`.

A revoked node does not come back by itself. It needs a new token and gets a new id; its name becomes free again. An entry leaves the revocation list after the expiry of its certificate, when the hourly maintenance pass finds it; not while the clock guard holds the clock, for what has expired or for issuing (section 12.8), and the entry of a controller never, unless 0.0.11 or older wrote it. The revocation is audited as `cluster.node.revoke`.

A controller reads the revocation list from the store at start, every hour and whenever the table changes. In a cluster of controllers the list replicates with the store, so a revocation made on one controller takes effect on every other within a moment (section 12.6). A controller that is a member of the cluster is not revoked this way (409 `cluster.node.is_member`): it leaves through its removal (section 12.3), which revokes it.

## 4. The protocol and its versioning rule

The protocol is the package `tenko.cluster.v1`. Like the plugin protocol of [plugins.md](plugins.md) it is compiled at build time from the `.proto` files, without `protoc`. Every call needs a client certificate of an enrolled node that still holds that certificate (`cluster.node.unknown`, `cluster.node.certificate_unknown`). A refused call carries the metadata entry `tenko-error-code` with a stable code.

| Service | Method | Purpose |
|---|---|---|
| `Handshake` | `Hello` | Agrees on the protocol major. Frozen across majors |
| `Node` | `Heartbeat` | A bidirectional stream: a beat from the node, a directive from the controller for every beat, and directives the controller pushes (a revocation) |
| `Node` | `Renew` | Issues a new certificate for the key of a certificate request |
| `Observations` | `Ingest` | Hands one batch of the buffer of a probe to the reconciler. Needs the role `probe` (`cluster.node.role`) |
| `Raft`, `Cluster` | | Between controllers only; section 12.5 |

### 4.1 Version negotiation (OPS-08)

The node offers every major it implements in `Hello`, with its software version and its roles. The controller answers with the highest major both sides implement, together with its own majors, its version, the node id it knows the certificate by, the heartbeat interval, its clock and the cluster ports of every controller of the cluster (`endpoints`, its own first). When the sides share no major, the controller refuses with gRPC `FAILED_PRECONDITION`, the metadata entry `tenko-error-code: cluster.protocol.unsupported` and the entry `tenko-majors` with its own majors, for example `1, 2`. `Hello` and its two messages are frozen: every later major serves them unchanged, so two nodes of different majors can always find out what they share. Enrollment applies the same rule before it issues a certificate (section 1.3).

The controller records a refusal on the node (`protocol.mismatch` in the node record: the majors on both sides, the time and the version of the node), audits it as `cluster.node.version_mismatch` at most once an hour per node and offer, and `GET /api/v1/system/status` shows a `cluster.protocol.mismatch` warning until the node connects with a common major. The node reports the state `protocol_mismatch` and retries every five minutes.

### 4.2 Evolution and rolling upgrades

Within a major every change is additive. New fields take new numbers; no field, enum value or method is removed, renamed or renumbered; both sides ignore fields they do not know. A breaking change is a new package, `tenko.cluster.v2`, and a new major in the handshake.

Upgrade controllers first. A controller that introduces a new major keeps the previous one for one release, so nodes that are not upgraded yet can follow; the release after that drops it.

| Controller majors | Node majors | Outcome |
|---|---|---|
| 1 | 1 | Major 1 |
| 1, 2 | 1 | Major 1: the controller was upgraded first and still speaks the old major |
| 1, 2 | 1, 2 | Major 2 |
| 2 | 1 | Refused: upgrade the node |
| 1 | 2 | Refused: upgrade the controller |

Today only major 1 exists.

## 5. Heartbeats and health

The node sends a beat every `heartbeat_secs` seconds (default 10). The controller names the interval in the handshake, so a change of `[cluster] heartbeat_secs` takes effect at the next connection of each node. A beat carries the software version, the roles, the agreed major, the number and size of the batches in the buffer, the batches dropped since the process started, the expiry of the certificate and the node's clock. The controller answers every beat with a directive that asks for a renewal when one is due. HTTP/2 keepalive pings in both directions close a dead connection after about 40 s. A node that sees a controller clock more than five minutes away logs a warning.

A node counts as connected while its heartbeat stream is open. The controller holds this in memory, and writes `last_seen` to the store at connect, at disconnect and at most every five minutes in between, so a quiet cluster does not write on every beat. `GET /api/v1/nodes` and `GET /api/v1/nodes/{id}` show `connected` and the live `connection`: since when, the address the controller sees, the major, the version, the last beat, the buffer and the certificate expiry as the node reports them. In a cluster of controllers each controller also records which nodes are connected to it (section 12.6), so every controller shows the same `connected` view; `connection.controller` names the controller that holds the connection, and only that controller knows the last beat and the buffer.

`GET /api/v1/system/status` has a `cluster` object: the addresses the cluster port listens on, the majors of the controller, the number of nodes and of connected nodes, the software versions of the connected nodes with their counts, and the number of nodes whose handshake was refused. The object is refreshed as soon as anything under `cluster.*` is written (a node enrolls, connects, disconnects, is revoked or has its handshake refused) and every five seconds otherwise; a new summary is announced with an event of the `cluster` topic (`kind` `cluster.status`, no revision), so a client reads the status again. Nodes with a refused handshake also produce the warning `cluster.protocol.mismatch`.

On the node, `tenko node status [--check] [--json]` shows the identity, the certificate (with the days left and whether a renewal is due), the CA fingerprint and the state of the node process from `status.json`. With `--check` it also connects and says hello, which tests the certificate, the CA and the protocol versions; it exits with status 7 when that fails. The states of the node process:

| State | Meaning |
|---|---|
| `connecting` | Dialing a controller |
| `connected` | The handshake succeeded and heartbeats flow |
| `disconnected` | Not connected; a retry follows after a pause |
| `protocol_mismatch` | The node and the controller share no protocol major |
| `refused` | The controller does not know the node or its certificate, or the certificate of the controller is not from the CA of the node or not a controller's |
| `revoked` | The node was revoked; enroll it again |
| `stopped` | The node process ended |

A broken connection is retried after 1 s, with the pause doubling up to 60 s and varying by a quarter in either direction, so many nodes do not reconnect at the same moment; a connection that got past the handshake starts the pause at 1 s again. A refusal that a quick retry does not fix (unknown node, foreign CA, no common major, revocation) is retried every five minutes. A node with several cluster endpoints tries them in turn.

## 6. Observations and the buffer

A probe hands its findings to the node transport as batches. A batch has one method, whether it is complete, the time the probe finished collecting, an optional VRF and the sightings.

| Part of a batch | Meaning |
|---|---|
| `method` | `arp`, `nd`, `mdns`, `lldp`, `icmp`, `tcp_syn`, `os_fingerprint`, `snmp`, `tcp_connect`, `reverse_dns`, `llmnr` or `arp_sweep` |
| `complete` | The batch is the whole picture of the probe for this method |
| `collected_at` | When the probe finished collecting |
| `vrf` | The VRF of the addresses; optional |
| `sightings` | Each has `observed_at`, an optional `ttl_secs` and one subject: `address` (IP address, optional MAC address), `services` (IP address, open TCP ports, and `tls_tcp`, the open ports that answered a TLS handshake), `os` (IP address, OS guess, confidence), `link` (two ends and a kind), `attachment` (MAC address, device, port, VLAN), `name` (IP address, name) or `vendor` (MAC address, vendor) |

The methods of the scanner and what each one reports are described in [scanning.md](scanning.md). The controller files the sightings under the source `probe:<node>:<method>`. A complete batch therefore expires only what that method of that node reported before; the sources and the rules of expiry are in [reconciliation.md](reconciliation.md). The VRF is the one of the batch, else the one of the enrollment token of the node, else the default VRF. Until first-run setup has created the default VRF, the controller answers 503 `cluster.probe.no_vrf` and the node keeps the batch. A sighting that is malformed is counted as skipped. The answer to `Ingest` carries the sequence of the batch and the counts of new, changed, refreshed, unchanged, gone and skipped facts.

A batch that fails as a whole (no known method, no collection time, a bad VRF, or more than 250,000 sightings) is refused with `cluster.probe.invalid_batch`. The node logs it and drops it, because sending it again cannot help. Any other failure leaves the batch in the buffer.

### 6.1 The buffer

The buffer in `<data_dir>/node/buffer/` keeps every batch on disk until the controller has confirmed it. It sends the oldest batch first and one at a time, survives restarts of the node and of the controller, and replays in order when a connection is back. Delivery is at least once. Each batch has a sequence within the epoch of the buffer, a UUID that changes only when its epoch file is lost. The controller remembers the epoch and the highest sequence it ingested for each node, and answers a batch sent again after a lost answer with `duplicate` set, without ingesting it a second time. That memory lives in the store (`cluster.ingest_cursors`), so it survives a restart of the controller and a batch resent to another controller is recognized there too; see `node-sync.md`.

| Bound | Value |
|---|---|
| Size of the buffer | `[cluster] buffer_mib`, default 64 MiB |
| Batches | 10,000 |
| One batch | 16 MiB, or the size of the buffer when that is smaller |
| One `Ingest` message on the cluster port | 32 MiB |

When the buffer is full, the oldest batches go first and are counted as dropped. The counter is in the heartbeats and in `status.json`. The newest batch always stays, so the controller gets the latest picture of the segment after an outage.

Each batch is one file with a header of the magic `TKB1`, the length and the SHA-256 of the payload, written atomically. A file that fails the check when it reaches the head of the queue is set aside as `<sequence>.corrupt` and counted.

Other processes on the host hand batches to the node by dropping files into `buffer/incoming/`: the payload is the protobuf form of an `IngestRequest` with an empty epoch and sequence, written to a `.tmp` file and renamed to `.batch`. The node process adopts them within a second, in the order of their names. The scanner of the probe writes into the same buffer, and so does `tenko node scan run` (see [scanning.md](scanning.md#72-on-demand-runs)).

### 6.2 Injecting a batch

`tenko node inject --file batch.json` queues a batch from a JSON file. It is a diagnostic and hidden from the help: it proves the path from a probe to the reconciler before the scanner runs. The running node process sends the batch like one of its own.

```json
{
  "method": "arp",
  "complete": false,
  "collected_at": "2026-10-10T08:00:05Z",
  "sightings": [
    {"observed_at": "2026-10-10T08:00:01Z",
     "subject": {"type": "address", "data": {"ip": "192.0.2.30", "mac": "00:00:5e:00:53:30"}}}
  ]
}
```

## 7. Ports and firewall

### 7.1 Ports

| Port | On | Used for | Direction |
|---|---|---|---|
| 8443/TCP | Controller | API and UI, also the CA root and the enrollment of a node | Administrators and, once at enrollment, the node, to the controller |
| 8444/TCP | Controller | The cluster port: gRPC over mutual TLS | Nodes to the controllers, and controllers to each other |
| none | Node | A node opens no port | |

Nodes connect out to the controller. Allow 8444/TCP from the node networks to the controllers, and from no other source; the cluster port is not meant for administrators or clients. A probe in a DMZ needs only that outbound path in normal operation, and 8443/TCP to the controller once, while it enrolls. The mutual TLS must reach the controller: a layer 4 forwarder in between works, a proxy that terminates TLS does not. In a cluster of controllers, also allow 8444/TCP between every pair of controllers.

### 7.2 When the cluster port is open

| `[cluster] listen` | Behavior |
|---|---|
| Not set | `0.0.0.0:8444`. The port opens at start when a node is enrolled or a token is waiting, and else when a token is created. It closes again, without a restart, when no token is waiting any more (the last one was withdrawn, used or expired) and no node is enrolled (none ever was, or the last one was revoked); the next token opens it again. The log says `cluster port 0.0.0.0:8444 opens with an enrollment token` and `cluster port 0.0.0.0:8444 closed: no enrollment token waiting and no node enrolled`, and `cluster.listening` in `GET /api/v1/system/status` follows within a few seconds. A member of a cluster of controllers opens it at once, in start step 3 (section 12.2), and keeps it open |
| A list of addresses | The port is always open on those addresses. The server does not start when one cannot be bound (`cluster.listen`) |
| `[]` | The port is never open. A member of a cluster of controllers does not start with it (`cluster.member.port_off`) |

`[cluster] advertise` is a list of `host:port` endpoints that the controller tells nodes at enrollment. Use it for NAT, for a port other than 8444, or for a name that nodes resolve and administrators do not. When it is empty, the node uses the host name it enrolled through together with the port of the first listening address of the controller (`ddi.example.net:8444` for the example above). The node keeps the endpoints in `identity.json`.

### 7.3 Docker and LXC

A container publishes 8444 as well as 8443. Bridge networking is fine for the cluster port; DHCP and DNS need host or macvlan networking, see `deploy/`. A probe in a container keeps `/var/lib/tenko` on a volume, enrolls once with `tenko node enroll` in that volume and then runs `tenko serve --roles probe`. LXC needs no special capability for the transport; the capabilities that the raw-socket methods of the probe need are described in [scanning.md](scanning.md#9-raw-socket-methods).

## 8. Configuration

The `[cluster]` section of `tenko.toml`, with the example in `deploy/tenko.example.toml`. A key is also set by the environment variable `TENKO_CLUSTER__` plus the key in upper case; a list is given as a TOML array, for example `TENKO_CLUSTER__LISTEN='["0.0.0.0:8444"]'`, and `TENKO_CLUSTER__LISTEN='[]'` keeps the port closed.

| Key | Environment variable | Applies to | Default | Meaning |
|---|---|---|---|---|
| `listen` | `TENKO_CLUSTER__LISTEN` | Controller | Not set | Socket addresses of the cluster port (section 7.2) |
| `advertise` | `TENKO_CLUSTER__ADVERTISE` | Controller | Empty | Endpoints (`host:port`) that nodes are told at enrollment |
| `heartbeat_secs` | `TENKO_CLUSTER__HEARTBEAT_SECS` | Controller | 10 | Seconds between two heartbeats of a node, 1 to 300 |
| `enrollment_ttl_secs` | `TENKO_CLUSTER__ENROLLMENT_TTL_SECS` | Controller | 3600 | Lifetime of a token whose request names none, 60 to 604,800 |
| `buffer_mib` | `TENKO_CLUSTER__BUFFER_MIB` | Node | 64 | Size of the observation buffer in MiB, 1 to 4,096 |
| `isolation_after_ms` | `TENKO_CLUSTER__ISOLATION_AFTER_MS` | Controller | 3000 | Milliseconds without contact to a quorum after which a controller counts as isolated, 500 to 60,000 (section 12.4) |
| `catch_up_timeout_secs` | `TENKO_CLUSTER__CATCH_UP_TIMEOUT_SECS` | Controller | 120 | Seconds a starting member waits to catch up with the leader before it starts isolated, 5 to 3,600 (section 12.2) |
| `recover_probe_secs` | `TENKO_CLUSTER__RECOVER_PROBE_SECS` | Controller | 30 | Seconds the first start after a forced step asks the old voters whether they still hold a majority, 1 to 600 (section 12.11) |
| `auto_promote` | `TENKO_CLUSTER__AUTO_PROMOTE` | Controller | `true` | The leader promotes caught-up learners to voters (section 12.3) |
| `promote_lag_entries` | `TENKO_CLUSTER__PROMOTE_LAG_ENTRIES` | Controller | 100 | How many log entries a learner may lag and still count as caught up, 1 to 1,000,000 |
| `peer_address_map` | `TENKO_CLUSTER__PEER_ADDRESS_MAP` | Controller | Empty | A table from the cluster port a peer advertises (`host:port`, its `[node] address`) to the `host:port` this controller dials instead, for split-horizon setups and labs (section 12.2); as a variable an inline table, `'{ "controller-2.example.test:8444" = "192.0.2.12:8444" }'`. Both sides are `host:port`, and an entry may not map an address to itself |

An invalid value stops the start with `config.invalid`. A node reads `buffer_mib` from its own configuration, like the data directory.

<!-- spelling: alias -->
Up to 0.0.11 the key `enrollment_ttl_secs` was spelled `enrolment_ttl_secs`, and its variable `TENKO_CLUSTER__ENROLMENT_TTL_SECS`. The old names are read permanently, because every version up to 0.0.11 reads only them: keep them in `tenko.toml` while a node may run 0.0.11 or older, or switch back to it after an update, and on a Linux node whose start-up step runs an installer's binary of 0.0.11 or older (`ExecStartPre=` with `/usr/local/bin/tenko`), which reads the file too, until the installer of a newer version has run there. Set only one of the two.

Two keys of the `[node]` section matter to a cluster of controllers. `id` is the node id of the controller, which is also its Raft id: 1 for the first controller (the default), the id of its enrollment for a joined one. `address` is the cluster port as the other controllers reach it (`host:port`); without it the first controller names the first `[cluster] advertise` endpoint, else the address the first join arrived at. `tenko cluster join` writes both (section 12.1).

## 9. API

| Endpoint | Operation id | Authorization |
|---|---|---|
| `GET /api/v1/nodes` | `list_nodes` | `read` on nodes: viewers, operators, administrators. A page by node id, like every list |
| `GET /api/v1/nodes/{id}` | `get_node` | `read` on nodes; returns an `ETag` |
| `DELETE /api/v1/nodes/{id}` | `revoke_node` | Administrators |
| `POST /api/v1/nodes/enrollments` | `create_enrollment` | Administrators |
| `GET /api/v1/nodes/enrollments` | `list_enrollments` | Administrators |
| `DELETE /api/v1/nodes/enrollments/{id}` | `delete_enrollment` | Administrators |
| `POST /api/v1/nodes/enroll` | `enroll_node` | Public; the token is the credential. The answer carries `Cache-Control: no-store` |
| `GET /api/v1/cluster/members` | `list_cluster_members` | `read` on nodes. The controllers of the cluster (section 12.3) |
| `POST /api/v1/cluster/members/{id}/promote` | `promote_cluster_member` | `update` on the node: administrators. Body `{"force": false, "replace": <node id>}`, both optional |
| `DELETE /api/v1/cluster/members/{id}` | `remove_cluster_member` | `delete` on the node: administrators |
| `POST /api/v1/cluster/step-down` | `step_down_cluster_leader` | `update` on nodes: administrators |
| `GET /api/v1/cluster/digests` | `get_cluster_digests` | `read` on nodes. `?revision=` names the revision (section 12.7) |
| `GET /api/v1/nodes/{id}/roles` | `get_node_roles` | `read` on the node (section 13) |
| `PUT /api/v1/nodes/{id}/roles` | `put_node_roles` | `update` on the node: administrators (section 13) |

The edits (creating and deleting a token, enrollment, renewal, revocation) run as inline jobs of the kind `cluster.edit`, with the step `cluster.write`; a promotion or removal of a controller is a job of the same kind with the step `cluster.member`. The change, the job record and the audit record commit as one write. Changes of the tables of the `cluster` namespace are events of the `cluster` topic of the event stream. Like every event they carry references, not bodies, so a client fetches again what it shows.

## 10. Audit actions

| Action | Written when | By |
|---|---|---|
| `cluster.enrollment.create` | A token was created; records its id, roles and expiry, never the token | The administrator |
| `cluster.enrollment.delete` | A token was deleted; records its id and state. A token that arrived over plain HTTP outside the Lab profile is withdrawn with the reason `plain_http` | The administrator, or the cluster component for a withdrawn token |
| `cluster.node.enroll` | A node enrolled, or a request was refused with its error code. An enrollment over plain HTTP (Lab only) records `transport: http`. A controller records at most 10 refusals a minute one by one of requests that did not know a token's secret, and 10 more of requests that did (a used or expired token, a refused role or name); the rest of that minute become one record at its end with the code `cluster.enrollment.refusals` and the context `refusals` (how many), `codes` (how many of each code), `sources` (how many source addresses), `addresses` (the first 16 seen) and `since` | The new node, or the cluster component for a refusal |
| `cluster.node.renew` | A node renewed its certificate; records the new and the previous serial | The node |
| `cluster.node.revoke` | A node was revoked; records the revoked serials | The administrator |
| `cluster.node.version_mismatch` | A handshake was refused for want of a common major; at most once an hour per node and offer | The cluster component |
| `cluster.node.controller_cert` | A controller issued a certificate for its cluster port | The cluster component |
| `cluster.member.join` | A controller joined the cluster as a learner, or the first controller recorded itself as a member | The cluster component |
| `cluster.member.announce` | A controller reported a new binary in its member record after a start; records the version, the previous version and the newest data format the binary knows | The cluster component |
| `cluster.member.promote` | Learners became voters, by the leader or by an administrator; records the voters afterwards, `force` and a replaced voter | The administrator, or the cluster component for an automatic promotion |
| `cluster.member.remove` | A controller left the cluster after its certificates were revoked | The administrator, or the cluster component when the leader finished a removal |
| `cluster.member.step_down` | The leader handed leadership over; records the new leader | The administrator |
| `cluster.recover.force` | A forced step created a new generation (section 12.11); records the generation, the record's hash, the fork point, the superseded and the revoked controllers, the entries applied that were not known as committed, the operating system account and the host | The cluster component, written by `tenko cluster recover --force` on the stopped controller |
| `nodes.roles` | A node's stored role set was changed; records the old and the new set (section 13) | The administrator |
| `vault.kek.transfer` | A controller handed the key encryption keys to a joining controller (`purpose` `join`) or to a member that lacked generations (`purpose` `fetch`); records the generation ids, never the keys | The cluster component |

The certificate authority itself writes `cluster.ca.create` and `cluster.tls.issue`.

## 11. Error codes

A code is stable. The API answers with the HTTP status; on the cluster port the status maps to gRPC (400, 413 and 422 to `INVALID_ARGUMENT`, 401 to `UNAUTHENTICATED`, 403 to `PERMISSION_DENIED`, 404 to `NOT_FOUND`, 409 to `FAILED_PRECONDITION`, 503 to `UNAVAILABLE`) and the code travels in the metadata entry `tenko-error-code`.

<!-- spelling: alias until 0.0.13 -->
Up to 0.0.11 the enrollment codes were spelled with one l (`cluster.enrolment.*`, `cluster.enrolments`, `cluster.node.enrol`, `cluster.node.enrol_answer`). The old codes are gone: a client that matches a code must match the new one.

### 11.1 Answers of the controller

| Code | Status | Meaning |
|---|---|---|
| `cluster.enrollment.invalid_token` | 401 | The token is malformed, unknown or has a wrong secret |
| `cluster.enrollment.wrong_controller` | 401 | The CA fingerprint of the token is not this controller's: the token was created by another controller |
| `cluster.enrollment.used` | 401 | The token was used already |
| `cluster.enrollment.expired` | 401 | The token expired |
| `cluster.enrollment.roles` | 403 | At enrollment, the token does not allow a requested role; at creation, the role `controller` beside another role |
| `cluster.enrollment.plain_http` | 403 | The token arrived over plain HTTP and the profile is not Lab; the token is withdrawn if it is not used yet (section 1.2) |
| `cluster.enrollment.lifetime` | 422 | `expires_in_secs` is outside 60 to 604,800 |
| `cluster.enrollment.not_found` | 404 | No such token |
| `cluster.enrollment.conflict` | 409 | Another enrollment happened at the same time; try again |
| `cluster.enrollment.random` | 500 | The system random number generator failed |
| `cluster.node.not_found` | 404 | No enrolled node has that id |
| `cluster.node.name` | 422 | The node name breaks the rule of section 1.1 |
| `cluster.node.name_taken` | 409 | Another node, or an enrollment token that can still be used, has the name |
| `cluster.node.is_member` | 409 | The node is a member of the controller cluster: remove it with `tenko cluster remove` (section 12.3) |
| `cluster.node.address` | 422 | The address is neither an IP address nor a host name |
| `cluster.node.conflict` | 409 | The node changed during its revocation three times in a row; try again |
| `cluster.node.unknown` | 403 | The certificate is valid but its node is not enrolled, for example after a revocation |
| `cluster.node.certificate_replaced` | 503 | A renewal replaced the certificate of the connection and the node showed it holds the new one; connect again with it (section 2) |
| `cluster.node.renew_not_due` | 409 | The certificate is not inside its renewal window yet (section 2); `from` says when it is |
| `cluster.node.renew_too_soon` | 409 | The node renewed less than an hour ago; `from` says when it may renew again |
| `cluster.node.certificate_unknown` | 403 | The certificate is not one the node was issued, or it expired |
| `cluster.node.role` | 403 | The node lacks the role the call needs (`Ingest` needs `probe`) |
| `cluster.ca.invalid_csr` | 422 | The certificate request is unusable |
| `cluster.protocol.unsupported` | 409 | The two sides share no protocol major |
| `cluster.tls.no_peer` | 401 | A call did not arrive over the mutual TLS of the cluster port |
| `cluster.tls.not_a_node` | 403 | The client certificate names no Tenko node |
| `cluster.probe.invalid_batch` | 400 | The batch cannot be ingested; the node drops it |
| `cluster.probe.no_vrf` | 503 | The default VRF does not exist yet; the node keeps the batch |
| `cluster.listen` | 500 | The cluster port cannot listen on an address |
| `cluster.join.request` | 400 | A join names no node or no cluster port as `host:port` |
| `cluster.join.not_controller` | 403 | The joining node was not enrolled with a controller token |
| `cluster.join.format_newer` | 409 | The cluster's data is in a format the joining binary does not know; upgrade the joining host |
| `cluster.member.not_found` | 404 | The node is not a member of the cluster |
| `cluster.member.even_voters` | 409 | A promotion would leave an even number of voters; join another learner first, or use `force` |
| `cluster.member.not_caught_up` | 409 | The learner lags or is out of contact; wait, or use `force` |
| `cluster.member.last_voter` | 409 | The cluster cannot lose its last voter |
| `cluster.member.is_leader` | 409 | The member leads; step it down first |
| `cluster.member.changing` | 409 | Another membership change is in progress |
| `cluster.member.not_revoked` | 409, 503 | A removal (or the replacement of a dead voter) could not revoke the controller's certificates; nothing changed, try again. `cause` names the failure (for example `cluster.node.conflict`, `sys.store.no_quorum`) |
| `cluster.member.remove_pending` | 503 | The controller is revoked, but it has not left the Raft group (`pending` `leave,record`) or its member record is still there (`pending` `record`), `done` naming the steps that are done and `cause` the failure, and the leader finishes the removal on its own; or members out of contact have not received the removal yet (`pending` `propagate`, `members`) |
| `cluster.superseded` | 503 | This controller stopped writing for good: a newer generation of the cluster (a forced step, section 12.11) superseded its history. On the cluster port also the refusal of a caller of another generation, with the records that prove it |
| `cluster.recover.conflict` | 503 | This controller stopped writing: a competing forced generation was seen; an operator chooses which one stays (section 12.11) |
| `cluster.recover.majority_alive` | 503 | The first start after a forced step found the old cluster alive; the controller did not take office (section 12.11) |
| `cluster.member.reverted` | 503 | This controller stopped writing for good: it was its own only voter, and a leader of another node reached it above its vote, so its store was started from an older copy (section 12.3) |
| `cluster.member.diverged` | 503 | This controller stopped writing for good: a leader sent log entries or a snapshot that differ from what it holds as committed (section 12.3) |
| `cluster.recover.record_invalid` | 400, 403 | A generation record that does not verify, or whose signer this controller may not take one from; it changes nothing |
| `cluster.member.stops_writes` | 409 | Removing the voter now would stop the writes until the voters out of contact (`members`) are back; nothing changed. Wait, or pass `force` |
| `cluster.member.no_successor` | 409 | No other voter is in contact to take over leadership |
| `cluster.member.no_address` | 409 | The first controller does not know its own cluster port; set `[node] address` |
| `cluster.member.not_leader` | 503 | No leader is known to take the change; try again after the election |
| `cluster.member.starting` | 503 | The controller is still starting |
| `cluster.member.step_down_timeout` | 504 | Leadership did not move in time; the leader keeps leading |
| `cluster.single` | 409 | The controller is not part of a cluster of controllers |
| `node.roles.pinned` | 409 | `--roles` on the node's command line pins its roles (section 13.1) |
| `node.roles.last_controller` | 409 | The last controller keeps the controller role |
| `node.roles.controller` | 409 | The controller role follows the cluster membership |
| `node.roles.unsupported` | 422 | A node without the controller role runs the probe role only until Phase 5 |
| `node.roles.empty` | 422 | A node runs at least one role |
| `node.roles.revision_mismatch` | 412 | The roles changed since they were read |
| `node.roles.store` | 503 | The store cannot be read or written |
| `cluster.port.starting` | 503 | A member's node services are not ready yet; the node retries |
| `cluster.peer.not_controller` | 403 | A caller of `Raft` or `Cluster` has no `controller` role |
| `cluster.peer.impersonation` | 403 | A Raft message speaks for another node than its sender |
| `cluster.peer.unreachable`, `cluster.peer.no_endpoint`, `cluster.peer.no_credentials`, `cluster.peer.call` | 503 | Another controller cannot be reached: no connection, no known cluster port, no certificate of this controller yet, or a failed call |
| `cluster.forward.not_leader` | 503 | The controller asked to take a forwarded write does not lead; nothing was queued and the write goes to the leader it names |
| `cluster.forward.no_answer` | 504 | A forwarded write got no answer; it may have committed |
| `cluster.forward.wire` | 409 | A peer sent a payload in another encoding; upgrade the older controller |
| `cluster.wire.payload` | 400 | A payload between controllers does not decode |
| `cluster.snapshot.empty`, `.digest`, `.offset`, `.chunk`, `.truncated` | 400 | A snapshot stream is incomplete, out of order, has chunks over 1 MiB or a wrong SHA-256; the leader sends it again |
| `cluster.raft.stopped` | 503 | The Raft node of the controller stopped |
| `vault.kek.transfer.token` | 400, 403 | The join token id is malformed, is not the one the caller enrolled with, or a fetch came from a controller that is not a member |
| `vault.kek.transfer.key` | 400 | The one-time public key is not 32 bytes |
| `vault.kek.transfer.used` | 409 | The keys were transferred with this join token already |
| `vault.kek.transfer.unavailable` | 503 | The controller cannot hand over keys yet |

Start step 3 of `tenko serve` stops with `cluster.member.identity` (the cluster identity under `<data_dir>/node/` belongs to another node id than `[node] id`), `cluster.member.no_identity` (a member without a cluster identity), `cluster.member.port_off` (a member with `[cluster] listen = []`), `cluster.member.removed` (this controller's own store holds its removal: section 12.3) or `cluster.config.batch_limit` (the store's batch and entry limits allow a Raft entry larger than an append request between controllers).

### 11.2 Reported on the node

These codes appear in `status.json`, in the output of `tenko node` and in the log of the node process.

| Code | Meaning |
|---|---|
| `cluster.node.not_enrolled` | The node has no identity; run `tenko node enroll` |
| `cluster.node.revoked` | The controller refused the certificate as revoked, or said so in a directive |
| `cluster.node.renew` | A renewal failed |
| `cluster.node.endpoint` | The node knows no usable cluster endpoint |
| `cluster.node.files`, `cluster.node.key` | A file of the node is unreadable, or the key file holds no key |
| `cluster.node.enroll_answer` | The answer to an enrollment is unusable |
| `cluster.tls.foreign_ca` | The certificate of the controller is not from the CA of the node: another installation, or a CA that was created again |
| `cluster.tls.not_a_controller` | The server on the cluster port has no `controller` role |
| `cluster.tls.refused` | The controller refused the certificate of the node |
| `cluster.tls`, `cluster.tls.config`, `cluster.tls.key`, `cluster.tls.invalid_root` | The TLS handshake or its configuration failed |
| `cluster.connect`, `cluster.heartbeat`, `cluster.call` | The controller cannot be reached, the heartbeat stream closed, or a call failed without a code |
| `cluster.buffer.io` | A file of the buffer cannot be read or written (500) |
| `cluster.buffer.too_large` | A batch is larger than the limit of one batch (413) |
| `cluster.buffer.config` | The limits of the buffer are unusable (500) |

## 12. The controller cluster

Several controllers form one cluster (OPS-03): one Raft group replicates the store (ADR 0002), so every controller serves the API, the UI and the nodes from the same data, and the cluster keeps accepting writes while a majority of its voters is up. Three controllers survive the loss of one. The decisions behind this section are in [ADR 0014](adr/0014-controller-cluster.md).

Terms: a **member** is a controller in the Raft group. A **voter** counts for the majority; a **learner** replicates without voting (a controller catching up). The **leader** is the voter that orders the writes; the other members are **followers**.

### 12.1 Growing from one controller to three

The first controller is an ordinary installation. Each further controller joins it, on its own host and with an empty data directory:

1. An administrator who signed in within the last five minutes creates a controller token on any controller (the token lets a host receive the installation's key encryption keys), with the API: `POST /api/v1/nodes/enrollments` with `{"roles": ["controller"]}`. The token carries the role `controller` alone and lives at most an hour. A personal API token cannot create it (403 `auth.step_up_required`). The answer shows the command to run, with the token and the CA fingerprint filled in; the token carries the fingerprint as well, so `--ca-fingerprint` may be left out (section 1.2).
2. On the new host:

   ```sh
   tenko cluster join --controller https://ddi.example.test:8443 \
     --token tnk2.… --ca-fingerprint 3f9a… \
     --address controller-2.example.test:8444 --data-dir /var/lib/tenko \
     --config /etc/tenko/tenko.toml
   ```

   The command that the token answer shows has `--data-dir D` and no `--config`. On a host with a configuration file add it, as here: only then does the command see which key the service has.

   On a host installed by `deploy/install.sh` (with `--no-start`: a host that has started holds a store of its own), the account `tenko` runs it, and with a sealed key through the service manager ([backup.md](backup.md) section 6 says which hosts, and how a host with a key file does it). The command is refused otherwise, before it uses the token. The token goes into a file, because the journal shows the command line. As root, one block at a time; the first asks for the token without showing it:

   ```sh
   read -rs TOKEN; printf '%s\n' "$TOKEN" | install -m 0600 -o tenko -g tenko /dev/stdin /etc/tenko/join-token; unset TOKEN
   ```

   ```sh
   systemd-run --pty --quiet --collect -p User=tenko -p Group=tenko \
     -p "LoadCredentialEncrypted=$(systemctl cat tenko | sed -n 's/^LoadCredentialEncrypted=//p')" \
     -E TENKO_KEK__PROVIDER=systemd_credential -E TENKO_KEK__CREDENTIAL=tenko_kek \
     /var/lib/tenko/updates/current/tenko cluster join --controller https://ddi.example.test:8443 \
     --token-file /etc/tenko/join-token --address controller-2.example.test:8444 \
     --config /etc/tenko/tenko.toml | stdbuf -o0 tr -cd '\n[:print:]'
   ```

   The account cannot write `/etc/tenko/tenko.toml`. The join therefore ends with status 1 after the copy is complete and prints the lines for `[node]` and `[cluster]`: add them to the file as root, delete `/etc/tenko/join-token`, and start the service (`systemctl enable --now tenko`) instead of step 3.

   The command enrolls the host as a node with the role `controller` (node id 1001 and up, which is also its Raft id; the key is generated and sealed on the host, as for a probe), receives the key encryption keys and seals them with its own KEK provider, opens an empty store and its cluster port, asks to join, and waits until it has copied the cluster's data, from the log or as a snapshot (at most `--timeout-secs`, default 600). Then it writes `[node] id` and `address` and `[cluster] listen` into the configuration file, the one of `--config` or else `tenko.toml` in the data directory: a new file, or appended to one without `[node]` and `[cluster]` tables. When the file has such a table already, the command exits with status 2 and prints the lines to set there. `--address` is the cluster port as the other controllers reach it; `--listen` overrides where the port listens (default every address of the family of `--address` on that port: `[::]` for an IPv6 address, else `0.0.0.0`; on an IPv6-only host named by a host name, give `--listen [::]:<port>`). A plain `http://` controller URL is refused unless `--insecure-plain-http` is given, under the Lab profile only, and a listener on that path obtains every key encryption key of the cluster (section 1.2). The default name is the host and port of `--address`, joined by a hyphen.
3. Start it with `tenko serve --config …`. It starts as a learner; the leader promotes it to a voter once it stays caught up (section 12.3).
4. Repeat for the third controller. With one voter and one caught-up learner the leader waits; when the second learner has caught up, both become voters together, so the cluster goes from one voter straight to three.

Nothing in the first controller's data directory changes format: the cluster is state in the store (the Raft membership and the member records). When the first peer joins, the first controller records itself as a member and takes a new cluster identity that only `<data_dir>/node/` holds, like the identity of a joined controller: it presents the new certificate at once, and one write records it in its node record while the key it had in the vault is deleted and that certificate revoked (a controller's revocation is kept after its certificate expires). A stop between writing the identity and that write leaves the identity in `<data_dir>/node/`, and the next join uses it. A cluster whose first controller moved before this version did so with the vault's key: at its first start of this version that controller renews its certificate at once, whatever its expiry, then deletes the vault copy and revokes the old certificate; the step is repeated at every start and renewal check until it is done, so a stop in the middle only delays it. The rule behind every case: a controller that has a node record presents a certificate from `<data_dir>/node/` that its record holds, and the vault holds no key of it. A single controller that never had a join keeps its key in the vault and renews it there; a cluster that shrank to one controller keeps the identity under `node/`; a restore of a cluster backup whose controller was a member, on a host without its identity under `node/`, takes a new identity at its first start, its record then holds only that one, and the backup's vault key is deleted and revoked, so a backup taken before the rotation does not bring the old key back.

A join refuses a cluster whose data is in a format the joining binary does not know (`cluster.join.format_newer`, exit status 11): upgrade the joining host first. A store directory remembers its node id (the file `node-id` in it); a configuration with another `[node] id` does not start. A `node-id` file that is empty (a write cut by a power loss leaves it so: releases up to 0.0.12-rc.9 wrote it without a sync) does not start either (`sys.store.storage`): if the directory belongs to this node, write the node's `[node] id` into the file as the service account (for example, as root, `env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- sh -c 'echo 1 > /var/lib/tenko/store/node-id' </dev/null 2>&1 | tr -cd '\n[:print:]'`, [backup.md](backup.md) section 3) and start it again. A store directory whose Raft log `log.redb` is lost while its state file remains does not start as a member of several voters (`sys.store.storage`): the vote that log held is lost with it, and the controller could vote twice in one term. Restore it from a backup, or join it to the cluster again with an empty data directory; a single controller starts from its state with a warning. A store directory that a join prepared is never initialized as a cluster of its own: run the join again, or start over with an empty directory. With the `file` key provider the key file must exist before the join, as a container's mounted secret does: the join seals the received keys under the generation directory (`[kek] dir`, default `<data_dir>/kek`) with it, and unlike `tenko serve` it does not create a missing key file.

### 12.2 Starting a member

`tenko serve` brings the cluster up in start step 3, before the vault:

- A single controller has nothing to join; its cluster port opens in step 10 as before, with the controller services beside the node services, ready for the first join.
- A member opens its cluster port at once with the identity under `<data_dir>/node/`, so its peers replicate to it while it starts. The node services answer `UNAVAILABLE` (`cluster.port.starting`) until step 10; a node retries.
- The member waits until it has applied what the leader committed (a linearizable read through the leader), at most `[cluster] catch_up_timeout_secs` (default 120). After that it starts isolated and catches up in the background.
- It fetches key generations it lacks (an online rotation while it was stopped) from another member, before the vault opens them.

A controller dials each peer at the cluster port of the peer's member record, its `[node] address`. Where that address does not work from every controller, for example a name that resolves to an inside address at one site and is unreachable from another, or the fault proxy of the cluster lab (section 12.10), `[cluster] peer_address_map` names the address this controller dials instead: `peer_address_map = { "controller-2.example.test:8444" = "192.0.2.12:8444" }`. The map applies to the controllers this one dials, after the member record is read; the advertised address in the record stays the same for everyone else, and nodes never use the map. The mutual TLS is the same either way: the certificate of the peer is checked against the installation's CA and against the controller dialed, not against the address. After the handshake, and before any request, the controller that dials checks that the certificate names the node it dialed and that neither the certificate nor, for most calls, its node is on its revocation list; a controller whose store cannot be read refuses the connection. This check runs on every new connection, re-dials included, and TLS sessions are never resumed. A refused connection counts as an unreachable peer (`cluster.peer.unreachable`, logged with the reason `identity`, `revoked`, `removed` or `store`), which fences nothing. An open connection ends at its next read or write once its certificate is revoked. A removed controller is reached only by the Raft messages its removal still needs (the removal of one of two voters) and by the probe of a forced step's first start (section 12.11), each with a certificate that names it; every other call to it is refused before a connection is made. Two controllers behind one address are therefore told apart: one that answers in another's place is refused, and the warning names both node ids.

### 12.3 Membership

`GET /api/v1/cluster/members` and `tenko cluster members` show each member with its role, whether it leads, its cluster port, version and data format, and, from the leader, the log index it matched, how far it lags and when the leader last heard from it. `tenko cluster status` shows the leader, the term and the quorum state.

| Change | How | Rule |
|---|---|---|
| Promotion | Automatic, or `tenko cluster promote <id>` (`POST /cluster/members/{id}/promote`) | A learner that stayed within `[cluster] promote_lag_entries` (default 100) of the leader and in contact for 10 seconds is promoted when `[cluster] auto_promote` is on, and only to an odd number of voters. By hand the same rules apply (`cluster.member.even_voters`, `cluster.member.not_caught_up`) unless `--force` |
| Replacement | `tenko cluster promote <new> --replace <dead>` | The dead voter's certificates are revoked first; then one joint change removes it and adds the learner, so the cluster never has two or four voters |
| Removal | `tenko cluster remove <id> --yes [--force]` (`DELETE /cluster/members/{id}`) | The member's certificates are revoked first, then it leaves the Raft group, then its member record goes (below). The leader cannot remove itself (`cluster.member.is_leader`): step it down first |
| Step-down | `tenko cluster step-down` (`POST /cluster/step-down`) | Before a planned restart of the leader: new writes wait, the most caught-up voter in contact receives every entry and campaigns, and the command answers when it leads (`cluster.member.no_successor` without one) |

A controller counts as removed when no other controller accepts it and it is no longer a member. Its removal is the only way out of the cluster (`DELETE /api/v1/nodes/{id}` refuses a member), and its steps run in the order that fails closed:

1. **Revocation.** The node record goes and the certificate serials go on the revocation list in one write. From then on every controller that has the write refuses the controller's calls, a join included (its handshake passes, marked, for the exchange of generation records only: section 12.11), and closes its connections, and sends it no Raft message whenever the other voters are a majority without it. A removal that cannot revoke (the record changed three times during it, no quorum) changes nothing and answers `cluster.member.not_revoked`: the controller is still a member and still trusted, so try again.
2. **Leaving the Raft group.** One joint change takes it out.
3. **The member record** goes, audited as `cluster.member.remove`.
4. **Propagation.** The answer waits up to five seconds until every other member has the removal in its log. A member that is out of contact still accepts the removed controller until it is in contact with the leader again, so the answer then is `cluster.member.remove_pending` with `pending` `propagate` and the members behind in `members`; nothing is left to do but bring them back.

**The removed controller.** The leader stops sending to it as soon as the revocation commits, so its own store may or may not hold its removal. When it does, the controller does not start again: step 3 of `tenko serve` stops with `cluster.member.removed`, which names the time of the removal, and the exit status is 4, which the systemd unit does not restart (`RestartPreventExitStatus`). When it does not, it starts with its old record and certificate, stays cut off (`isolated`) and answers every write with 503. Either way it never comes back with this data directory: to make the host a controller again, move its data aside with the commands of [backup.md](backup.md) section 6, which keep `updates/` and the program in it, and join with a new controller token (`tenko cluster join`), which gives it a new node id.

**Never restore one member alone.** Never restore one controller's store directory, or any part of its data directory, from a copy, and never revert one controller's virtual machine to a snapshot. A member keeps promises to the others in that directory: its term, its vote and the entries it acknowledged. An older copy breaks them. To bring such a member back, remove it with `tenko cluster remove <id> --yes` from another controller, empty its data directory as the service account ([backup.md](backup.md), section 3), `node/` included but not `updates/`, which holds the program, and join it again with `tenko cluster join` and a new controller token (section 12.1). It catches up from the others. Restoring the whole cluster together follows [backup.md](backup.md), section 7.

**A member that stops on what a leader sent.** Every controller compares what a leader sends with what it holds as committed before it takes it, and a controller that restarts as leader is elected again first. Two outcomes stop a controller for good: writes answer 503 with the code, `GET /health/ready` answers 503, the quorum state is `fenced`, the fence is kept in `<data_dir>/node/generation-fence` with what was found and when (`tenko cluster recover --inspect` and the status show both), and reads go on from its copy. When that file cannot be written (a full disk, for example), the event `cluster.node.files` is logged and the stop lasts until the next start; the controller then stops again at the next request that shows the same thing. The status notice, the refused write and `tenko cluster recover` name the way out below. Under `cluster.member.reverted` the controller also stops its `dns` and `dhcp` roles at once: its DNS listeners close and its DHCP role goes silent, so that other servers answer; a start under the kept fence leaves both off (the start log says why), and the status notice says they are stopped. Every way out below ends in a start without the fence, which runs the roles again. Under `cluster.member.diverged` both roles keep serving from its copy. A controller that holds a valid certificate of the cluster can stop another member this way with one request, and the stop outlives that controller's revocation; what was found names the node that sent the request and its vote, which is how an operator sees who caused it.

- `cluster.member.reverted`: the controller was its own only voter and a leader of another node reached it above its vote: its store was started from a copy older than its cluster, from before the others joined. Until that first contact the copy elects itself and takes writes, and those writes are lost when it rejoins. While another controller of the cluster runs with a quorum, remove this one there (`tenko cluster remove <id> --yes`), empty its data directory as above, including `node/` but not `updates/`, and join it again (`tenko cluster join`). Only if this copy is all that is left of the cluster, stop it and run `tenko cluster recover --force --despite-older-copy` on it (section 12.11): every controller that still runs then stops writing for good when it meets this copy, and the writes made after the copy was taken are lost.
- `cluster.member.diverged`: a leader sent entries or a snapshot that differ from what this controller holds as committed: the controllers hold two histories, and either side may be the one that stopped, the controllers that kept the newer rows or the ones that went back to older copies. Neither side may stop when the leader's log no longer reaches back to this controller's commit point and the leader sends a newer snapshot: the newer rows on the member are then replaced. That is a limit of this protection, and the rule that guards against it is the one above: never restore one member alone. If the controllers that still run have a quorum and hold the rows to keep, remove this one there, empty its data directory as above, including `node/` but not `updates/`, and join it again; the rows of this controller that the others do not have are lost. Otherwise stop every controller, run `tenko cluster recover --inspect` on each, choose the copy to keep and run `tenko cluster recover --force` on it, with `--accept-older` when `--compare` ranks another copy first (that order follows Raft's vote rule and does not show which copy holds the rows to keep); the others must then be brought back with an empty data directory and a new node id (section 12.11), and what they held beyond that copy is lost. A controller that is all that is left is stopped and forced the same way.

If step 2 or 3 fails (no quorum for the joint change within 30 seconds, a change of leader, a restart), the answer is `cluster.member.remove_pending` with the steps `done` and `pending`, and the leader finishes the removal on its own: once a second it takes every member whose certificates are revoked out of the cluster, and it never promotes such a learner. Until then the member shows `"revoked": true` in `GET /cluster/members`. A follower that forwards a removal to the leader hands on the code and the detail text, which names the steps too, but not the parameters.

**Quorum.** The removal of a voter is refused before anything changes (409 `cluster.member.stops_writes`, the voters out of contact in `members`) when the voters in contact without it would not be a majority of the voters before and after the change: once it is revoked the leader stops sending to it, so the writes would stop until those voters are back. `tenko cluster remove <id> --yes --force` (`?force=true`) removes it all the same, for a controller that must be cut off now; the cluster then takes no writes until the voters out of contact return, and the leader finishes the removal when they do. "Out of contact" is what the leader knows from replication: no answer for two seconds.

**Two controllers.** Both are needed for every write and for the change that takes one out, so the check above never refuses, and the removed controller is still sent to until the change commits, a few milliseconds. A controller that refuses to cooperate (stopped, or not acknowledging) blocks that change, and the cluster takes no writes until it is back: that is the nature of two voters, which is why three are recommended. To go on without it, stop both controllers, restore a backup of the remaining one as a single controller ([backup.md](backup.md), section 7) and enroll a new second controller; writes made after that backup are lost.

**The leader.** The leader cannot remove itself (`cluster.member.is_leader`): `tenko cluster step-down` first, then remove it from the new leader. If the leader will not step down (it does not answer, or it is the controller that must be cut off), stop it: with three or more voters the others elect a leader within seconds, and `tenko cluster remove <id> --yes` on any of them removes it (the check of the paragraph above counts the voters other than the one removed, so a stopped controller does not stop its own removal). With two controllers there is no quorum without it; follow the paragraph above.

Any controller takes these requests; a follower hands them to the leader. A promotion or removal is an inline job `cluster.edit` (step `cluster.member`) on the controller that took the request, and its answer carries the job id (`job_id`). The changes are audited as `cluster.member.promote`, `.remove` and `.step_down`. They need the rights of an administrator (`update` and `delete` on nodes), which the token of `tenko login` carries. To restart every controller in turn, step the leader down first and restart the followers one at a time, waiting for each to be caught up again.

### 12.4 Writes, reads and quorum

A write on a follower goes to the leader over the cluster port and returns once the follower has applied it, so the controller that answered shows the change at once (read-your-writes). A write that reaches no leader within five seconds fails with 503 `sys.store.no_quorum`; one whose answer was lost fails with 503 `sys.store.timeout`. After either answer, and after `sys.store.shutting_down`, `sys.store.stopped` (503) or `sys.store.storage` (500), the change may have been made: read it before you try again. A retry is safe only when it sends the same `Idempotency-Key` as the first attempt, or the precondition (`If-Match`) of the first attempt. With the same key the server answers 409 `sys.idempotency_in_flight` while the first attempt still runs; after it, the request runs again and gets a success when its change is the same, the object's own conflict (409, for example `dns.zone.exists`), or 422 `sys.store.idempotency_mismatch`, which says that a change was already made under the key. The web UI sends the same key when the same form goes again unchanged after one of these answers or a network error; `tenko` sends a new key with every command, so read the object before you run a create again. Reads are served from the local copy; a linearizable read on a follower asks the leader how far to catch up first.

Each controller knows whether it reaches a quorum:

| State | Meaning |
|---|---|
| `single` | The only voter |
| `healthy` | In contact with a quorum |
| `electing` | No leader known; since when |
| `isolated` | No contact with a quorum for `[cluster] isolation_after_ms` (default 3,000): reads serve the local copy, writes are refused; since when, the last contact and the revision applied |

The state is in `GET /api/v1/cluster/members` (`quorum`) and `GET /api/v1/system/status`; every change is an event of the `cluster` topic with the kind `cluster.quorum` and the parameters `state`, `since`, `last_contact` and `applied`. How an isolated controller treats writes and queued changes is in [partitions.md](partitions.md).

### 12.5 The controller services

Controllers talk to each other on the cluster port with two services of `tenko.cluster.v1`:

| Service | Methods | Purpose |
|---|---|---|
| `Raft` | `AppendEntries`, `Vote`, `InstallSnapshot` | Consensus. Payloads are openraft 0.9 types in CBOR, tagged `openraft-0.9/cbor-1`. An append request stays below 30 MiB; a larger one is cut and sent in parts. A snapshot streams in chunks of 1 MiB, the first carrying the vote, the metadata and the SHA-256 of the file; the receiver installs only a complete stream whose digest matches, building every index aside (a broken transfer starts again) |
| `Cluster` | `Join`, `Propose`, `ReadIndex`, `Members`, `Digest`, `TransferKek`, `Campaign`, `Change` | Joining, forwarded writes (`tenko-batch/cbor-1`) and read indexes, the member list, state digests, the key transfer, the hand-over of leadership and forwarded membership changes (`tenko-cluster/cbor-1`) |

Every caller presents a certificate of the installation's CA with the role `controller`; a probe gets `cluster.peer.not_controller`, and another installation's CA fails the handshake. Every call of both services, a join by the joiner itself included, also needs the caller's node record holding the certificate it presents: a certificate of the CA that no record holds is refused with `cluster.node.unknown` (no record for that node id) or `cluster.node.certificate_unknown` (a record that does not hold it). During a renewal the record holds both certificates and either is accepted. `Raft` has one narrow exception: a controller whose record this member has not replicated yet is accepted while this member is being seeded (its store has applied nothing yet, as a joining learner) or when that controller is in this member's own Raft membership (a learner that has the membership but not yet the record), unless the revocation list names it. `Raft` also refuses a message that speaks for another node than its sender (`cluster.peer.impersonation`). A payload in another encoding is refused with `cluster.forward.wire`, so two versions of the Raft encoding never mix during an upgrade. The decoders of these payloads are fuzzed by the target `raft_payloads`.

Peers find each other's cluster ports in the member records (`cluster.members`, written when a controller joins). Each controller's cluster port must be reachable from every other controller: allow 8444/TCP between the controllers.

### 12.6 Revocations and nodes across controllers

A revocation made on any controller replicates; every controller reads its revocation list again when the table changes and closes the connections of the revoked node within a moment. A controller that starts closes the connections of every node on the list as well, so neither the first revocation of an installation nor one made while a controller was starting is missed. A node enrolled through another controller is looked up with a read through the leader before it is refused (`cluster.node.unknown`). Each controller records which nodes are connected to it (`cluster.connections`), so `GET /api/v1/nodes` shows the same connected view on every controller: a node connected to another controller shows that controller in `connection.controller`, without its heartbeat figures, and a connection held by a controller that left the cluster no longer counts. `Hello` answers with the cluster ports of every controller (`endpoints`), so a node can reach another controller when its own is down. The hourly prune of expired revocations and old tokens runs on the leader only, as leader-only work with the leader epoch as a precondition (`cluster.prune`).

### 12.7 State digests

`tenko cluster verify` (`GET /api/v1/cluster/digests?revision=`) asks every member for a SHA-256 over every non-empty table at one revision and compares them; it exits with status 9 when they differ. Without a revision it asks again at the newest revision a member reported, so a quiet cluster agrees; under constant writes a member may answer at a later revision than the others, which the column `REVISION` of the command shows.

### 12.8 Leader-only work

Work that must happen once for the whole installation runs on the leader only, under the leader supervisor of `tenko serve`. When a controller becomes leader (after it has applied its first commit of the term), the supervisor takes office: it raises the counter `sys.leader_epoch` by one in a write that expects the counter's current value, and starts every leader service with the new epoch. Every write of a leader service carries that epoch as a precondition, so once another controller has taken office the writes of a deposed one fail instead of racing the new leader's. When leadership moves, the services stop on the old leader and start on the new one; a service that fails is restarted after a pause that doubles from one second to a minute. Each change is a log line and a `cluster` event (`cluster.leader`, `cluster.leader.service`).

| Service | What it does |
|---|---|
| `jobs.runner` | Drives every job of the installation. A new leader takes the running and waiting jobs over at once; a step that was running when the old leader went away is run again when it is idempotent and otherwise fails and is rolled back. A step whose own write the store answered without knowing whether it applied (`sys.store.timeout`, `sys.store.shutting_down`, `sys.store.stopped`, `sys.store.storage`, `sys.store.no_quorum`) runs again the same way, at most three more times. A step that is not idempotent, one whose reruns all end with such an answer, and one waiting to run again when its job is canceled or passes its deadline get their compensation in the rollback; what that undoes is the step's own: some act only on a finished step's output, and a step that cannot be undone gets a manual undo task. A rerun that fails with an error of its own is rolled back without its compensation. Before each step that is not idempotent the runner confirms with the cluster that it still leads. Group limits and `[jobs] workers` hold for the whole cluster, because only one runner drives jobs |
| `ipam.reconcile` | The reconciler: its interval runs, the debounced run after an observation reached any controller (the leader watches `ipam.obs.facts`, and its lease view follows the lease tables for a lease change) and the purge of old observations on its own timer. Its settings are read from the store at every run (`PUT /api/v1/settings/reconciler`, [reconciliation.md](reconciliation.md)) |
| `connect.poll` | The poll schedule of every connector instance. The plugin processes, the health checks and the runs a person asks for stay on every controller ([connectors.md](connectors.md)) |
| `vault.kek_rotation` | The online rotation of the key-encryption key |
| `cluster.prune` | The hourly prune of expired revocations and old enrollment tokens |
| `api.idempotency_purge` | The hourly purge of expired idempotency records, oldest first through their expiry rows (`sys.api_idempotency_expiry`), in batches of 500 that yield between them; when it takes office and once a day it also sweeps the records that have no expiry row (written by an earlier version, or by an older controller during a rolling upgrade) |
| `auth.used_challenges_purge` | The hourly purge of the records of used sign-in challenges, a day after each challenge ended |
| `import.purge` | The hourly purge of expired import uploads and of staged uploads without an import |
| `cluster.clock` | Every minute, writes the leader's clock so every controller can compare its own with it |

While the leader's clock guard holds its clock (OPS-09), `cluster.prune` keeps old enrollment tokens, `api.idempotency_purge` deletes no record by its age (its sweep indexes the old records of an earlier version instead), `auth.used_challenges_purge` deletes nothing, and `vault.kek_rotation` fails no rotation by its timeout. `cluster.prune` keeps expired revocations then too, and as long as the guard holds issuing, which after a step of the clock lasts until a person confirms the clock or, in a hold that needs no person and that no restart has followed, until the clock comes back (section 12.8).

On every controller, not only the leader, the hold of a name for its owner (`owner_hold_days`, [dns.md](dns.md) section 13.11) does not pass while the controller's own guard holds its clock for what has expired: another account that wants the name is refused there until the clock is trusted again.

`GET /api/v1/system/status` shows the office under `leader`: whether this controller leads (`leads`), its epoch and since when, every service with its state (`idle` on a follower; `running`, `restarting` or `finished` on the leader), its restarts and its last error, and `clock_skew_ms` (below). A service that waits for its restart is the warning `cluster.leader.service_failing`.

Jobs whose steps are tied to one host run on that controller's own runner instead: the install of a release runs on the controller that downloaded or received it. Installing a release from the web UI stays refused on a cluster (`update.install_blocked` with the reason `cluster`); update the controllers one at a time as described in [upgrades.md](upgrades.md).

What any controller can finish, whichever started it:

- **Sign-in ceremonies.** The state of a pending second factor, passkey sign-in or registration and TOTP enrollment travels sealed in the challenge id itself (AES-256-GCM under a key derived from the installation's cluster key), so a ceremony started on one controller finishes on another without sticky sessions. Nothing is written when a ceremony starts; finishing it records the challenge as used in the same write that completes the sign-in, so a replayed challenge is refused on every controller. The record is in the store, so a replay is refused after a restart too, and whatever this controller's own memory of used challenges has forgotten. The passkey step of a password sign-in spends its second-factor challenge when it starts, so the challenge cannot also finish a code sign-in.
- **Retries.** The fingerprints of idempotent requests are keyed from the cluster key too, so a retry that reaches another controller replays the first answer.
- **Imports.** Uploads are staged in the store, encrypted under a key of their own that the vault holds, so preview, apply and discard work on every controller.

The cluster key (`sys.cluster_key`) is 32 random bytes kept as a system secret in the vault, created by the first controller that starts with this release.

**Clocks.** Ceremonies and tokens expire by the clock of the controller that checks them. Every controller compares its clock with the leader's beat (`cluster.clock`); a difference of more than five seconds is the warning `cluster.clock_skew` in `GET /api/v1/system/status` (params `skew_ms`, this controller's clock minus the leader's, and `tolerance_ms`) and a log line. Keep the controllers' clocks synchronized with NTP. A controller whose clock stands more than five seconds before the time a sign-in, a takeover approval, a delegated session's approval or last request, an integration enrollment code or a node enrollment token was made counts it as no longer recent or valid, and refuses a ceremony whose end lies further ahead than a ceremony lives. While its clock guard holds issuing (after a step of the clock while the controller ran, a start with the clock set back, or a start that could not read the guard's saved state), the lookup, the approval and the collect of a takeover approval and every request of a delegated session are refused with 503 `auth.approval.clock_held` (the session is kept), its window for creating a mirror is closed, and no personal or scoped token is created or renewed (503 `auth.unavailable`). That lasts until a person confirms the clock. A hold of issuing that began while the controller ran and needs no person also ends when the clock comes back to within five seconds of where it was trusted; what has expired then still waits for as long as the clock had gained on the time the controller has run. A hold of issuing carried over a restart ends only by the confirm. A clock set back while the service is stopped, by over five seconds more than the stop, holds issuing also inside a hold. Such a start, and any start while the clock stands behind the time that the guard expects and issuing is held, starts the wait again. The wait is then never shorter than the difference before the stop, the difference at that start, or the wait that was left; the finding and the log show when it ends, or that a person is needed. A clock moved forward while the service is stopped never stops new API tokens. An integration whose renewal falls into such a hold renews after it. Confirming the clock needs a sign-in within the last five minutes: an administrator whose only second factor is TOTP cannot sign in while the clock is off by more than about a minute (a code is accepted one 30-second step either side), so the confirm then needs a passkey or a recovery code, or the clock set right on the host.

The guard sees a step of more than five seconds. It does not see a clock that is wrong from the start, or one that is moved slowly; only the host's time synchronization prevents that.

A hold of what has expired lasts as long as the clock gained on the time the node has run, or as long as it was set back. Time waited counts, also over a restart, but not at the starts above that begin the wait again. A hold needs a person once the difference or the wait that is left passes a day, and then also when the clock comes back. The file `<data dir>/clock.json` holds one number for the wait, so after a restart a further step forward adds to all of it: a hold can then need a person although no step passed a day.

A step of the clock is written to `<data dir>/clock.json` at the next check, about a second later. A crash before that can lose the hold (limits 1 and 3 below). After a crash that follows a change of the clock, check the host's time yourself.

A node without the controller role raises no finding for its clock. Read its log. A hold that needs a person ends there on Linux when root first sets the host's time right, then stops the service, has the service account delete `<data dir>/clock.json` (`env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- rm /var/lib/tenko/clock.json </dev/null 2>&1 | tr -cd '\n[:print:]'`) and starts it (a start without the file trusts the clock as it is); a Windows node without the controller role has no way to end it in this version.

Where another document says that the guard holds the clock, it means what expires, unless it says issuing.

Accepted limits of the guard:

1. While `clock.json` cannot be written, a restart knows nothing since the last write: a hold made since then can be gone, also one for a person, and after more than a day without a write a restart asks for a person, also on a right clock. The log warns at the first write that fails.
2. On Linux a pause of at most a day (a paused virtual machine, a host that sleeps) is seen as a step forward once the clock shows the right time again. If the clock is then set back by as much while the service still runs, Tenko trusts a clock that is wrong by the pause, and shows nothing.
3. During a start the checks each second begin only after the start steps. When the service dies before that, the next start sees only the difference since the last write: a step forward counts as time stopped, so that step does not stop new API tokens, and a step that was undone is not seen.
4. A service that crashes again and again within 10 s of its start does not wait a hold off, and asks for a person once the wait has grown past a day (a wait of 8 h: after 16 h or more). Later crashes make the wait longer, and it can end the same way.
5. The guard decides when the hold of a DNS name may pass, not what end it gets: that is `owner_hold_days` after the time that the clock shows when the records go or the name is assigned, also while the guard holds the clock. Written by a clock that stands behind, the end comes too early, and the name can be free as soon as the clock is right and trusted: 20 days behind, a hold of 14 days has ended by then. Written by a clock that stands ahead, it comes too late, and the name waits for an owner that may be gone. So after a clock was wrong, set the host's time right, and **before you confirm the clock** read the column **Hold** in the Owners tab of each zone that keeps owners. Where the end is wrong, assign the name to its owner again, which writes a new end from now, or release it when the owner is gone ([dns.md](dns.md) section 13.12). When the guard ended its hold by itself, do it at once.

### 12.9 Limits per controller

Two limits count on each controller separately and are not shared across the cluster:

- **The API rate limiter** (`[rate_limit]`): each controller counts the requests it serves. Behind a load balancer that spreads a client over three controllers, the client gets up to three times the configured rate.
- **The login throttle** (the waits after wrong passwords or codes, IAM-05): each controller counts the failed attempts it has seen. An attacker spread over three controllers gets up to three times the attempts before a stored lock takes over. A lock is stored and replicated by the account's name and the client's network, for names that exist and for names that do not, so it holds on every controller at once and answers alike whether the account exists; unlocking the user lifts every lock of the account on every controller ([SECURITY-PROFILES.md](SECURITY-PROFILES.md#sign-in-lock-tgl-07)).

A wrong second-factor code keeps its ceremony open on the controller that checked it, with the attempt counted; another controller counts the attempts of the same challenge afresh, so the attempts per challenge are bounded per controller in the same way. Every wrong code also counts toward the account's lock like a wrong password, and a correct password alone does not reset that count.

### 12.10 The cluster lab

The cluster lab runs real controllers against each other: separate `tenko serve` processes that join with `tenko cluster join`, as an administrator would, and faults that a test can switch on and off. It has three parts.

**The harness and the scenarios.** `crates/tenko/tests/cluster_support/` starts one to five controllers on one machine, each with its own data directory under the operating system's temporary directory, its own loopback ports, the internal CA on `localhost`, `heartbeat_secs = 1`, `isolation_after_ms = 1000` and `catch_up_timeout_secs = 30`. The first controller runs first-run setup; every further one joins with a controller token from the API. Every directed link between two controllers runs through a TCP relay of the harness, which `[cluster] peer_address_map` puts in the path (section 12.2), so a test can cut, delay or drop one link, and partition the controllers into sets. Probes are enrolled as in section 1 and are not relayed. The harness also kills, stops, restarts and wipes controllers, runs a steady write load through the API with an `Idempotency-Key` on every write, reads the event stream as the web UI does (resuming from `Last-Event-ID` on another controller), and compares the state digests of every member through its own API (section 12.7). Every wait has a limit and fails with the last log lines of every process. The controllers and probes run the `tenko` binary that `TENKO_LAB_BIN` names, else the one cargo built with the tests; the weekly job builds the shipped binary (the static musl build with the release profile and the web UI) and names it, since a debug build of three controllers on a four-core runner measures the build rather than the cluster.

| File | What it checks | When it runs |
|---|---|---|
| `cluster_smoke_grow.rs` | One controller grows to three: two joins, both learners promoted together, a write on a follower read on every member, equal digests; the relay's own tests | Every push (CI job `cluster-smoke`) |
| `cluster_failover.rs` | The leader killed at 100 writes per second: writes resume within 15 seconds, the survivors agree at the last committed revision and hold every committed address, the event stream resumes elsewhere without a gap, the probe reconnects and its buffer drains; a follower killed under load (no write fails, the follower catches up); all three restarted with their data | Weekly (`cluster-lab`) |
| `cluster_partition.rs` | Two against one through the relays: the minority isolated after about a second, reads with `Tenko-Staleness`, writes refused with 503 `cluster.no_quorum`, IPAM changes queued; the majority commits; after the heal the queue drains (one change applied, one conflict), the digests agree and the `cluster.quorum` events arrive ([partitions.md](partitions.md)) | Weekly |
| `cluster_membership.rs` | A rejoin with an empty data directory (M6), a dead voter replaced with `tenko cluster promote --replace`, a controller removed with `tenko cluster remove` (it is cut off and does not come back with its old identity: a restart refuses to start when its store holds the removal, and runs cut off when it does not, as one removed while it was stopped does), a probe revoked through another controller than the one it is connected to (that one cuts it off), a step-down under load | Weekly |
| `cluster_observability.rs` | The `metrics` topic of a follower shows a sample of every controller and their sum; a write through a follower is one trace whose request span on the follower is an ancestor of the `tenko.store.propose` span on the leader ([observability.md](observability.md)) | Weekly |
| `cluster_recovery.rs` | The forced step of section 12.11: a stale survivor forced only with `--accept-older`, its first start taking office, two old controllers returning together and fencing, a restart that stays fenced, `--undo` refused after the first start, the fresher one forced in turn and the first meeting it as a sibling; a live majority keeping a forced controller out of office and `--undo` bringing it back; two controllers forced at once both stopping and naming the same winner | Weekly |
| `cluster_mixed_versions.rs` | A rolling upgrade from an older binary, named by `TENKO_OLD_BIN` (followers first, then the leader after a step-down), with writes between the steps; without the variable it says so and passes | Weekly, and by hand with an older release |
| `acceptance_cluster.rs`, `acceptance_partition.rs` | The phase exit's E9 and OPS-26 on the lab: the failover and partition scenarios above with an SSE client, an enrolled probe and the partition banner checked ([phase-1-exit.md](plans/phase-1-exit.md)) | Weekly (`cluster-lab`), and in the exit run |
| `cluster_measure.rs` | The measurements below; they run only with `TENKO_LAB_RESULTS` set | By hand, `bench/phase1-cluster/run.ps1` or `run.sh` |

**The measurements.** `bench/phase1-cluster/` runs M3 (failover, 20 runs), M12 (forwarded write latency), M4 on one host (1,000 writes per second, then the catch-up of an empty fourth controller), M1 on one host (reads on a follower during the snapshot install of a joining learner) and M6 (the state file after a rejoin), and writes the results in the house format. On one machine the links are the loopback and every controller shares one disk, so M4 and M1 are stand-ins: the 6 M record set catch-up over 1 Gbit and the test index of Spike A need the DNS module and three machines.

**The compose lab.** `deploy/compose/lab-cluster/` runs three controllers, two probes and HAProxy in front on one Docker host, with the controllers in TLS mode `reverse_proxy` behind HAProxy and the cluster port on the lab network; a partition there is `docker network disconnect`. Its `smoke.sh` brings the lab up from the repository root, joins the controllers, kills the leader under 100 writes per second, partitions a follower, checks an early renewal, a flood of refused enrollments and a revocation, and tears everything down; the weekly CI job runs it. Its README says how to keep the lab up for hand tests and how to run it with two images.

What the lab shows is the behavior of the software: elections, forwarding, catch-up from the log and from a snapshot, the quorum gate, the queue, the event stream and the probes across real processes and a real proxy. What it cannot show waits for three VMs in WP3.8: a power cut (M2), a 1 Gbit link and separate disks (M4), and the UI over two hosts (M7).

### 12.11 Losing the quorum for good: a forced step

When a cluster has lost the majority of its voters for good (their hosts and disks are gone), nothing can be written until one survivor takes over. `tenko cluster recover` does that on a stopped survivor: its copy becomes the only voter of a new **generation** of the cluster, and every old controller that comes back stops writing on its own. The backup route of [backup.md](backup.md) section 7 stays the way to rebuild on a new host. The design is in [plans/cluster-recovery-plan.md](plans/cluster-recovery-plan.md).

Use it only when the other voters are stopped or gone and cannot reach each other. If they run and reach each other they are still a cluster, and a forced step makes a second one beside it.

1. **Inspect every survivor.** On each stopped survivor, as the service account: `tenko cluster recover --inspect`. It reads only, and prints the copy's generation, its last log position (with the entries not yet known as committed), its revision, the voters and learners it knows and whether their binaries know generations, the space a forced step needs, the fingerprint `tkfp1:...`, and the generation a forced step on this copy creates (the one its confirmation names). A copy that holds the removal of its own controller says when it was removed: it is never forced, since `tenko serve` would not start from it (`cluster.member.removed`, section 12.3).
2. **Compare.** On the survivor you mean to force: `tenko cluster recover --inspect --compare <fingerprint>...` with the fingerprints of the others. It orders the copies of the same history by their last log position, the copy an election would choose first. Force the freshest; `--force` refuses a copy behind a given fingerprint (`cluster.recover.not_freshest`) unless `--accept-older`. A copy of a controller whose removal this copy has applied is marked `removed, never forced` and never counts as fresher; one whose removal this copy holds only among the entries it did not know as committed still counts, and forcing it is refused after its log is applied (step 3), so pass `--accept-older` here then.
3. **Force.** `tenko cluster recover --force --compare <fingerprint>...`, with `--revoke <id>` (repeatable) for a host that is destroyed or that you will wipe: a revoked controller reaches none of the cluster's data and services again, and still exchanges generation records, so it learns of the new generation like any other. A controller that is merely down needs no flag: it stops by itself when it meets the record. The command prints what it does, including the address of every controller it will call (on a clone of a controller, or a restored copy, those are the real cluster's addresses: stop there), then asks for the node id of this controller; without a terminal it prints the same text and takes `--confirm <node>:<generation>` with the generation `--inspect` named (no `--yes`; a refusal never prints the value to pass). It refuses the copy of a controller that the copy holds as removed (`cluster.recover.removed`, with the time of the removal: force another survivor, or, when no other copy is left, restore a backup from before the removal, or one under another node id, into an empty data directory as [backup.md](backup.md) section 7 describes; a backup that holds the removal, restored under this node id, does not start either), before it changes anything or, when only the log entries the copy did not know as committed hold the removal, after applying them, with everything put back. It refuses while a member runs a binary without generations (`cluster.recover.mixed`) unless `--accept-mixed`, and on a controller that is the only voter already, unless another history stopped it (below). A controller rejoining by itself is not in this version: every superseded controller waits for an operator on its host.
4. **Start it.** The first start asks every old voter, every second for `[cluster] recover_probe_secs` (default 30), whether it belongs to a live cluster: `healthy` or `single`, or, from a binary that reports no state, a known leader. An old voter that is still electing counts as alone, since it cannot know yet whether its election finds a majority; one that does answers `healthy` at a later round, so make the probe outlast the time the old voters need to start. A controller that answers at an old voter's address with a certificate that does not name that voter counts as an answer that cannot be read, never as silence. If one belongs to a live cluster or its answer cannot be read, the controller does not take office: it refuses writes with 503 `cluster.recover.majority_alive` and logs which controllers answered. Stop it and run `tenko cluster recover --undo` (it then starts as the member it was), or confirm with `tenko cluster recover --despite-majority`. A controller whose cluster certificate expired while it was off cannot ask anyone (every handshake fails): it asks nobody, does not take office and logs when the certificate expired. Check the host's clock first; if it is right, make sure the old voters are stopped and confirm with `--despite-majority`. Do not run `--undo` there: the copy from before the step cannot renew the expired certificate. Once in office as the only voter it renews its own expired certificate within ten seconds (only in its own process, and only while the newest forced step in its store was made on it, however long ago), and its record then reaches the others. Otherwise it takes office and writes resume.

What the step leaves on the host: the copy from before it in `<data_dir>/recover-gen<n>/` (never written again; remove it yourself, as the service account, when you no longer need it), the entries it applied that were not known as committed in `<data_dir>/recover-gen<n>.tail.jsonl`, and the notice `<data_dir>/recover.notice.json`, whose phase says how far the step got (`prepared`, `committed`, `in_office` once the first start took office; it stays until the next forced step). While the notice says the step did not finish (a crash in the middle), `tenko serve` refuses to start (`cluster.recover.interrupted`) until `--undo` puts the copy back; force again after it if you still mean to. `--undo` after the first start took office is refused (`cluster.recover.undo_refused`).

**When an old controller comes back.** Every call between controllers carries the caller's generation. The authority refuses an old controller and hands it the signed generation record, and its leader offers the record to every superseded controller every 10 seconds. The old controller checks the record (its signature, and a controller's certificate of the installation's CA that signed it) and stops writing for good: writes answer 503 `cluster.superseded`, `GET /health/ready` answers 503, the quorum state is `fenced`, and the fence is kept in `<data_dir>/node/generation-fence` so a restart does not lift it. Reads go on from its copy. A record that does not verify is refused and counted, and the status carries `cluster.recover.records_refused` with the count, the last refusal and the controller that offered it. What the receiver knows of the signer does not count: every certificate the installation's CA issued to a controller, expired, revoked or superseded, signs records that count, and so does one minted with the CA's key. A record signed by any controller of the installation, present or past, can therefore stop this cluster's writes. Such a record also stops the `dns` and `dhcp` roles of the controller it supersedes, at once and at every start under the kept fence until the way out below, as for `cluster.member.reverted` (section 12.3): the start log says why, and the status notice says they are stopped. A controller stopped for a competing history (`cluster.recover.conflict`) or by a live old majority (`cluster.recover.majority_alive`) keeps them serving. A record does nothing else: it takes no store, makes the controller follow no one and changes no membership. A forced step on the side you choose lifts each stop, also a stop by a record far above the copy's generation (below). Revoking a controller never keeps records from being exchanged, so revoking cannot make two sides miss each other. The figures a fenced controller shows of the other record (its number, forced controller, date and fork point) are that record's claims, written by whoever signed it. To bring an old controller back, move its data aside (section 12.3) and join it again with `tenko cluster join`, a controller token and a new node id (`[node] id`): its old id stays marked superseded, and the authority refuses every call under it. A rejoin under the old id is not built yet. The authority's status keeps `cluster.recover.superseded_pending` for the old id until it is removed: `tenko cluster remove <old id>` once its host is wiped or rejoined under a new id. A removed controller is no longer called: a copy of it that still runs learns the record only when it calls the authority.

**A record far above a copy's generation.** Generation numbers end at 18446744073709551615. A forced step counts the records it has seen only up to 4294967296 above its own generation: a generation counts forced steps, so no history that forced steps alone made lies that far above a copy of it. A record further up does not raise the step's number, and `--inspect` names it on a line `not counted`. Such a record stops every controller it reaches. A controller it stopped as superseded keeps it, hands it to the forced controller whenever they meet and so stops that one again; a controller it stopped for a conflict, and whose history the forced step continues, takes the forced controller's record instead and stays stopped by that one. A controller that is up when the forced controller starts answers its probe, and the forced controller does not take office (`cluster.recover.majority_alive`) unless you confirm with `--despite-majority`. So when such a record has stopped the cluster:

1. If a majority of the voters still writes, make no forced step: move the data of the stopped controllers aside and join them again, as described above.
2. Stop every controller. On each one, as the service account, run `tenko cluster recover --inspect` and note its generation, its `stopped` line and its `not counted` line.
3. Pick the copy to force: the freshest copy of the newest history, with `tenko cluster recover --inspect --compare <fingerprint>...`. That controller must run this release or a later one: an earlier release counts the far record and steps to the largest number.
4. On it, run `tenko cluster recover --force --compare <fingerprint>...`, with `--revoke <id>` for a host that is destroyed.
5. Leave every other controller stopped, and start the forced controller. Check that `GET /health/ready` answers 200 and that `tenko cluster members` shows no `stopped by`.
6. On each other host, move the data aside (section 12.3) and join it again with `tenko cluster join`, a controller token and a new `[node] id`. Then run `tenko cluster remove <old id>`.

If a controller that the record stopped as superseded starts before its data is moved aside, the forced controller stops again when they meet: force it again (steps 2 to 5; the generation goes up by one) and move that data aside. Controllers that run an earlier release receive records as this one does and are safe as members; only the forced controller must run this release. Only a forced step writes generation records, on its own store: a controller refuses a write of them that another controller forwards to it (`sys.store.reserved_table`).

**A copy already at the largest number.** A copy whose own generation is 18446744073709551615 refuses every further step (`cluster.recover.no_generation_left`); an earlier release makes such a copy when it forces over a record at that number. Force instead the copy of a controller at an earlier generation, if one is left (one that step superseded, for example), with every controller at the largest number stopped and its data moved aside: it loses the same writes as a restore, without a backup. Otherwise restore a backup taken before that generation into empty data directories on every controller (`docs/backup.md` sections 6 and 7), and join the others to the restored one again. Every old data directory must go: a stopped controller's fence file holds the record, and its calls and answers would carry it to the restored cluster.

**Two forced histories.** If two forced steps were made on two sides at once, each side stops writing when it meets the other's record (`cluster.recover.conflict`, kept in `<data_dir>/node/generation-fence`), and each shows the other record's claims beside its own; no side is recommended. To choose a side, stop the controller of that side and run `tenko cluster recover --force` on it: the new generation is above both, for the records that the step counts (above), so this side takes office and writes again, and the other side stays stopped until you move its data aside and join it again. Agree on one side first: if the other side's operator forces it in turn, both stop again when they meet. `tenko cluster recover --force` on a controller that a newer generation superseded makes its copy the newer history instead: the controller that took office there meets it as a sibling and stops writing, and what it wrote since does not come over. Do that only when this side is the right one (the forced controller was stale, or forced while this side lived); the confirmation says so. A first start's probe that meets another forced history does not take office beside it (`cluster.recover.majority_alive`, naming that history): run `--undo` there, and the controller meets the other history as a member it superseded.

`GET /cluster/members` and `tenko cluster members` show the generation, the superseded controllers with the role `superseded`, the ones the record has not reached yet, and what stopped a fenced controller. The step writes the audit record `cluster.recover.force` with the generation, the fork point, the superseded and revoked controllers, the length of the applied tail, the account that ran the command and the host.

A copy of a controller's data directory, or a backup restored on a lab host, carries the installation's CA and the controllers' node records: keep such a copy from reaching the cluster port of the original installation. A forced step on it signs with that controller's own certificate, which the real cluster's records hold, so it would count as a newer generation; the step's confirmation lists the addresses it will call for that reason.

### 12.12 Disk space

Every controller compares the free space of its own data directory's file system with two lines, computed from its own store. They are constants of the formula, not settings:

- **reserve** = the live data + 2 × the latest snapshot + 256 MiB: room for one compaction of the state file (a fresh copy of the live data), the next snapshot beside the current one, and the log;
- **margin** = 2 × the reserve.

The state file can grow to about twice the live data under load (redb doubles its file in steps and reuses freed pages only once no read view holds them), so plan for free space of at least the margin plus that growth. A controller that starts with less free space than the margin refuses new data from its first start.

| Free space | What the store takes | Status |
|---|---|---|
| Above the margin | Every write | `store.disk.pressure` is `normal` |
| Below the margin | Writes that free space, sign-ins, and the disable of an account. A write frees space when every change deletes a stored row, replaces a value with one no larger or bumps a counter, with at most one audit record of at most 1 KiB, and that record only when the write removes at least as many bytes as it holds; those with an audit record at most 600 a minute. A sign-in is a write the server marks as one, whatever it holds: a completed sign-in (the password step, the second factor, the session, a new browser's mark, a rehashed password) within 1 MiB a minute, and a failed one (its audit record, a lock, an alarm; a failed passkey, break-glass or token renewal) within 64 KiB a minute, counted in bytes of the write's payload. Only valid credentials reach the first budget; anybody can spend the second, so it is small. One account's completed sign-ins take at most 32 KiB of the first budget a minute, each counted as at least 512 bytes, so one account cannot spend it for the others; the controller that refuses it logs the account's id at most once a minute when it reaches its share (`an account's sign-ins took its share of the minute below the disk margin`). A failed sign-in passes only while a completed one for the same account would too, so the answer never tells a right password from a wrong one: once a sign-in is refused, both are answered with `507 sys.store.disk_reserve`. A failure beyond its budget writes nothing: the server counts it in memory, and one summary record per kind of sign-in follows once the disk has room again, with the alarm rows the failures raised (the number of attempts, of distinct names, the source networks, and the name of each existing account tried; at most 256 names, 256 networks, 64 accounts and 64 alarms, the rest counted as more). A crash before then loses that summary; the counts are kept until the store has taken it. The waits and locks against guessing do not depend on it: they are kept in memory, and the journal logs every alarm (`security alarm`) as it is raised. The disable of an account is the one write of a request that only disables an enabled account (`docs/access.md`): it passes when it holds at most 4 KiB, deletes nothing and carries at most one audit record of at most 1 KiB, below the reserve too, down to 128 MiB. Other writes are refused with `507 sys.store.disk_reserve` | `margin`, and the warning `sys.store.disk_reserve` |
| Below the reserve | Writes that free space of at most 256 KiB and 16,384 changes each (the payload: table names, keys and values, and the audit record); a write frees space here only when it removes a stored row (its key and its value count), so deletes of rows that are not there are refused. And the store's own snapshot and compaction. No sign-in. The disable of an account, as below the margin. A write that frees space but is larger is answered with `413 sys.store.batch_too_large`, whose `size` names its payload and `limit` 262144: the caller splits it into writes of at most 256 KiB and retries | `reserve`, and the same warning |
| Below 128 MiB | Nothing but the store's own snapshot and compaction: what a delete of 256 KiB needs for its copy-on-write pages and its log record | `reserve`, and the warning says that nothing is taken and only a person can free space (the shell steps below) |

A state is left only once the free space is 10 percent above its line, so free space that hovers at a line does not flip the state. Writes the store took before the pressure rose still commit, up to the queue of its coalescer.

The DHCP role counts a refused write as `store_refused`. A new client whose lease is refused waits; a renewal is taken only while its lease row does not grow, and the refusal of one lease does not close the role's refusal gate for the others. When the free space falls below the margin, the store waits for writes that free space: once none has passed for 10 seconds, or 5 minutes after the pressure rose, it compacts its state file once into a fresh copy and gives the freed pages back to the file system. It does so only when the file holds at least half the live data again in free pages, no snapshot is being built and a copy of the live data fits, and it does so on a task of its own, so the store goes on reading its disk meanwhile. The store itself prunes nothing; it publishes its pressure (`Store::pressure`) to the server's other parts. `store.disk` in `GET /api/v1/system/status` shows the free space, both lines, the pressure, whether the free space could be read (`free_unknown`), and whether a compaction or a snapshot is running; the gauges `tenko_store_disk_pressure` and `tenko_store_stopped` show the same to Prometheus ([observability.md](observability.md) section 4). A free space that cannot be read holds the store at the margin and raises `sys.store.disk_unknown`. Before the margin is reached, the warning `node.disk.low` says how long the room above it lasts at the last hour's and the last day's rate ([observability.md](observability.md) section 4).

**Each controller guards its own disk.** The guard runs where a write is proposed and on the leader for a forwarded one, against that controller's own free space. A sign-in's mark travels with a forward, beside the write, and is never stored: the Raft log holds what the write changes, and a mark there would let a replay or a snapshot carry a decision that belongs to the moment of the write. The leader counts a forwarded sign-in against the same budgets as its own, so the budgets are the leader's, not each controller's. It takes the forwarding controller's word for the mark: a controller that marks writes wrongly gains at most those budgets below the leader's margin, never a write below its reserve, and nothing a controller could not already do to its own disk. A controller of an earlier version sends no mark, so its sign-ins are refused below the leader's margin, as before. The mark of a disable is not forwarded: a disable proposed through a follower is refused below the leader's margin; disable through the leader. A follower appends and applies whatever its leader takes, whatever its own free space: it raises `sys.store.disk_reserve` on its own status with a sentence saying so, and a follower whose disk fills stops. Give every controller of a cluster a data directory at least as large as the leader's.

**A snapshot file that cannot be written** (a full disk, a broken directory) no longer stops the store. The log keeps the entries the snapshot would have covered, the status carries the warning `sys.store.snapshot_failed`, and the store builds the snapshot again 30 seconds later at the earliest, once one fits. A failed write of the log or of the state file still stops the store: nothing it covered may count as written.

**A store that stopped** on a storage failure answers every call with `503 sys.store.stopped`, and the status carries the warning of the same code with the cause. DNS keeps answering and DHCP renewals keep being answered. When the disk was full at the stop (the cause is the operating system's full-disk error: `ENOSPC`, or `EDQUOT` (122 on Linux, 69 on macOS and the BSDs), `ERROR_HANDLE_DISK_FULL` or `ERROR_DISK_FULL` on Windows; or redb's "Previous I/O error" after the store's own checkpoint met a full disk, which then names it in the cause), the server ends with a failure status once the free space is above the reserve again and the store ran at least 61 seconds, and systemd (`Restart=on-failure`) starts it again; the start replays the log, so nothing written is lost. After any other storage failure, such as a disk that fails to read, a start would fail to open the store too, and systemd does not restart a failed start: so the server stays up, keeps serving DNS, and the warning says to check the disk and restart the service. A state machine that stopped at an entry this binary cannot apply stays as it is (`sys.store.apply_stopped`, [upgrades.md](upgrades.md)). The unit gives up after five starts of any kind within 300 seconds; the one-minute wait keeps a store's own restarts below that, but a manual restart or another crash in the same window counts too.

**On a full disk, from the shell.** Below the margin an administrator can still sign in, within the budget of 1 MiB of sign-ins a minute and 32 KiB per account, and read the warnings; below the reserve nobody can sign in, and the refusal points to these steps. On the node:

```sh
df -h /var/lib/tenko                          # the free space of the data directory
du -xsh /var/lib/tenko/* | sort -h | tr -cd '\t\n[:print:]'  # what holds it
journalctl --vacuum-size=200M                 # the system journal, if it shares the disk
ls -l /var/lib/tenko/upgrade-backups/         # copies kept for a switch back to an older version
```

Free space outside the store first: the system journal, backups written onto the same disk (the two lines below move them to another one), copies under `upgrade-backups/` of versions you will not switch back to (have it delete them, in the form of [backup.md](backup.md) section 3), and other files of the host. Never delete or move anything under `store/` (the Raft log, the state file and the snapshots): the store needs all three to start. Once the free space is above the margin again (10 percent above, after a refusal), the store takes every write again within a second; a store that stopped on a full disk restarts by itself once the free space is above its reserve.

As root, for the default directory of the backups; the new one lies in a directory that only root can write, here the mount point `/mnt/other` of another disk:

```sh
install -d -m 0700 -o tenko -g tenko /mnt/other/tenko-backup
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- sh -c 'mv /var/lib/tenko/backups/*.tkbk /mnt/other/tenko-backup/' </dev/null 2>&1 | tr -cd '\n[:print:]'
```

On Windows, free space outside the data directory: an elevated prompt changes nothing in it.

| Code | Status | Meaning |
|---|---|---|
| `sys.store.disk_reserve` | 507 | The free space is below the margin (only writes that free space and sign-ins within their budgets are taken) or below the reserve (only writes that free space); `free` and `needed` in bytes |
| `sys.store.stopped` | 503 | The store stopped on a storage failure; after a full disk it starts again with the process once its disk has room |
| `sys.store.snapshot_failed` | (warning) | The last snapshot file could not be written |
| `sys.store.disk_unknown` | (warning) | The free space of the data directory cannot be read; the store takes only writes that free space |

## 13. Changing a node's roles

A node's roles (`controller`, `dns`, `dhcp`, `probe`) start from `roles` in `tenko.toml`, which the installer writes, and are changed afterwards from the web UI, the API and the command line, the way the installation's modules are ([upgrades.md](upgrades.md), the module switch). The change applies at the node's next start, which the node runs itself under a service manager. Outside the Hardened profile the installer does not ask for the roles: it writes every role, and the operator trims the set here; under Hardened it asks (section 13.4 has why).

### 13.1 Which roles a start runs

Each node has a stored role set: one row of the table `nodes.roles`, keyed by its node id. `tenko serve` decides its roles once, at start:

1. **`--roles` on the command line pins them.** The stored set is not used, `PUT` refuses a change with `node.roles.pinned`, and the web UI shows the roles read-only. The installer's unit gives no `--roles`; a supervisor or a script that passes it keeps the roles in its own hands.
2. **Otherwise the stored set decides** over `roles` of the file (and `TENKO_ROLES`). A controller reads it from its store; a node without the controller role reads the row it received from the controllers through the configuration stream ([node-sync.md](node-sync.md), section 2.1), which every node receives whatever its roles. The `controller` role is always the file's: it follows the cluster membership.
3. **Without a stored set, the file's `roles` apply**, and a controller writes them as its stored set at its first start (origin `seed`), so the editor starts from what the node runs. A node without the controller role shows the roles of its enrollment until a set is stored for it.

Above all three stands the local stop of section 13.6: a role root stopped on its machine does not start, whatever `--roles`, the stored set or the file says.

The start log names the source: `roles controller,dns (the node's stored set)`, `(set in tenko.toml)` or `(pinned by --roles)`. `roles` stays required in the file: it is what a node runs before it has a stored set, and what it falls back to when the set cannot be read.

### 13.2 What a change may do

| Change | Answer |
|---|---|
| Any combination of `dns`, `dhcp` and `probe` on a controller | Stored |
| Taking `controller` from the last controller of the cluster | 409 `node.roles.last_controller` |
| Taking `controller` from another controller, or giving it to a node | 409 `node.roles.controller`: a controller joins with a controller enrollment token (section 12.1) and leaves with `DELETE /cluster/members/{id}` (section 12.3) |
| `dns` or `dhcp` on a node without the controller role, or no `probe` on it | 422 `node.roles.unsupported`: until Phase 5 such a node runs the probe role only, the same rule as `tenko serve` at start |
| No role at all | 422 `node.roles.empty` |
| A stale `If-Match` | 412 `node.roles.revision_mismatch` |

A change is audited as `nodes.roles` with the old and the new set. The same set again writes nothing.

### 13.3 The restart

Every controller follows its own row in the store, so a change made through any controller reaches the node it names. When the row changes the roles the controller runs:

- **Under a service manager** (`TENKO_SUPERVISED=1` in the unit of `deploy/systemd/`, or the Windows service) the controller stops two seconds later with exit status 12, after the answer of the request has left, and the service manager starts it again with the new roles (`SuccessExitStatus=12` and `RestartForceExitStatus=12`; [upgrades.md](upgrades.md)). The answer says `restart: scheduled`, and the web UI follows the node until it answers again with the new roles.
- **Without one** it keeps running, logs `the roles of this node changed; restart tenko serve to apply them`, and `GET /system/status` carries the warning `node.roles.restart_required` with `configured` and `running`. The answer says `restart: required`.

A node without the controller role does the same when the row reaches it: under a service manager it stops with exit status 12, otherwise it logs the line. The answer for such a node, and for another controller, says `restart: on_node`.

### 13.4 Privileges stay the operator's

A role switched on does not grant itself privileges, and the service never gains any at runtime (ADR 0023): what a role needs from root is the installer's, run as root by the operator. Port 53 and UDP 67 and 547 are in the base unit (`CAP_NET_BIND_SERVICE`); the rest:

| Role | Needs | From the installer |
|---|---|---|
| `controller` | TCP 8443 (the API) and 8444 (the cluster port) | The firewall ports, at every installation |
| `dns` | TCP and UDP 53; on every address, systemd-resolved's stub listener off | The firewall ports, the stub listener off (unless `--keep-resolved-stub`) |
| `dhcp` | UDP 67 and 547; with a listener in direct mode (`[dhcp] listen` with `mode = "direct"`), broadcast replies on the link | The firewall ports; `deploy/systemd/dhcp-direct.conf` (`CAP_NET_RAW`, `AF_PACKET`) |
| `probe` | ARP and the raw scan methods ([dhcp.md](dhcp.md) section 14.5, [scanning.md](scanning.md)) | `deploy/systemd/probe.conf` (`CAP_NET_RAW`, `AF_PACKET`) |

Which roles the installer prepares follows the security profile ([SECURITY-PROFILES.md](SECURITY-PROFILES.md), "Installation"): outside Hardened every role, so that a role switched on here finds its privileges and its ports; under Hardened only the roles chosen at installation, and another one is prepared by an explicit rerun, `sudo bash install.sh --prepare --roles <roles>`. The firewall ports are opened on firewalld or ufw when one is active (the MSI on Windows adds its rules the same way); on Windows the raw methods need Npcap, which the MSI does not install ([deploy/windows/README.md](../deploy/windows/README.md)). `install.sh --check` reports what the prepared roles miss and changes nothing; `install.sh --prepare` sets it up after one question.

The installer records what it prepared in `prepared-roles` beside `tenko.toml` (`/etc/tenko/prepared-roles`, `%ProgramData%\Tenko\prepared-roles`): `key=value` lines `profile`, `roles`, `dropins`, `ports` and `firewall`. The file is root's (Administrators' on Windows) and the service only reads it, once at start; nothing in it is run. The node joins it with what it checks itself (on Linux, `CAP_NET_RAW` in the bounding and the effective set of its process) and reports every role as `prepared` (`prepared`, `missing`, `command`) in `GET /api/v1/system/status` (`node.prepared`) and in the answers of `/nodes/{id}/roles`. Without the file (a container, a node set up by hand, an older installer) nothing is reported.

A controller that runs a role needing `CAP_NET_RAW` on Linux without it carries the status warning `node.roles.privileges` (parameters `roles`, `dropins`, `capability` and `command`, the installer command that prepares it), and a running role the installer did not prepare carries `node.roles.unprepared` (parameters `roles`, `missing` and `command`). The answers of `/nodes/{id}/roles` carry the same findings when the stored set has such a role, so the web UI shows them under the editor before the restart. The findings refuse nothing: an administrator may switch on a role the machine is not prepared for, and the editor names what is missing and the command before the change is confirmed.

The `dns` role leaving a node whose host resolver the installer pointed at it (`--use-self`, recorded as `use_self` in `/etc/tenko/installer.state`) is the finding `node.roles.dns_resolver`: without the role the host resolves no names. Run the installer with `--reconfigure` and without `--use-self` first, or keep the role.

Only the node itself can tell its privileges and its installer's state, so these findings are those of the controller that answers, for its own node.

### 13.5 The web UI, the API and the command line

The node's panel on the nodes page, and the section "This controller" for the controller that serves the page, show the four roles as switches: the `controller` switch is read-only, a node without the controller role offers `probe` only, and a pin shows as a note with the editor read-only. For the controller that serves the page each role carries a label, Prepared or Not prepared, when the installer recorded what it prepared; switching on a role that is not prepared shows what it misses and the installer command, in the editor and in the confirmation. The editor is read-only for everyone but administrators, who see the labels too. The page's notes show the health rows `node.roles.privileges` and `node.roles.unprepared` of the status. Saving asks first, because the node restarts, then shows the node's state until it is back. While the controller has the probe role, in its stored set or in the set it runs, the section "This controller" also links to its scan configuration (`/nodes/{id}/scan`, [scanning.md](scanning.md) section 7.5). `GET /api/v1/system/status` lists the roles the node runs, the `probe` role of a controller included.

| Endpoint | Operation id | Authorization |
|---|---|---|
| `GET /api/v1/nodes/{id}/roles` | `get_node_roles` | `read` on the node. Returns an `ETag` once a set is stored |
| `PUT /api/v1/nodes/{id}/roles` | `put_node_roles` | `update` on the node: administrators. Body `{"roles": ["controller", "dns"]}`, `If-Match` optional |

The answer has `configured` (the stored set, else what the node runs), `running` (for the controller that answers), `stopped` (the roles the local stop of that controller's machine keeps off, section 13.6; left out when none), `stored`, `origin`, `revision`, `pinned`, `controller`, `restart` (`none`, `scheduled`, `required` or `on_node`), `findings` and `prepared` (for the controller that answers, when the installer recorded it; section 13.4). `tenko node roles show` prints `prepared` as one `machine` line per role.

```sh
tenko node roles show 1
tenko node roles set 1 --roles controller,dns,dhcp
```

`set` reads the roles first and sends their revision as `If-Match`, so a change made meanwhile is refused instead of overwritten. Both take `--json`.

### 13.6 Stopping a role on its machine

Root on the machine of a node keeps its `dns` or `dhcp` role off with the installer's root command, `/usr/local/sbin/tenko` ([ADR 0040](adr/0040-root-command-for-the-local-stop.md)), whatever `--roles`, the stored set or `tenko.toml` says:

```sh
sudo /usr/local/sbin/tenko dns shutdown   # stop dns on this machine until start lifts it
sudo /usr/local/sbin/tenko dns start      # lift the stop
sudo /usr/local/sbin/tenko dns restart    # restart the service, with every role it runs
```

The same three take `dhcp`. Give the full path: the default `secure_path` of `sudo` on RHEL and its compatibles does not search `/usr/local/sbin`, while Debian's and Ubuntu's do, and so does a root login shell (`sudo -i`).

| Verb | Does |
|---|---|
| `shutdown` | Adds the role to the stop and restarts a running service. A second `shutdown` changes nothing, and says that a service that started before the stop still runs the role until it restarts: the first call may have been broken off. The stop leaves the DHCP scopes as they are, so a `start` of `dhcp` on a node with that role serves every active one again: the command says so, the second time too, and where a scope is switched off. |
| `start` | Removes the role from the stop and restarts a running service. The role then runs if the node's role set has it (the Nodes page). |
| `restart` | Restarts a running service. Refused with exit status 2 and `node.local_stop.stopped` while the role is stopped. |

"A running service" includes one that is reloading. While the service is starting, the command waits until the start has ended, because a start in progress may have read the file already and a restart of an update's first start would switch the update back; it then restarts the service if it runs. A service that is stopped, stopping or failed is not started: the stop applies at its next start. Every restart counts toward the unit's start limit (five starts in 300 s, the service's own restarts included); when the service's state cannot be read or a restart fails, the command prints the service manager's own text, names `systemctl status tenko`, which shows whether the service runs, and `journalctl -u tenko`, and exits 1, and the stop it wrote stays. After the limit, `systemctl reset-failed tenko` and `systemctl start tenko` start the service again. Two calls at the same time take turns on the lock `/etc/tenko/.local-stop-lock` (root's, 0600), so neither loses the other's stop.

**Who can.** Only root (on Windows an elevated administrator, below). Another account gets exit status 2 and `node.local_stop.privilege` with the `sudo` form for the role verbs; every other call of `tenko` reaches the command line `/opt/tenko/cli/tenko` as that account, unchanged, because `/usr/local/sbin` comes before it on the `PATH` of ordinary users on some distributions. An account outside `tenko-cli` is told that the command line is for the members of that group, and a caller whose real and effective user ids differ is refused. As root the command runs nothing else: any other call is refused and names the two ways of ADR 0023, an account in `tenko-cli` or the client on a workstation. There is no `status` verb; the findings below and `cat /etc/tenko/local-stop` show the stop.

**The file.** The stop is `/etc/tenko/local-stop`, `root:root 0644` inside `/etc/tenko` (`root:tenko 0750`), one role name per line, `dns` or `dhcp`, and nothing else. It exists only while a role is stopped. The command replaces it in one step (a temporary file in `/etc/tenko`, mode 0644 before the rename) and removes it after the last `start`. The service account cannot write the file or its directory, and the service never writes it.

**At start.** The service reads the file once, after every other source of roles, and does not start a role it names; the line of the role's start step names the stop as the reason. The controller role, the API and the store start as usual. A file that cannot be trusted stops both `dns` and `dhcp`: an empty file, a blank line, a space or a carriage return, another word, more than 4 KiB, a path that is not a regular file, or a file or a directory that group or others may write. The command reads such a file the same way and says so. It changes nothing while group or others may write `/etc/tenko` or its lock is a symbolic link: remove the link, if there is one, and run the installer again, which repairs the directory. Fix or remove a file that cannot be trusted as root and restart the service, or run `start` for a role, which rewrites the file from what the command can read (both roles stopped).

**What the node reports.** A notice in `GET /api/v1/system/status` and a finding of the node's own answer of `GET /api/v1/nodes/{id}/roles`: `node.roles.stopped_locally` (Warning; parameters `roles`, `since`, the file's modification time, and `command`, what lifts the stop on this machine) or `node.roles.local_stop_unreadable` (Error; parameters `file` and `problem`). The answer's `running` leaves the stopped roles out and `stopped` lists them, so the roles editor does not wait for them after a change. The page of a scope, the lease list and the DHCP settings read `stopped` when the node refuses its DHCP report with `dhcp.node.not_dhcp`, and the DNS settings when it refuses its DNS report with `dns.node.not_dns`: they show the finding of the stop, which says who can start the role again, with which command, and for `dhcp` that every active scope then serves clients again. A stored set that names a stopped role starts nothing; a change that adds one restarts the service once, and the editor waits while `restart` is `scheduled`. A stop of the `dns` role on a host whose resolver the installer pointed at the node (`--use-self`) also raises `node.roles.dns_resolver` (section 13.4): the host resolves no names while the role is stopped.

**On Windows.** An administrator runs the MSI's `tenko.exe` in an elevated PowerShell:

```powershell
& "C:\Program Files\Tenko\tenko.exe" dns shutdown   # stop dns on this machine until start lifts it
& "C:\Program Files\Tenko\tenko.exe" dns start      # lift the stop
& "C:\Program Files\Tenko\tenko.exe" dns restart    # restart the service, with every role it runs
```

The verbs, the file's format, the messages and the exit statuses are those above, and the restart goes through the Service Control Manager: it waits for a start in progress to end, restarts the service `tenko` if it runs, and else, also when the start in progress fails, says that the stop applies at its next start. A failed restart exits 1, keeps the stop it wrote and names `Get-Service tenko`, which shows whether the service runs, `Start-Service tenko` for a stopped service and `Restart-Service tenko`, which applies the stop to a running one; the Application log (source `tenko`) has the reason. The file is `local-stop` beside the configuration the service was installed with: in the folder of the `--config` file that the Service Control Manager holds in the service's command line, which the MSI sets to `tenko.toml` in its configuration folder (`%ProgramData%\Tenko` unless `CONFIGFOLDER` moved it). The service reads the stop there, and the command finds the folder the same way, never from the caller's environment: when no service `tenko` is registered, or its command line names no `--config` file on a drive, the command refuses with exit status 2 and changes nothing. The MSI gives that folder SYSTEM and Administrators full control and Users read only, and the file inherits that list: the service account reads the stop and cannot change it. The service checks no access list on Windows: it relies on the list the installer gives the folder, and the command refuses a folder that another account owns or may write. A process that is not elevated, or whose elevation is not known or cannot be read, gets exit status 2, `node.local_stop.privilege` and the elevated form before the stop is read or written; when the elevation cannot be read, the line says so. An elevated run of a copy of `tenko.exe` that another account owns or may write, such as the one in the data directory, is refused with `exec.unsafe_owner`, and so is a configuration folder that another account owns or may write; that refusal says how to give the folder back to Administrators.

**A node you do not trust.** The stop binds a service that obeys it, and a compromised service does not obey a file it reads itself. To take a node you do not trust off the network, stop the whole service through the service manager: `systemctl stop tenko`, and `systemctl disable tenko` to keep it off across a reboot; on Windows `Stop-Service tenko`, and `Set-Service tenko -StartupType Disabled`.

## 14. What comes next

- **Slice 3.** Configuration flows from the controllers to `dns` and `dhcp` nodes as resumable deltas with a bandwidth cap (OPS-28). The update check joins the leader services of section 12.8, where the reconciler loop and the connector polling schedule run since the Slice 2 follow-ups.
- **The cluster on three machines.** The measurements of section 12.10 move to three VMs (WP3.8): M2 power cuts, M4 with 6 M record sets over 1 Gbit, M7 over two hosts, and the final runs of M1, M3 and M12.
- **The probe.** What comes next for the scanner of the probe is in [scanning.md](scanning.md#14-what-comes-next).
