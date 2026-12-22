# The lab round `security`

This directory holds the lab round `security` (layer 2 of
[`docs/plans/security-audit-plan.md`](../../docs/plans/security-audit-plan.md)): a check that
runs against the binary being released and leaves evidence with stable finding IDs. It looks
at the node from outside (the ports it answers on, its TLS, malformed traffic on the wire, what
its API answers without credentials, a passive web scan of the interface and the API) and
from the host (the systemd unit and the service account), the way the weekly lab smokes under
`deploy/compose/lab-*/` check behavior. It is development and measurement tooling and is out
of scope for security reports (`SECURITY.md`), like the other lab directories.

The round installs a **throwaway** node from the binary under test, as a user installs it
(`deploy/install.sh`), and checks it. Run it only on a machine you can discard: a CI runner or
a lab VM. It is not a scanner to point at a production node.

## Running it by hand

On any Linux host with systemd as PID 1 and Docker, as root:

```sh
sudo BINARY=/path/to/tenko-<version>-linux-x86_64 bash deploy/security/round.sh
```

Settings (environment):

| Variable | Meaning |
|---|---|
| `BINARY` | The `tenko` binary under test (required). Root must own the file and the directory that holds it, and nobody else may write either: `tenko` refuses to run as root otherwise (`exec.unsafe_owner`), and every `ad` row fails. Keep it under directories that only root can write. `sudo install -D -m 0755 -o root -g root <file> /opt/tenko-under-test/<file name>` makes such a copy, as the workflow does. |
| `ROWS` | The groups or rows to run, space separated (`"net tls"`, `"net.tcp unit"`); empty: every row of `round.sh`. |
| `PLANT` | `listener`: the node also serves DNS over HTTPS on port 443, a listener `net.tcp` and `net.listeners` must report. This is the plan's deliberate-failure run (SA3): the planted extra listener cannot be a metrics listener on `0.0.0.0`, because the configuration accepts the metrics listener only on loopback, so DoH on 443 stands in for it. `ad`: every row of the ad group must fail, each for its own reason (below). |
| `BUNDLE` | The `tar.gz` the evidence is packed into (default: a temporary file; the workflow sets it and encrypts it). |
| `KEEP` | `1`: leave the node installed and the work directory in place for hand tests. |
| `SOURCE` | A checkout of the source the binary was built from, for a binary built from another commit than the checkout that holds these scripts; the fuzz rows run that source's fuzz targets and seeds. Default: this checkout. The workflow sets it on a dispatch to the tag's tree. |

The scanner containers (`compose.yml`) talk to the node over a bridge network whose gateway
is the host, so they see it as another machine on the link would. Checks that need the host
(`ss`, `systemd-analyze`, `getent`) run on the host.

## The rows

One `PASS`, `FAIL` or `SKIP` line per row; a `SKIP` carries its reason. Each row also writes
one JSON line to the bundle (`rows.jsonl`): the row, the state, the duration, the tool and
version, and the paths of its raw output inside the bundle. The log of a CI run is public, so
only the row lines and counts reach it; the raw tool output, the node's journal and any crash
input go into the bundle, which the workflow encrypts with `age` before uploading. A round
that stops early still prints where (`round: stopped in <function>, line <n>`, the position
only), records the row that was running as failed, prints the counts and packs the bundle.
The dispatch input `reasons` (`SEC_PUBLIC_REASONS=1` by hand) is for rehearsing the round
against a throwaway node: it prints each failed row's one reason sentence after its line in
the log and the job summary, and is off by default because findings on a release are
disclosed through the report (section 4.6 of the plan).

| Row | Tool | Blocks | What it checks |
|---|---|---|---|
| `net.tcp` | nmap | yes | Only 53, 853 and 8443 (and 443 with `PLANT=listener`) are added on TCP by the install. |
| `net.udp` | nmap | yes | Only 53 is added on UDP; a port that turns `open\|filtered` fails. |
| `net.listeners` | ss (host) | yes | Every listening socket of a `tenko` process is on an expected address and port; a metrics listener, if any, only on loopback. |
| `net.cluster_port` | ss (host) | yes | 8444 is closed on a fresh node, opens when an enrollment token is created, and is closed again after the token is withdrawn and the node restarts ([`docs/cluster.md`](../../docs/cluster.md) section 7.2). A reporting sub-check: while the port is open it refuses an enrollment without a valid token. |
| `net.ipv6` | nmap | yes | The IPv6 surface is the IPv4 one: against a baseline scan of the host's IPv6 address before the install, as for `net.tcp`, the install adds on IPv6 no TCP port it did not add on IPv4 (`SKIP` without IPv6 on the scan network or when the baseline scan did not complete). |
| `tls.api` | testssl.sh | yes | The API's TLS is current: TLS 1.2/1.3 only, no weak cipher, the chain verifies against the internal CA, no finding of severity Medium or above except those in `rules/testssl-allow.txt`. |
| `tls.dot` | testssl.sh | yes | The same for DoT on 853 (its certificate is the round's lab CA). |
| `tls.headers` | curl | yes | `Strict-Transport-Security` is sent; a plain-HTTP request to the TLS port is not served. |
| `unit.exposure` | systemd-analyze | yes | The installed unit's exposure level is below 2.5. |
| `unit.account` | getent (host) | yes | The service account `tenko` has a `nologin` shell, no password, no `sudo`, `cron` or `at` entry, no lingering user manager and no supplementary group. |
| `fuzz.targets` | cargo-fuzz | yes | No in-process fuzz target crashes in the release budget (`fuzz/README.md`); a crash input goes into the bundle. The build and the fuzzers run as the account that started the round through `sudo`, with its nightly toolchain, not as root. |
| `fuzz.dns_wire` | `dnswire.py` | yes | The running node survives malformed DNS over UDP and TCP: every probe is answered, the unit does not restart, no panic in the journal, resident memory within 20 percent of the start. |
| `web.unauth` | `nodeapi.py` | yes | Every operation of the OpenAPI document the node serves that `rules/public-operations.txt` does not name (and each `setup-only` entry of it) answers 401 or 403 without a session or a token, with a placeholder for each path parameter; the operations the document declares public are exactly the list. An operation of a module the node was installed without is not served (404 `sys.route_not_found`) and passes. |
| `web.ui_baseline` | ZAP (`zap-baseline.py`) | no, reports | The ZAP baseline scan of the web interface: a one-minute spider from the start page and the passive rules, signed in as an account with the role `viewer`, with `rules/zap-baseline.tsv`; an alert of a `FAIL` rule fails the row, every alert of a `WARN` rule is a finding of the report. |
| `web.api_baseline` | ZAP (`zap-api-scan.py -S`) | no, reports | The ZAP API scan in safe mode (the import of the node's OpenAPI document and the passive rules, no active scan) with a scoped token of the role `viewer`, the same rule file. |
| `ad.update_unlisted` | `adkit.py` | yes | An unsigned dynamic update from an address that is not on the zone's update list is refused over UDP and TCP (REFUSED), writes nothing and is audited. Control: the same update from the listed address is applied, served and audited. |
| `ad.xfr_disallowed` | `adkit.py` | yes | AXFR and IXFR to an address that is not on the zone's transfer list are refused, audited and counted; AXFR over UDP is refused to the listed address too. Control: the listed address gets the whole zone over TCP. |
| `ad.mirror_token` | `adkit.py`, `nodeapi.py` | yes | A mirror's token gets 403 `auth.forbidden` on every operation of the served OpenAPI document that is not public, except its own push; its push to another mirror, from another address, with a repeated sequence, over 8 MiB or with an invalid lease is refused with its documented code, and plain HTTP is not served. Control: its own valid push answers 200. |

"Blocks" is SA-Q1 (b) of the plan: a failing blocking row stops the release; the two ZAP rows
are listed in `SEC_REPORTING_ROWS` (`lib.sh`) and report until their rule file has been
through two releases without a new finding of High or above, then they move to blocking in
the commit that removes them from that list. The ADR 0023 invariant rows (`priv.*`, SA6) are
added by a later package.

### The web rows

`web.sh` runs after the groups above it. At its start `nodeapi.py scan-access` creates what
the scanners use, through the API as the round's administrator: an account with the global
role `viewer` and a session of it for `web.ui_baseline`, and a scoped token of the
administrator with one grant of the role `viewer` for `web.api_baseline` (ADR 0015: `viewer`
is the narrowest role that reads the inventory; `auditor` reads only the audit log and the
system status, too little for a scan of the API). Every
request the API scan's import sends that would change something is therefore refused. At the
end of the group `nodeapi.py scan-revoke` revokes the token, ends the session, deletes the
account and checks that the token is refused. The values live in the round's private work
directory, reach the ZAP container through its environment (`ZAP_AUTH_HEADER_VALUE`, sent only
to the node's host), never its command line, and are masked as `<masked>` in every file of
the bundle before it is packed (`node/web-masking.txt` says how many files held one).

The test of `web.unauth` (SA4 of the plan) needs a build with one route's authentication
removed, which the round does not make itself. By hand, on a throwaway machine:

1. In `crates/tenko-api/src/routes/users.rs`, remove the line `Ctx(_ctx): Ctx,` from
   `list_roles` (`GET /api/v1/roles` then answers without a session).
2. Build the Linux binary (`TENKO_UI_STUB=1 cargo build --release -p tenko`) and run
   `sudo BINARY=<that binary> ROWS="web.unauth" bash deploy/security/round.sh`.
3. Expected: the round exits 1 (a blocking row failed) with this line in its log,

   ```text
   FAIL web.unauth         every operation outside the public list answers 401 or 403 without credentials
   ```

   and the row's reason in the bundle (`rows.jsonl`, `rows/web.unauth.log`) names the
   operation: `GET /api/v1/roles answered 200 (no code) without credentials`. If the route's
   `#[utoipa::path]` also gets `security()` (declared public), a second line names it:
   `declared public by the document but not in the list: GET /api/v1/roles`.

The walk itself was checked against a stand-in server that answers like the node (401 for
every operation, 404 `sys.route_not_found` for the modules that are off, one 429 first) with
`GET /api/v1/roles` answering 200: the row failed with exactly the lines above, in both
variants.

What the first dispatched run must show for the web rows: `PASS web.unauth` with the walk's
count line in `rows/web.unauth.log` reading `0 answered` (and the number of operations not
served equal to those of the DHCP and Discovery modules); both ZAP rows with a report
(`scan/zap-ui/zap-ui.json`, `scan/zap-api/zap-api.json`) and no `FAIL` rule raised, or a
finding to triage if one is; ZAP's requests carrying the scan's credential (authenticated
answers, 200, for the API's reads in `zap-api.json`, rather than 401 throughout); how many 429
answers the API scan's import met from the per-address limit (20 per second, a burst of 100);
`node/web-revoke.json` with `token_revoked` and `token_refused_after` true; and
`node/web-masking.txt` with no file removed.

### The Active Directory rows

`ad.sh` runs last: it sets every module in the node's `tenko.toml` and restarts it once, since
an operation of a module that is off answers 404 and not 403. Its clients are network
namespaces on a bridge of their own, `192.0.2.0/24` with the node at `.53`, so every request
has a real source address: `ad-trusted` holds the addresses the lists and the mirror name,
`ad-rogue` holds `.98` and `.99`. The group removes the namespaces and the bridge at its start
and when the round ends, `KEEP=1` included.

Each refusal has its control in the same row, so a node that refuses everything fails, and no
answer is never a refusal. In the walk of `ad.mirror_token` a 401 fails: the token was not
accepted, so the operation was not tested. The one operation with another answer is
`POST /integrations/certificate/renew`, which reads a client certificate and no token
(`TOKEN_ANSWERS` in `nodeapi.py`). The walk skips the mirror's own push and the operations that
both `rules/public-operations.txt` and the served document call public; its summary line says how
many it walked and how many it skipped, and 400 walked or fewer fail. `scan/ad.mirror_token.jsonl`
in the bundle holds every operation walked with its answer.

The rows are trusted after a planted round and a normal one with the same binary, each on its
own install:

```sh
sudo BINARY=<path> ROWS="ad" PLANT=ad SEC_PUBLIC_REASONS=1 bash deploy/security/round.sh
sudo BINARY=<path> ROWS="ad" SEC_PUBLIC_REASONS=1 bash deploy/security/round.sh
```

With `PLANT=ad`, `.99` is on the update list, `.98` is on the transfer list and the walk runs
with a viewer's token. All three rows must print `FAIL` with that cause in the reason, and the
walk's file must hold `GET /api/v1/system/modules` with 200.

## The rule files

`rules/` holds the files that turn a tool's raw output into a verdict. Change a rule only
with a reason in the file, as narrow as the tool allows.

- `rules/testssl-allow.txt`: testssl.sh finding ids the round pardons, one per line with the
  reason. Today: `BREACH` (the static web UI is Brotli-compressed but reflects no secret into
  a compressed response; the API's JSON is uncompressed) and the internal CA's missing CRL and
  OCSP (`cert_crlDistributionPoints`, `cert_ocspURL`, `cert_revocation`: the CA publishes
  neither by design, and a client pins the CA root).
- `rules/public-operations.txt`: the operations of the API that answer without a session or a
  token, `METHOD /path` as the OpenAPI document writes it, each with its reason: liveness and
  readiness, the setup flow (`GET` and `POST /setup`; the password check of the wizard is
  marked `setup-only`, since it is public only while setup is open), the sign-in steps
  (password, TOTP, recovery code, passkey), the languages of the sign-in page, node
  enrollment (the token in the body is the credential), integration enrollment (the code's
  proof in the headers is the credential), the internal CA's root, the root of the
  integration listener and the OpenAPI document; and, outside the API, the web interface's
  static files. `web.unauth` fails when the document's public operations and this list
  differ in either direction; `scripts/security-public-operations.test.mjs` checks the same
  against the committed document without a lab, so a new public operation without its entry
  fails in CI.
- `rules/zap-baseline.tsv`: ZAP's rule file (rule id, action, name, separated by tabs). `FAIL`
  for what the node's response headers and session cookie rule out, `WARN` for findings the
  triage reads, `IGNORE` only with the reason in the comment above it. Today's ignores:
  `10116` (ZAP is out of date: the image is pinned by digest on purpose), `10109` (the web
  interface is a single-page application by design; the alert only suggests the AJAX
  spider), and `10111`, `10112`, `10113` (informational alerts of ZAP's authentication
  helper that mark the sign-in request, the session cookie and a signed-in check, and name no
  weakness). A rule that is not listed is `WARN`, ZAP's default; every bundle carries ZAP's
  full rule list for its version (`scan/zap-ui/rules-default.tsv`).

## The report

`scripts/security-report.mjs` turns the bundle's JSON lines into the deterministic part of the
release report (`docs/security/README.md`): the layer 2 table, a finding per failed row with a
stable fingerprint, a finding per entry of a row's `findings` (the web rows: an operation that
answers without credentials, `unauth:answers:GET /api/v1/...`; a ZAP alert per plugin and path
template, `zap:10038:/api/v1/dns/zones/{id}`, with a content-hashed file of the web interface
as `index-{hash}.js`), the finding IDs carried over from the previous report, and the public
summary of SA-Q3 (b). The triage writes the judgment around it.

## The scanner images

`compose.yml` pins each scanner image by the digest of its multi-platform index, with the tag
beside it. A new version moves both the tag and the digest in one commit. Resolve a digest
with `docker buildx imagetools inspect <image>:<tag>`.
