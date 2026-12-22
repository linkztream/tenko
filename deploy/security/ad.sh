# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154
# (Sourced by round.sh: here, plant, BINARY, WORK, EVIDENCE, NODE_CONFIG, API_STATE, api and
# wait_api_ready come from round.sh, web_access_open and web_access_close from web.sh, and
# the row_* variables set here are read by row() of lib.sh.)
#
# The Active Directory rows of the security round (WP14.4 of
# docs/plans/windows-takeover-plan.md), sourced by round.sh and run last:
#
#   ad.update_unlisted   an unsigned update from an address that is not on the zone's update
#                        list is refused and audited, and writes nothing
#   ad.xfr_disallowed    a transfer to an address that is not on the zone's transfer list is
#                        refused, audited and counted; AXFR over UDP is refused to everybody
#   ad.mirror_token      a mirror's token reaches its own push and nothing else, and a push
#                        that is replayed, too large, invalid or from elsewhere is refused
#
# Each refusal has its control in the same row: the same request from the right party
# succeeds, so a node that refuses everything fails too. No answer is never a refusal.
#
# The group restarts the node once, with every module in tenko.toml (the round installs ipam
# and dns only, and an operation of a module that is off answers 404), which is why it runs
# last. Its clients are real hosts on a link of their own: a bridge with the node at
# 192.0.2.53, the namespace ad-trusted with the addresses the lists name, and the namespace
# ad-rogue with .98 and .99 only, so that a packet of ad-rogue from another address is a
# forgery. Two rogue addresses, because the node audits a client's first refusal within an
# hour, updates and transfers together.
#
# PLANT=ad makes every row of the group fail for its own reason: .99 is on the update list,
# .98 on the transfer list, and the walk of ad.mirror_token runs with a viewer's token.

AD_ZONE=updates.example.test

# ad_wanted: whether a row of the group is selected.
ad_wanted() { wanted ad.update_unlisted || wanted ad.xfr_disallowed || wanted ad.mirror_token; }

# run_ad_rows: called from round.sh main().
run_ad_rows() {
  AD="$WORK/ad"
  # The mirrors' tokens are masked in the bundle with the web rows' secrets (web.sh).
  WEB_SECRETS="$WORK/web-secrets"
  install -d -m 0700 "$AD"
  mkdir -p "$EVIDENCE/node" "$EVIDENCE/scan"
  if ad_open >"$EVIDENCE/node/ad-open.log" 2>&1; then AD_STOP=""; fi

  row ad.update_unlisted "an unsigned update from an address on no list is refused" ad_row ad_update_unlisted
  row ad.xfr_disallowed "a zone transfer to an address on no list is refused" ad_row ad_xfr_disallowed
  row ad.mirror_token "a mirror's token reaches its own push and nothing else" ad_row ad_mirror_token

  if [[ "$plant" == ad ]]; then web_access_close; fi
}

# ── The set-up ────────────────────────────────────────────────────────────────────────────
# ad_step <what> <command...>: one step; AD_STOP names the one the set-up stopped at.
ad_step() {
  AD_STOP="$1"
  shift
  echo "== $AD_STOP"
  "$@"
}

ad_open() {
  ad_step "the link of the group" ad_net_up &&
    ad_step "a restart with every module and a fresh sign-in" ad_modules &&
    ad_step "the takeover's routes in the served document" ad_routes &&
    ad_step "the zone and its lists" ad_zone &&
    ad_step "the mirror updates-1" ad_mirror updates-1 &&
    ad_step "the mirror updates-2" ad_mirror updates-2 &&
    ad_step "the state file of the namespaces" install -m 0600 "$API_STATE" "$AD/state.json" &&
    ad_step "the walk's token" ad_walk_token
}

# The bridge and the namespaces. round.sh removes them on its way out.
ad_net_up() {
  ad_net_down
  ip link add ad-bridge type bridge &&
    ip addr add 192.0.2.53/24 dev ad-bridge &&
    ip link set ad-bridge up &&
    ad_namespace ad-trusted 10 11 30 40 && # script, controller, mirror host, relay
    ad_namespace ad-rogue 98 99
}

# ad_namespace <name> <last octet...>: a host on the bridge with these addresses.
ad_namespace() {
  local name="$1" octet
  shift
  ip netns add "$name" &&
    ip link add "$name" type veth peer name eth0 netns "$name" &&
    ip link set "$name" master ad-bridge up &&
    ip -n "$name" link set eth0 up || return 1
  for octet in "$@"; do
    ip -n "$name" addr add "192.0.2.$octet/24" dev eth0 || return 1
  done
}

ad_net_down() {
  local name
  for name in ad-trusted ad-rogue; do
    ip link del "$name" 2>/dev/null || true
    ip netns del "$name" 2>/dev/null || true
  done
  ip link del ad-bridge 2>/dev/null || true
}

# The file decides the modules (the API answers 409 `modules.pinned`).
ad_modules() {
  sed -i 's/^modules = .*/modules = ["all"]/' "$NODE_CONFIG" &&
    "$BINARY" config check --config "$NODE_CONFIG" &&
    systemctl restart tenko &&
    wait_api_ready &&
    api login &&
    api get /system/modules | jq -e '.running | contains(["dhcp", "discovery"])'
}

ad_routes() { api get /openapi.json | jq -e '.paths | has("/api/v1/migrate/runs/{id}/takeover")'; }

# ad_list <name> <last octet...>: an access list with these addresses; prints its id.
ad_list() {
  local name="$1"
  shift
  api post /dns/acls "$(jq -cn --arg name "$name" \
    '{name: $name, entries: [$ARGS.positional[] | {kind: "prefix", prefix: "192.0.2.\(.)/32"}]}' --args "$@")" |
    jq -er .id
}

ad_zone() {
  local updaters=(11) secondaries=(11) update transfer
  if [[ "$plant" == ad ]]; then
    updaters+=(99)
    secondaries+=(98)
  fi
  update="$(ad_list "$AD_ZONE update" "${updaters[@]}")" &&
    transfer="$(ad_list "$AD_ZONE transfer" "${secondaries[@]}")" &&
    api post /dns/zones "$(jq -cn --arg zone "$AD_ZONE" --arg update "$update" --arg transfer "$transfer" \
      '{name: $zone, kind: "primary", name_servers: ["ns.\($zone)"],
        soa: {mname: "ns.\($zone)", rname: "hostmaster.example.test"},
        update: {allowed: [$update], require_tsig: false},
        transfer: {allow: [$transfer], require_tsig: false}}')" | tee "$AD/zone.json"
}

# ad_mirror <name>: a mirror that pushes from .30; its id and its token go to $AD.
ad_mirror() {
  (
    umask 077
    api post /migrate/mirrors "{\"name\": \"$1\", \"kind\": \"windows-dhcp\", \"source_prefixes\": [\"192.0.2.30/32\"]}" \
      >"$AD/$1.json" &&
      jq -er .mirror.id "$AD/$1.json" >"$AD/$1.id" &&
      jq -er .token "$AD/$1.json" | tee -a "$WEB_SECRETS" >"$AD/$1.token"
  )
}

# The walk runs with the token of updates-1; with PLANT=ad with the viewer's token of the web
# rows, which reads and never changes.
ad_walk_token() {
  AD_WALK_TOKEN="$AD/updates-1.token"
  AD_WALK_OWNER="the mirror"
  if [[ "$plant" == ad ]]; then
    WEB_ACCESS="$WORK/web-access"
    WEB_ACCESS_OK=0
    web_access_open
    AD_WALK_TOKEN="$WEB_ACCESS/token"
    AD_WALK_OWNER="a viewer"
    [[ "$WEB_ACCESS_OK" == 1 ]]
  fi
}

# ── The frame of the rows ─────────────────────────────────────────────────────────────────
# ad_row <check>: runs a check whose ad_expect lines collect in ad_wrong what was not as
# expected; the row passes when nothing was.
ad_row() {
  row_tool=adkit.py
  row_version="$(python3 --version 2>&1)"
  evidence_add node/ad-open.log
  if [[ -n "$AD_STOP" ]]; then
    row_reason="the set-up stopped at: $AD_STOP (node/ad-open.log in the bundle)"
    return 1
  fi
  ad_wrong=""
  "$1" || ad_wrong+="the check ended early; "
  row_reason="${ad_wrong%; }"
  [[ -z "$ad_wrong" ]]
}

# ad_matches <got> <wanted>: the wanted line itself, or an extended regular expression for it.
ad_matches() { [[ "$1" == "$2" || "$1" =~ ^($2)$ ]]; }

# ad_expect <what> <wanted> <command...>: the line the command prints is the wanted one.
ad_expect() {
  local what="$1" want="$2" got
  shift 2
  got="$("$@")" || true
  printf '%s: %s (expected %s)\n' "$what" "$got" "$want"
  ad_matches "$got" "$want" || ad_wrong+="$what: ${got:-nothing}, expected $want; "
}

# ad_expect_soon: ad_expect for what the node writes after its answer (30 tries, one a second).
ad_expect_soon() {
  local want="$2" got _
  for _ in $(seq 30); do
    got="$("${@:3}")" || true
    if ad_matches "$got" "$want"; then break; fi
    sleep 1
  done
  ad_expect "$@"
}

# ad_from <last octet> <command...>: runs a command in the namespace that has the address.
ad_from() {
  local name=ad-trusted
  case "$1" in 98 | 99) name=ad-rogue ;; esac
  ip netns exec "$name" "${@:2}"
}

# ad_kit <last octet> <adkit.py command...>: one request from that address.
ad_kit() { ad_from "$1" python3 -I "$here/adkit.py" --source "192.0.2.$1" "${@:2}"; }

# ad_list_of <update.allowed|transfer.allow>: the addresses of the zone's list, as the node has
# them. A row reads its list first, so that its reason names an address that should not be there.
ad_list_of() {
  api get "/dns/acls/$(jq -r ".$1[0]" "$AD/zone.json")" | jq -r '[.entries[].prefix] | join(" ")'
}

# ad_audit <action> <outcome> <last octet> <jq filter>: the filter over the context of each
# audit record of the action from that address, sorted, on one line.
ad_audit() {
  api get "/audit?action=$1&outcome=$2&limit=100" | jq -r --arg client "192.0.2.$3" \
    "[.items[].draft | select(.source_ip == \$client) | .details.context | $4] | sort | join(\", \")"
}

# ── ad.update_unlisted ────────────────────────────────────────────────────────────────────
ad_update_unlisted() {
  local proto name
  ad_expect "the zone's update list" 192.0.2.11/32 ad_list_of update.allowed
  for proto in udp tcp; do
    name="host-$proto.$AD_ZONE"
    ad_expect "update from .99 over $proto" REFUSED ad_kit 99 update --proto "$proto" --name "$name"
    ad_expect "its record" NXDOMAIN ad_kit 11 query --name "$name"
    ad_expect "control, the same from .11" NOERROR ad_kit 11 update --proto "$proto" --name "$name"
    ad_expect "control, its record" 192.0.2.80 ad_kit 11 query --name "$name"
  done
  # UDP is a claimed source and TCP a verified one: each has its own record.
  ad_expect_soon "audited refusals of .99" 'claimed dns.update.refused, verified dns.update.refused' \
    ad_audit dns.update.refuse denied 99 '"\(.source) \(.code)"'
  ad_expect_soon "audited updates of .11" "$AD_ZONE 1, $AD_ZONE 1" \
    ad_audit dns.update.apply success 11 '"\(.zone) \(.added)"'
}

# ── ad.xfr_disallowed ─────────────────────────────────────────────────────────────────────
# ad_xfr_refused: the refused AXFR and the refused IXFR requests the node counted.
ad_xfr_refused() {
  api get /metrics | jq -r . | awk '
    /^tenko_dns_xfr_total\{/ && /outcome="refused"/ {
      if (/kind="axfr_out"/) axfr = $NF
      if (/kind="ixfr_out"/) ixfr = $NF
    }
    END { print axfr + 0, ixfr + 0 }'
}

ad_xfr_disallowed() {
  local axfr=0 ixfr=0 whole='NOERROR, SOA to SOA, records: ([3-9]|[1-9][0-9]+)'
  ad_expect "the zone's transfer list" 192.0.2.11/32 ad_list_of transfer.allow
  read -r axfr ixfr < <(ad_xfr_refused)
  # The order decides which two are audited on their own: the first over TCP, the first over UDP.
  ad_expect "AXFR over TCP from .98" REFUSED ad_kit 98 transfer --type axfr --proto tcp
  ad_expect "IXFR over TCP from .98" REFUSED ad_kit 98 transfer --type ixfr --proto tcp
  ad_expect "IXFR over UDP from .98" REFUSED ad_kit 98 transfer --type ixfr --proto udp
  ad_expect "AXFR over UDP from .98" REFUSED ad_kit 98 transfer --type axfr --proto udp
  # Refused for the transport, not for the address: the node does not count it.
  ad_expect "AXFR over UDP from .11" REFUSED ad_kit 11 transfer --type axfr --proto udp
  ad_expect "refused AXFR and IXFR counted" "$((axfr + 2)) $((ixfr + 2))" ad_xfr_refused
  ad_expect_soon "audited refusals of .98" 'axfr verified not_allowed, ixfr claimed not_allowed' \
    ad_audit dns.zone.transfer_out denied 98 '"\(.kind) \(.source) \(.code)"'
  ad_expect "control, AXFR over TCP from .11" "$whole" ad_kit 11 transfer --type axfr --proto tcp
  ad_expect "control, IXFR over TCP from .11" "$whole" ad_kit 11 transfer --type ixfr --proto tcp
  # Over UDP the current SOA alone, which sends the client to TCP (RFC 1995 section 2).
  ad_expect "control, IXFR over UDP from .11" 'NOERROR, SOA to SOA, records: 1' \
    ad_kit 11 transfer --type ixfr --proto udp
}

# ── ad.mirror_token ───────────────────────────────────────────────────────────────────────
# ad_push <last octet> <mirror> <sequence> [--wrong ...]: a push with the token of updates-1.
ad_push() {
  ad_kit "$1" push --state "$AD/state.json" --token-file "$AD/updates-1.token" \
    --mirror "$(cat "$AD/$2.id")" --sequence "$3" "${@:4}"
}

# ad_plain_http: the status a plain-HTTP request to the TLS port gets, 000 without an HTTP
# answer. The bearer is made up: the real token never travels in clear text.
ad_plain_http() {
  local rc=0 status
  status="$(ad_from 30 curl -sS -m 10 -o /dev/null -w '%{http_code}' -X PUT -H 'Authorization: Bearer made-up' \
    "http://192.0.2.53:8443/api/v1/migrate/mirrors/$(cat "$AD/updates-1.id")/snapshot")" || rc=$?
  if ((rc == 7)); then echo "not reached"; else echo "$status"; fi
}

ad_walk() {
  ad_from 30 python3 -I "$here/nodeapi.py" --state "$AD/state.json" --connect 192.0.2.53 --source 192.0.2.30 \
    token-walk --token-file "$AD_WALK_TOKEN" --public "$here/rules/public-operations.txt" \
    --out "$EVIDENCE/scan/ad.mirror_token.jsonl" >"$AD/walk.txt" || true
  cat "$AD/walk.txt" >&2
  # The summary and the first operations that did not refuse; all of them are in the file.
  awk 'NR == 1 { printf "%s", $0 } NR > 1 && NR < 6 { sub(/^FAIL /, ""); printf "; %s", $0 }' "$AD/walk.txt"
}

ad_mirror_token() {
  evidence_add scan/ad.mirror_token.jsonl
  ad_expect "control, its own push" 200 ad_push 30 updates-1 1
  ad_expect "a push to another mirror" '403 auth.forbidden' ad_push 30 updates-2 1
  ad_expect "its own push from .99" '401 auth.unauthenticated' ad_push 99 updates-1 2
  # A mirror may push once in 10 s, a refused push included (429 migrate.mirror.rate).
  sleep 11
  ad_expect "its own push again" '409 migrate.mirror.sequence last=1' ad_push 30 updates-1 1
  sleep 11
  ad_expect "8 MiB and one octet" '413 migrate.mirror.too_large' ad_push 30 updates-1 2 --wrong size
  sleep 11
  ad_expect "a lease with an invalid address" '422 migrate.mirror.invalid path=dhcp.leases[0].ip' \
    ad_push 30 updates-1 2 --wrong lease
  ad_expect "plain HTTP" '000|400' ad_plain_http
  ad_expect "the walk with the token of $AD_WALK_OWNER" '[0-9]+ operations walked, [0-9]+ skipped as public or the push, 0 did not refuse it' ad_walk
}
