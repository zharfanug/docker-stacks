#!/usr/bin/env bash
# Watchdog for one Wazuh indexer node in a cluster. Runs as the systemd
# service watchdog-wazuh-indexer@<STACK_NAME> (installed by deploy.sh).
#
# Works around OpenSearch bug #19150 (OpenSearch 2.19 in Wazuh 4.14.x, still
# open upstream): after the cluster loses its cluster manager and forms
# again, a primary shard can be left "not in primary mode". Its replica never
# finishes recovering and writes to that shard fail, until the node holding
# the primary restarts.
#
# Every minute, about this node only:
#   1. the cluster has a cluster manager and at least the nodes in CLUSTER_HOSTS
#   2. a replica is recovering from this node and stays at stage "init"
#   3. this node holds that shard's primary
#   4. a write that can never succeed (a version condition no document can
#      meet), routed to that shard, fails with "not in primary mode" instead
#      of a version conflict. Nothing is ever written.
# When all four hold for 5 minutes, it restarts this node's container,
# unless a guard says no:
#   - the file /stacks/<STACK_NAME>/watchdog.disabled exists
#   - cluster.routing.allocation.enable is not "all" (planned maintenance)
#   - a node of the cluster has been up less than 5 minutes (a restart is
#     under way somewhere; never two at once)
#   - this watchdog restarted the container less than 30 minutes ago
#   - 3 restarts in 24 hours: it halts. It exits with code 3 and the unit
#     stays failed (also after a reboot) until an admin checks the cluster,
#     removes /var/lib/watchdog-wazuh-indexer/<STACK_NAME>/halted and
#     restarts the unit.
#
# Logs go to the journal, one "event=..." line per event:
#   journalctl -t watchdog-wazuh-indexer -g 'event=(restart|halted)'
# Exit codes: 0 nothing to do (not 4.14.x, single node, INDEXER_WATCHDOG=no),
# 3 halted, anything else an error (systemd restarts the unit).
set -uo pipefail

NAME=${1:-}
DIR=${WATCHDOG_DIR:-/stacks/$NAME}
STATE=${WATCHDOG_STATE:-/var/lib/watchdog-wazuh-indexer/$NAME}
RUN=${WATCHDOG_RUN:-/run/watchdog-wazuh-indexer/$NAME}
INTERVAL=${WATCHDOG_INTERVAL:-60}
STUCK_SECONDS=${WATCHDOG_STUCK_SECONDS:-300}
MIN_UPTIME=${WATCHDOG_MIN_UPTIME:-300}
COOLDOWN=${WATCHDOG_COOLDOWN:-1800}
MAX_PER_DAY=${WATCHDOG_MAX_PER_DAY:-3}
JITTER=${WATCHDOG_JITTER:-30}
HALTED=3
PROBE_ID=watchdog-probe-never-written
# No document can have this primary term, so the conditional write always
# fails: with a version conflict on a healthy primary.
PROBE_TERM=9223372036854775807

# Journal priority prefixes (systemd reads them from the service's output).
info() { printf '<6>%s\n' "$*"; }
warn() { printf '<4>%s\n' "$*"; }
err() { printf '<3>%s\n' "$*"; }
now() { date +%s; }
pause() { sleep "$1"; }

# Logs a message once until the notes are cleared (avoids one line a minute).
note() {
  [ -e "$RUN/note.$1" ] && return 0
  : > "$RUN/note.$1"
  shift
  info "$*"
}

halt_hint() {
  printf 'action="check the cluster, then: rm %s && systemctl restart watchdog-wazuh-indexer@%s"' "$STATE/halted" "$NAME"
}

env_get() {
  sed -n "s/^[[:space:]]*$1=//p" "$DIR/.env" 2>/dev/null | tail -n 1 |
    sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# Reads the instance's settings; returns 1 if the watchdog has nothing to do.
load_config() {
  local v h hosts
  v=$(env_get WAZUH_VERSION)
  case $v in
    4.14.*) ;;
    *)
      info "event=inactive reason=\"WAZUH_VERSION=$v is not 4.14.x; this works around an OpenSearch 2.19 bug, check whether the new version still needs it\""
      return 1
      ;;
  esac
  if [ "$(env_get INDEXER_WATCHDOG)" = no ]; then
    info 'event=inactive reason="INDEXER_WATCHDOG=no"'
    return 1
  fi
  EXPECTED=0
  IFS=, read -r -a hosts <<< "$(env_get CLUSTER_HOSTS)"
  for h in "${hosts[@]}"; do
    h=${h//[[:space:]]/}
    [ -z "$h" ] || EXPECTED=$((EXPECTED + 1))
  done
  if [ "$EXPECTED" -eq 0 ]; then
    info 'event=inactive reason="no CLUSTER_HOSTS (single node)"'
    return 1
  fi
  PORT=$(env_get INDEXER_PORT)
  PORT=${PORT:-9200}
  HOST=$(env_get INDEXER_BIND)
  if [ -z "$HOST" ] || [ "$HOST" = 0.0.0.0 ]; then HOST=127.0.0.1; fi
  CERTS=$DIR/config/certs
  # Check the certificate against a name it holds (first DNS name; "*" of a
  # wildcard replaced by the instance name), as deploy.sh does.
  TLS_NAME=$(openssl x509 -in "$CERTS/indexer.pem" -noout -ext subjectAltName 2>/dev/null |
    tail -n +2 | tr ',' '\n' | sed -n 's/^ *DNS://p' | head -n 1)
  TLS_NAME=${TLS_NAME/#\*/$NAME}
  TLS_NAME=${TLS_NAME:-$HOST}
}

# api PATH [curl options]: REST call to this node as the admin certificate.
api() {
  local path=$1
  shift
  curl -s -m 30 --cacert "$CERTS/root-ca.pem" --cert "$CERTS/admin.pem" --key "$CERTS/admin-key.pem" \
    --connect-to "$TLS_NAME:$PORT:$HOST:$PORT" "$@" "https://$TLS_NAME:$PORT/$path" 2>/dev/null
}

# Number of nodes in the cluster; empty without a cluster manager.
cluster_nodes() {
  api '_cluster/health?filter_path=number_of_nodes' | sed -n 's/.*"number_of_nodes":\([0-9]*\).*/\1/p'
}

cluster_complete() {
  local n
  n=$(cluster_nodes)
  [ -n "$n" ] && [ "$n" -ge "$EXPECTED" ]
}

# True if shard allocation is not restricted (persistent or transient).
allocation_all() {
  local s
  s=$(api '_cluster/settings?flat_settings=true')
  [ -n "$s" ] || return 1
  ! grep -o '"cluster.routing.allocation.enable":"[a-z_]*"' <<< "$s" | cut -d'"' -f4 | grep -qvx all
}

# "index shard" of each replica stuck at recovery stage init from a primary
# on this node.
candidates() {
  local shards rec
  shards=$(api '_cat/shards?h=index,shard,prirep,state,node') || return 1
  rec=$(api '_cat/recovery?active_only=true&h=index,shard,stage,source_node,type') || return 1
  REC=$rec awk -v me="$NAME" '
    BEGIN {
      n = split(ENVIRON["REC"], lines, "\n")
      for (i = 1; i <= n; i++) {
        split(lines[i], f, " ")
        if (f[3] == "init" && f[4] == me && f[5] == "peer") init[f[1] " " f[2]] = 1
      }
    }
    $3 == "p" && $4 == "STARTED" && $5 == me { prim[$1 " " $2] = 1 }
    $3 == "r" && $4 == "INITIALIZING" { repl[$1 " " $2] = 1 }
    END { for (k in repl) if ((k in prim) && (k in init)) print k }' <<< "$shards" | sort
}

# probe INDEX SHARD: "confirmed" (not in primary mode), "healthy" or "unknown".
probe() {
  local idx=$1 sh=$2 i s="" r
  for i in $(seq 0 999); do
    s=$(api "$idx/_search_shards?routing=wd$i" | grep -o '"shard":[0-9]*' | head -n 1 | cut -d: -f2)
    [ -n "$s" ] || break
    [ "$s" = "$sh" ] && break
  done
  if [ "$s" != "$sh" ]; then
    echo unknown
    return
  fi
  r=$(api "$idx/_doc/$PROBE_ID?routing=wd$i&if_seq_no=0&if_primary_term=$PROBE_TERM&pipeline=_none&timeout=5s" \
    -X PUT -H 'Content-Type: application/json' -d '{}')
  case $r in
    *shard_not_in_primary_mode_exception*) echo confirmed ;;
    *version_conflict_engine_exception*) echo healthy ;;
    *) echo unknown ;;
  esac
}

# Forgets stuck shards and one-time notes.
clear_state() {
  if [ -s "$RUN/stuck" ]; then
    info "event=recovered shards=$(awk '{printf "%s%s/%s", sep, $1, $2; sep=","}' "$RUN/stuck")${1:+ reason=\"$1\"}"
  fi
  rm -f "$RUN/stuck" "$RUN"/note.*
}

# restart_node TIME SHARDS SINCE: restarts the container unless a guard says
# no; returns $HALTED when it gives up.
restart_node() {
  local t=$1 keys=$2 since=$3 last count up k still=""
  if [ -e "$STATE/halted" ]; then
    err "event=halted shards=$keys reason=\"$MAX_PER_DAY restarts in 24 hours\" $(halt_hint)"
    return $HALTED
  fi
  last=$(tail -n 1 "$STATE/restarts" 2>/dev/null)
  if [ -n "$last" ] && [ $((t - last)) -lt "$COOLDOWN" ]; then
    note cooldown "event=waiting shards=$keys reason=\"restarted $((t - last))s ago, cooldown ${COOLDOWN}s\""
    return 0
  fi
  count=$(awk -v s=$((t - 86400)) '$1 >= s' "$STATE/restarts" 2>/dev/null | wc -l)
  if [ "$count" -ge "$MAX_PER_DAY" ]; then
    echo "$t" > "$STATE/halted"
    err "event=halted shards=$keys restarts_24h=$count reason=\"stopped acting after $count restarts in 24 hours\" $(halt_hint)"
    return $HALTED
  fi
  # Random delay, then check again: never restart two nodes at once.
  pause $((RANDOM % (JITTER + 1)))
  if ! cluster_complete; then
    info "event=waiting shards=$keys reason=\"the cluster lost a node meanwhile\""
    return 0
  fi
  up=$(api '_cat/nodes?h=uptime&time=s' | sed 's/s$//' | sort -n | head -n 1)
  up=${up%.*}
  if [ -z "$up" ] || [ "$up" -lt "$MIN_UPTIME" ]; then
    note uptime "event=waiting shards=$keys reason=\"a node has been up only ${up:-?}s, waiting until every node is up ${MIN_UPTIME}s\""
    return 0
  fi
  while read -r k; do
    [ -n "$k" ] || continue
    # shellcheck disable=SC2086
    [ "$(probe $k)" = confirmed ] && still+="${still:+,}${k/ //}"
  done <<< "$(awk '{print $1, $2}' "$RUN/stuck")"
  if [ -z "$still" ]; then
    clear_state "recovered before the restart"
    return 0
  fi
  echo "$t" >> "$STATE/restarts"
  warn "event=restart container=$NAME shards=$still stuck_for=$((t - since))s restarts_24h=$((count + 1))/$MAX_PER_DAY reason=\"primary on this node not in primary mode (OpenSearch #19150)\""
  auditctl -m "watchdog-wazuh-indexer: event=restart container=$NAME shards=$still" >/dev/null 2>&1 || true
  if docker restart "$NAME" >/dev/null 2>&1; then
    warn "event=restarted container=$NAME"
  else
    err "event=restart_failed container=$NAME reason=\"docker restart failed\""
  fi
  rm -f "$RUN/stuck" "$RUN"/note.*
}

# One check; returns $HALTED when the watchdog gives up.
step() {
  local t k first oldest="" new="" keys=""
  t=$(now)
  if [ -e "$DIR/watchdog.disabled" ]; then
    clear_state "disabled by $DIR/watchdog.disabled"
    return 0
  fi
  if ! cluster_complete; then
    clear_state "cluster incomplete or without a cluster manager"
    return 0
  fi
  if ! allocation_all; then
    clear_state "cluster.routing.allocation.enable is not all"
    return 0
  fi
  while read -r k; do
    [ -n "$k" ] || continue
    # shellcheck disable=SC2086
    [ "$(probe $k)" = confirmed ] || continue
    first=$(awk -v k="$k" '$1 " " $2 == k {print $3}' "$RUN/stuck" 2>/dev/null)
    if [ -z "$first" ]; then
      first=$t
      warn "event=stuck shard=${k/ //} restart_in=${STUCK_SECONDS}s reason=\"replica stuck recovering, primary on this node not in primary mode\""
    fi
    new+="$k $first"$'\n'
    keys+="${keys:+,}${k/ //}"
    if [ -z "$oldest" ] || [ "$first" -lt "$oldest" ]; then oldest=$first; fi
  done <<< "$(candidates)"
  if [ -z "$new" ]; then
    clear_state
    return 0
  fi
  [ "$new" = "$(cat "$RUN/stuck" 2>/dev/null)"$'\n' ] || printf '%s' "$new" > "$RUN/stuck"
  if [ $((t - oldest)) -ge "$STUCK_SECONDS" ]; then
    restart_node "$t" "$keys" "$oldest"
    return
  fi
}

main() {
  if [ -z "$NAME" ]; then
    err 'event=error reason="usage: watchdog.sh STACK_NAME"'
    exit 2
  fi
  mkdir -p "$STATE" "$RUN"
  load_config || exit 0
  if [ -e "$STATE/halted" ]; then
    err "event=halted reason=\"halted earlier, still not cleared\" $(halt_hint)"
    exit $HALTED
  fi
  info "event=start nodes_expected=$EXPECTED stuck_after=${STUCK_SECONDS}s"
  while true; do
    pause "$INTERVAL"
    load_config > /dev/null || {
      load_config
      exit 0
    }
    step
    [ $? -ne $HALTED ] || exit $HALTED
  done
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
