#!/usr/bin/env bash
# Tests for watchdog.sh: the REST API, docker, the clock and sleep are stubs.
#   bash stacks/wazuh-indexer/tests/watchdog.test.sh
#
# ShellCheck can't follow this file's test style:
# SC2016 SC2034  ok() evals its single-quoted check, so "$var" there is
#                expanded later and the variables it reads are used
# SC2030 SC2031  out=$(...; T=...; step) changes T only inside that
#                subshell on purpose, to keep each case separate
# SC2218         step comes from watchdog.sh; a fake step() is defined at
#                the end for the main-loop cases
# SC2317         stub functions (docker, api, now, ...) are called by
#                watchdog.sh, not by this file
# shellcheck disable=SC2016,SC2034,SC2030,SC2031,SC2218,SC2317
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
export WATCHDOG_DIR=$TMP/stack WATCHDOG_STATE=$TMP/state WATCHDOG_RUN=$TMP/run
mkdir -p "$WATCHDOG_DIR" "$WATCHDOG_STATE" "$WATCHDOG_RUN"
set -- wdl03
# shellcheck source=/dev/null
. "$HERE/../watchdog.sh"
set +e

pass=0 fail=0
ok() { if eval "$2"; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: $1"; fi; }

# --- stubs -------------------------------------------------------------------
T=1000000
now() { echo "$T"; }
pause() { :; }
auditctl() { :; }
RESTARTS=0
docker() { [ "$1" = restart ] && RESTARTS=$((RESTARTS + 1)); }
NODES=3 ALLOC='' UPTIMES=$'900s\n950s\n1000s' PROBES=() PROBE_DEFAULT=confirmed
SHARDS='' REC=''
# probe() runs in a subshell: count its calls in a file.
probe_calls() { cat "$TMP/probe_calls" 2>/dev/null || echo 0; }
api() {
  case $1 in
    _cluster/health*) [ -n "$NODES" ] && echo "{\"number_of_nodes\":$NODES}" || echo '{"error":{"type":"cluster_manager_not_discovered_exception"}}' ;;
    _cluster/settings*) echo "{\"persistent\":{$ALLOC},\"transient\":{}}" ;;
    _cat/shards*) printf '%s\n' "$SHARDS" ;;
    _cat/recovery*) printf '%s\n' "$REC" ;;
    _cat/nodes*) printf '%s\n' "$UPTIMES" ;;
    */_search_shards*)
      local n=${1##*routing=wd}
      echo "{\"nodes\":{},\"indices\":{},\"shards\":[[{\"state\":\"STARTED\",\"primary\":true,\"shard\":$((n % 3))}]]}"
      ;;
    */_doc/*)
      local c
      c=$(probe_calls)
      local p=${PROBES[$c]:-$PROBE_DEFAULT}
      echo $((c + 1)) > "$TMP/probe_calls"
      case $p in
        confirmed) echo '{"error":{"type":"retry_on_primary_exception","caused_by":{"type":"shard_not_in_primary_mode_exception"}}}' ;;
        healthy) echo '{"error":{"type":"version_conflict_engine_exception"}}' ;;
        *) echo '{"error":{"type":"cluster_block_exception"}}' ;;
      esac
      ;;
  esac
}
api_stub() { :; }
eval "$(declare -f api | sed '1s/^api /api_stub /')"
EXPECTED=3

# The 2a layout: shard 1's primary on wdl03 (this node), replica stuck on wdl01.
STUCK_SHARDS='idx 0 p STARTED wdl01
idx 0 r STARTED wdl02
idx 1 p STARTED wdl03
idx 1 r INITIALIZING wdl01
idx 2 p STARTED wdl02
idx 2 r STARTED wdl03'
STUCK_REC='idx 1 init wdl03 peer'
HEALTHY_SHARDS=${STUCK_SHARDS/idx 1 r INITIALIZING wdl01/idx 1 r STARTED wdl01}

reset() {
  T=1000000 NODES=3 ALLOC='' UPTIMES=$'900s\n950s\n1000s' PROBES=() PROBE_DEFAULT=confirmed RESTARTS=0
  SHARDS=$STUCK_SHARDS REC=$STUCK_REC
  rm -rf "${WATCHDOG_STATE:?}"/* "${WATCHDOG_RUN:?}"/* "$WATCHDOG_DIR/watchdog.disabled" "$TMP/probe_calls"
}
# run_for SECONDS: a check every 60 s (output discarded unless DEBUG is set).
run_for() {
  local end=$((T + $1))
  while [ "$T" -le "$end" ]; do
    if [ -n "${DEBUG:-}" ]; then step; else step > /dev/null 2>&1; fi
    T=$((T + 60))
  done
}

# --- candidates ----------------------------------------------------------------
reset
ok "candidate: replica init, primary here" '[ "$(candidates)" = "idx 1" ]'
REC='idx 1 index wdl03 peer'
ok "not a candidate: recovery past init" '[ -z "$(candidates)" ]'
REC='idx 1 init wdl02 peer'
ok "not a candidate: recovering from another node" '[ -z "$(candidates)" ]'
REC='idx 1 init wdl03 existing_store'
ok "not a candidate: not a peer recovery" '[ -z "$(candidates)" ]'
reset
SHARDS=${STUCK_SHARDS/idx 1 p STARTED wdl03/idx 1 p STARTED wdl02}
ok "not a candidate: primary on another node" '[ -z "$(candidates)" ]'
reset
SHARDS=$HEALTHY_SHARDS
ok "healthy cluster: no candidates" '[ -z "$(candidates)" ]'
reset
SHARDS="$STUCK_SHARDS
.sec 0 p STARTED wdl03
.sec 0 r INITIALIZING wdl02
other 0 p STARTED wdl03
other 0 r INITIALIZING wdl02"
REC="$STUCK_REC
.sec 0 init wdl03 peer
other 0 translog wdl03 peer"
ok "several indices, sorted" '[ "$(candidates | paste -sd,)" = ".sec 0,idx 1" ]'

# --- probe -----------------------------------------------------------------------
reset
ok "probe confirmed" '[ "$(probe idx 1)" = confirmed ]'
PROBE_DEFAULT=healthy
ok "probe healthy (version conflict)" '[ "$(probe idx 1)" = healthy ]'
PROBE_DEFAULT=blocked
ok "probe unknown (anything else)" '[ "$(probe idx 1)" = unknown ]'
ok "probe unknown when no routing hits the shard" '[ "$(probe idx 7)" = unknown ]'

# --- trigger ----------------------------------------------------------------------
reset
run_for 0
ok "first sighting recorded, no restart" '[ -s "$WATCHDOG_RUN/stuck" ] && [ $RESTARTS = 0 ]'
run_for 180
ok "no restart before 300 s" '[ $RESTARTS = 0 ]'
step > /dev/null
ok "restart once at 300 s" '[ $RESTARTS = 1 ]'
ok "restart recorded" '[ "$(wc -l < "$WATCHDOG_STATE/restarts")" = 1 ]'
ok "state cleared after restart" '[ ! -e "$WATCHDOG_RUN/stuck" ]'
T=$((T + 60))
run_for 120
ok "still stuck after it: tracked again, no second restart" '[ -s "$WATCHDOG_RUN/stuck" ] && [ $RESTARTS = 1 ]'
out=$(reset; step; T=$((T + 300)); step)
ok "logs the restart as event=restart" '[[ $out == *"event=restart container=wdl03 shards=idx/1 stuck_for=300s"*"#19150"* ]]'
ok "logs the sighting as event=stuck" '[[ $out == *"event=stuck shard=idx/1 restart_in=300s"* ]]'
ok "logs event=restarted" '[[ $out == *"event=restarted container=wdl03"* ]]'
ok "restart line counts restarts: 1/3" '[[ $out == *"event=restart "*"restarts_24h=1/3 "* ]]'
out=$(reset; echo $((T - 3600)) > "$WATCHDOG_STATE/restarts"; step; T=$((T + 300)); step)
ok "restart line counts an earlier one: 2/3" '[[ $out == *"event=restart "*"restarts_24h=2/3 "* ]]'
out=$(reset; echo $((T - 90000)) > "$WATCHDOG_STATE/restarts"; step; T=$((T + 300)); step)
ok "restart line ignores one older than 24 h: 1/3" '[[ $out == *"event=restart "*"restarts_24h=1/3 "* ]]'
out=$(reset; step; SHARDS=$HEALTHY_SHARDS REC=; T=$((T + 60)); step)
ok "logs event=recovered" '[[ $out == *"event=recovered shards=idx/1"* ]]'
out=$(reset; docker() { return 1; }; step; T=$((T + 300)); step)
ok "logs event=restart_failed" '[[ $out == *"event=restart_failed container=wdl03"* ]]'

reset
PROBE_DEFAULT=healthy
run_for 900
ok "probe healthy (slow recovery): never restarts" '[ $RESTARTS = 0 ] && [ ! -e "$WATCHDOG_RUN/stuck" ]'
reset
PROBE_DEFAULT=blocked
run_for 900
ok "probe unknown: never restarts" '[ $RESTARTS = 0 ]'
reset
REC='idx 1 translog wdl03 peer'
run_for 900
ok "recovery making progress: never restarts" '[ $RESTARTS = 0 ]'

reset
run_for 240
SHARDS=$HEALTHY_SHARDS REC=''
run_for 0
ok "recovered: state cleared" '[ ! -e "$WATCHDOG_RUN/stuck" ]'
SHARDS=$STUCK_SHARDS REC=$STUCK_REC
run_for 240
ok "stuck again: timer starts over" '[ $RESTARTS = 0 ]'
run_for 60
ok "restart 300 s after the new sighting" '[ $RESTARTS = 1 ]'

# --- guards -------------------------------------------------------------------------
reset
NODES=2
run_for 900
ok "node missing: no restart, no state" '[ $RESTARTS = 0 ] && [ ! -e "$WATCHDOG_RUN/stuck" ]'
reset
NODES=''
run_for 900
ok "no cluster manager: no restart" '[ $RESTARTS = 0 ]'
reset
NODES=4
run_for 300
ok "more nodes than CLUSTER_HOSTS: acts" '[ $RESTARTS = 1 ]'

reset
: > "$WATCHDOG_DIR/watchdog.disabled"
run_for 900
ok "watchdog.disabled: no restart, no probes" '[ $RESTARTS = 0 ] && [ "$(probe_calls)" = 0 ]'

reset
ALLOC='"cluster.routing.allocation.enable":"primaries"'
run_for 900
ok "allocation primaries: no restart" '[ $RESTARTS = 0 ]'
reset
ALLOC='"cluster.routing.allocation.enable":"all"'
run_for 300
ok "allocation all set explicitly: acts" '[ $RESTARTS = 1 ]'

reset
UPTIMES=$'900s\n120s\n1000s'
run_for 600
ok "a node up < 300 s: no restart, still tracked" '[ $RESTARTS = 0 ] && [ -s "$WATCHDOG_RUN/stuck" ]'
UPTIMES=$'900s\n420s\n1000s'
run_for 0
ok "all nodes up >= 300 s: restarts" '[ $RESTARTS = 1 ]'
reset
UPTIMES=$'900.7s\n310.2s'
run_for 300
ok "decimal uptimes" '[ $RESTARTS = 1 ]'

reset
PROBES=(confirmed confirmed confirmed confirmed confirmed confirmed healthy)
run_for 300
ok "healed during the delay: no restart" '[ $RESTARTS = 0 ] && [ ! -e "$WATCHDOG_RUN/stuck" ]'

reset
run_for 300
ok "cooldown: first restart" '[ $RESTARTS = 1 ]'
run_for 1200
ok "cooldown: none within 30 min" '[ $RESTARTS = 1 ]'
run_for 600
ok "cooldown: again after 30 min" '[ $RESTARTS = 2 ]'

reset
run_for 4000
ok "three restarts in 24 h" '[ $RESTARTS = 3 ]'
halt_rc=none
for i in $(seq 40); do
  step > /dev/null 2>&1
  rc=$?
  T=$((T + 60))
  if [ -e "$WATCHDOG_STATE/halted" ]; then halt_rc=$rc; break; fi
done
ok "fourth: halted instead" '[ $RESTARTS = 3 ] && [ -e "$WATCHDOG_STATE/halted" ]'
ok "the step that halts returns 3" '[ "$halt_rc" = 3 ]'
step > /dev/null 2>&1
ok "step returns 3 while halted and stuck" '[ $? = 3 ]'
out=$(step 2>&1)
ok "logs event=halted with the recovery commands" '[[ $out == *"event=halted"*"rm $WATCHDOG_STATE/halted && systemctl restart watchdog-wazuh-indexer@wdl03"* ]]'
T=$((T + 86400))
run_for 1900
ok "halted stays halted a day later" '[ $RESTARTS = 3 ]'
rm "$WATCHDOG_STATE/halted"
run_for 300
ok "acts again after the admin removes halted" '[ $RESTARTS = 4 ]'

reset
out=$(run_for 900 2>&1; DEBUG=1 run_for 600 2>&1)
NODES=3
out=$(reset; UPTIMES=$'1s'; for i in 1 2 3 4 5 6 7 8 9 10; do step; T=$((T + 60)); done 2>&1)
ok "waiting messages are logged once, not every minute" '[ "$(grep -c "a node has been up only" <<< "$out")" = 1 ]'

# --- load_config --------------------------------------------------------------------
cfg() { printf '%s\n' "$@" > "$WATCHDOG_DIR/.env"; }
openssl() { :; }
cfg WAZUH_VERSION=4.14.1 'CLUSTER_HOSTS=a.example, b.example ,c.example' INDEXER_PORT=9201 INDEXER_BIND=0.0.0.0
ok "config: 4.14.x active" 'load_config > /dev/null'
ok "config: 3 hosts, spaces ignored" '[ "$EXPECTED" = 3 ]'
ok "config: port and loopback" '[ "$PORT" = 9201 ] && [ "$HOST" = 127.0.0.1 ]'
cfg WAZUH_VERSION=4.14.1 CLUSTER_HOSTS=a,b INDEXER_BIND=10.0.0.5
ok "config: bound address used" 'load_config > /dev/null && [ "$HOST" = 10.0.0.5 ] && [ "$PORT" = 9200 ]'
cfg 'WAZUH_VERSION="4.14.3"' CLUSTER_HOSTS=a
ok "config: quoted value" 'load_config > /dev/null'
cfg WAZUH_VERSION=4.15.0 CLUSTER_HOSTS=a,b,c
ok "config: other version inactive" '! load_config > /dev/null'
cfg WAZUH_VERSION=4.14.1 CLUSTER_HOSTS=
ok "config: single node inactive" '! load_config > /dev/null'
cfg WAZUH_VERSION=4.14.1 CLUSTER_HOSTS=a,b,c INDEXER_WATCHDOG=no
ok "config: INDEXER_WATCHDOG=no inactive" '! load_config > /dev/null'

# --- exit codes of main -------------------------------------------------------------
# run_main: runs main for at most 2 s; sets RC (exit code, or "running") and OUT.
run_main() {
  ( main ) > "$TMP/main.out" 2>&1 &
  local pid=$! i
  for i in $(seq 10); do kill -0 $pid 2>/dev/null || break; sleep 0.2; done
  if kill -0 $pid 2>/dev/null; then kill $pid 2>/dev/null; wait $pid 2>/dev/null; RC=running; else wait $pid; RC=$?; fi
  OUT=$(cat "$TMP/main.out")
}
reset
cfg WAZUH_VERSION=4.14.1 CLUSTER_HOSTS=a,b,c
SHARDS=$HEALTHY_SHARDS REC=''
run_main
ok "main: healthy, keeps running" '[ "$RC" = running ]'
echo 1 > "$WATCHDOG_STATE/halted"
rm -f "$TMP/api_calls"
api() { echo x >> "$TMP/api_calls"; }
run_main
ok "main: halted at start -> exit 3" '[ "$RC" = 3 ]'
ok "main: halted at start -> no API calls" '[ ! -e "$TMP/api_calls" ]'
ok "main: halted at start -> says why" '[[ $OUT == *"event=halted"*"systemctl restart watchdog-wazuh-indexer@wdl03"* ]]'
unset -f api
eval "$(declare -f api_stub | sed '1s/api_stub/api/')"
rm -f "$WATCHDOG_STATE/halted"
step_real=$(declare -f step)
step() { return 3; }
run_main
ok "main: step halts -> exit 3" '[ "$RC" = 3 ]'
eval "$step_real"
cfg WAZUH_VERSION=4.15.0 CLUSTER_HOSTS=a,b,c
echo 1 > "$WATCHDOG_STATE/halted"
run_main
ok "main: inactive version -> exit 0, even if halted" '[ "$RC" = 0 ] && [[ $OUT == *"event=inactive"* ]]'
rm -f "$WATCHDOG_STATE/halted"

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
