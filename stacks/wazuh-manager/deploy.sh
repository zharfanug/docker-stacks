#!/usr/bin/env bash
# Deploys one Wazuh manager instance into /stacks/<STACK_NAME> and starts it.
#
#   sudo ./deploy.sh [path/to/.env]      (default: .env next to this script)
#
# Without that .env it puts .env.example there (downloaded if missing) and
# says what to set. All settings are checked first and every problem is
# listed. The other files of the stack come from next to this script or,
# when missing, from GitHub (STACKS_VERSION). /stacks/<STACK_NAME>/
# docker-compose.yml is written with the values filled in, so plain
# "docker compose" works in that folder.
#
# After the first deploy, /stacks/<STACK_NAME>/.env is the instance's copy;
# edit it and run: sudo ./deploy.sh /stacks/<STACK_NAME>/.env
#
# Safe to run again: passwords, agent keys, data and your changes to
# ossec.conf are kept; only its <indexer> block follows INDEXER_HOSTS.
# Temporary files stay inside /stacks/<STACK_NAME> (never /tmp).
set -euo pipefail

STACKS=/stacks
SRC=$(cd "$(dirname "$0")" && pwd)
API_USER=wazuh-wui   # the image's API user for the dashboard
INDEXER_USER=wazuh-manager
REPO=zharfanug/docker-stacks
STACK=wazuh-manager
TEMPLATES=(docker-compose.yml.in)
# Every setting .env may hold; the required ones; the secrets (never shown).
SETTINGS=(STACK_NAME WAZUH_VERSION INDEXER_HOSTS MANAGER_BIND API_BIND AGENT_PORT ENROLLMENT_PORT API_PORT CERT_SAN
  API_PASSWORD ENROLLMENT_PASSWORD WAZUH_CLUSTER_NAME WAZUH_CLUSTER_KEY STACKS_VERSION STACKS_ON_SYSTEM_DISK)
REQUIRED=(STACK_NAME WAZUH_VERSION INDEXER_HOSTS)
SECRETS=(API_PASSWORD ENROLLMENT_PASSWORD WAZUH_CLUSTER_KEY)
MARKER_ID="<!-- docker-stacks: set up by deploy.sh"
MARKER="$MARKER_ID on the first deploy, yours to edit since (also from the dashboard). deploy.sh only rewrites the indexer block (INDEXER_HOSTS) and, when set in .env, the cluster name and key. -->"

log() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'deploy.sh: %s\n' "$*" >&2; exit 1; }

# Everything below changes a file or folder only when it differs from what
# it should be, so a run with nothing new writes nothing (and leaves nothing
# in the audit log).

# perm_ok MODE UID GID PATH: true if PATH already has that mode and owner.
perm_ok() { [ "$(stat -c '%a %u %g' "$4")" = "$(printf '%o' "$((8#$1))") $2 $3" ]; }

# set_perm MODE UID GID PATH...: fixes mode and owner where they differ.
set_perm() {
  local mode=$1 uid=$2 gid=$3 p
  shift 3
  for p in "$@"; do
    perm_ok "$mode" "$uid" "$gid" "$p" && continue
    log "owner/mode of $p -> $uid:$gid $mode"
    chown "$uid:$gid" "$p"
    chmod "$mode" "$p"
  done
}

# ensure_dir MODE UID GID DIR...: creates missing folders, fixes the others.
ensure_dir() {
  local mode=$1 uid=$2 gid=$3 d
  shift 3
  for d in "$@"; do
    if [ -d "$d" ]; then set_perm "$mode" "$uid" "$gid" "$d"
    else install -d -m "$mode" -o "$uid" -g "$gid" "$d"; fi
  done
}

# put_content FILE MODE UID GID CONTENT: writes CONTENT (plus a newline) to
# FILE if it differs; returns 0 if the content changed, 1 if not. Owner and
# mode are fixed either way.
put_content() {
  local file=$1 mode=$2 uid=$3 gid=$4 content=$5 tmp
  if [ -f "$file" ] && [ "$(cat "$file")" = "$content" ]; then
    set_perm "$mode" "$uid" "$gid" "$file"
    return 1
  fi
  tmp=$(mktemp "$file.XXXXXX")
  printf '%s\n' "$content" > "$tmp"
  chown "$uid:$gid" "$tmp"
  chmod "$mode" "$tmp"
  mv "$tmp" "$file"
}

# put_copy SRC DST MODE UID GID: copies SRC to DST if they differ; returns 0
# if the content changed, 1 if not. Owner and mode are fixed either way.
put_copy() {
  local src=$1 dst=$2 mode=$3 uid=$4 gid=$5
  if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
    set_perm "$mode" "$uid" "$gid" "$dst"
    return 1
  fi
  install -m "$mode" -o "$uid" -g "$gid" "$src" "$dst"
}

# gen_password LENGTH: letters, digits and @%_- with at least one of each
# kind (the Wazuh API's password rules), nothing that needs quoting.
gen_password() {
  local p=""
  until [[ $p =~ [a-z] && $p =~ [A-Z] && $p =~ [0-9] && $p =~ [@%_-] ]]; do
    p=$(head -c 1024 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9@%_-' | cut -c1-"$1")
  done
  printf '%s' "$p"
}

# --- settings (.env) -------------------------------------------------------------
# .env is read as KEY=value lines, never run as a script. Values may be in
# "double" or 'single' quotes; an unquoted value ends at " #" (comment).
# Settings that aren't in the file get their defaults; every problem found is
# collected in errs and reported together.
errs=()

# trim TEXT: TEXT without leading and trailing blanks.
trim() {
  local s=$1
  s=${s#"${s%%[![:space:]]*}"}
  printf '%s' "${s%"${s##*[![:space:]]}"}"
}

# err VAR MESSAGE: a problem with setting VAR (its value is shown, except
# for the secrets).
err() {
  if [[ " ${SECRETS[*]} " == *" $1 "* ]]; then errs+=("$1: $2")
  else errs+=("$1=${!1}: $2"); fi
}

# report_errs: prints the problems found so far and stops, if any.
report_errs() {
  [ ${#errs[@]} -gt 0 ] || return 0
  printf 'deploy.sh: %s: %d problem(s):\n' "$env_file" "${#errs[@]}" >&2
  printf '  - %s\n' "${errs[@]}" >&2
  printf 'Fix them in %s and run again.\n' "$env_file" >&2
  exit 1
}

# read_env FILE: sets the stack's settings from FILE.
read_env() {
  local n=0 line key val
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ $line =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      key=${BASH_REMATCH[2]} val=${BASH_REMATCH[3]}
    else
      errs+=("line $n: not a KEY=value line: $line")
      continue
    fi
    if [[ $val =~ ^\"([^\"]*)\"[[:space:]]*(#.*)?$ || $val =~ ^\'([^\']*)\'[[:space:]]*(#.*)?$ ]]; then
      val=${BASH_REMATCH[1]}
    elif [[ $val == [\"\']* ]]; then
      errs+=("line $n: $key: the quote is not closed")
      continue
    else
      val=${val%%[[:space:]]#*}
      val=${val%"${val##*[![:space:]]}"}
    fi
    if [[ " ${SETTINGS[*]} " != *" $key "* ]]; then
      errs+=("line $n: $key is not a setting of this stack (a typo?)")
      continue
    fi
    printf -v "$key" '%s' "$val"
  done < "$1"
}

# --- templates ---------------------------------------------------------------------
# The stack's other files (Compose template, scripts) are taken from next to
# deploy.sh; when one is missing, all of them are downloaded from GitHub at
# STACKS_VERSION (default: the latest release, or main while there is none).

# stacks_ref: the git ref to download from.
stacks_ref() {
  if [ -n "${STACKS_VERSION:-}" ]; then printf '%s' "$STACKS_VERSION"; return; fi
  local tag
  tag=$(curl -fsS --max-time 15 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null |
    sed -n 's/^ *"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1) || true
  printf '%s' "${tag:-main}"
}

# fetch REF NAME DEST: downloads the stack's file NAME at REF to DEST (-:
# standard output).
fetch() {
  local url="https://raw.githubusercontent.com/$REPO/$1/stacks/$STACK/$2"
  curl -fsSL --proto '=https' --max-time 60 -o "$3" "$url" ||
    die "can't download $url (set STACKS_VERSION to a tag or branch of github.com/$REPO, or run deploy.sh from a checkout)"
}

# load_templates: reads TEMPLATES into TPL[name], from next to deploy.sh or,
# when one is missing there, all from GitHub (kept in memory: nothing is
# written for them).
declare -A TPL
load_templates() {
  local t ref=""
  for t in "${TEMPLATES[@]}"; do
    [ -f "$SRC/$t" ] || { ref=$(stacks_ref); break; }
  done
  for t in "${TEMPLATES[@]}"; do
    if [ -z "$ref" ]; then TPL[$t]=$(cat "$SRC/$t")
    else TPL[$t]=$(fetch "$ref" "$t" -); fi
    [ -n "${TPL[$t]}" ] || die "template $t is empty"
  done
  if [ -n "$ref" ]; then log "templates: github.com/$REPO, $ref"
  else log "templates: $SRC"; fi
}

# render NAME: template NAME with every @SETTING@ replaced by its value;
# stops if one is left.
render() {
  local content=${TPL[$1]} name
  for name in "${SETTINGS[@]}"; do
    content=${content//"@$name@"/"${!name}"}
  done
  if grep -qE '@[A-Z][A-Z0-9_]*@' <<< "$content"; then
    die "$1: no value for $(grep -oE '@[A-Z][A-Z0-9_]*@' <<< "$content" | sort -u | paste -sd' ' -)"
  fi
  printf '%s' "$content"
}

[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0"
shopt -u patsub_replacement 2>/dev/null || true

# No .env yet: put .env.example next to where it belongs (downloaded if it
# isn't there) and say what to set; with no required settings, go on with
# the defaults.
env_file=$(readlink -f "${1:-$SRC/.env}")
for k in "${SETTINGS[@]}"; do
  case $k in STACKS_VERSION | STACKS_ON_SYSTEM_DISK) printf -v "$k" '%s' "${!k:-}" ;; *) printf -v "$k" '' ;; esac
done
if [ -f "$env_file" ]; then
  read_env "$env_file"
elif [ ${#REQUIRED[@]} -gt 0 ]; then
  example=$(dirname "$env_file")/.env.example
  if [ ! -f "$example" ]; then
    ref=$(stacks_ref)
    fetch "$ref" .env.example "$example"
    log "downloaded $example (github.com/$REPO, $ref)"
  fi
  die "$env_file not found. Copy $example to $env_file, set ${REQUIRED[*]} (required) and the settings you want to change, then run again."
else
  log "$env_file not found: using the defaults"
fi
for k in "${REQUIRED[@]}"; do
  [ -n "${!k}" ] || errs+=("$k: required, not set")
done
[ -z "$STACKS_VERSION" ] || [[ $STACKS_VERSION =~ ^[A-Za-z0-9._/-]{1,100}$ ]] ||
  err STACKS_VERSION "must be a tag or branch of github.com/$REPO (empty: the latest release)"
case $STACKS_ON_SYSTEM_DISK in '' | yes | no) ;; *) err STACKS_ON_SYSTEM_DISK "must be yes or no" ;; esac

# --- check the settings ----------------------------------------------------------
[[ $STACK_NAME =~ ^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$ ]] || [ -z "$STACK_NAME" ] ||
  err STACK_NAME "must be 1-32 lowercase letters, digits or '-', start with a letter and not end with '-'"
case $WAZUH_VERSION in
  4.14.*) ;;
  '') ;;
  *) err WAZUH_VERSION "this stack supports Wazuh 4.14.x" ;;
esac
MANAGER_BIND=${MANAGER_BIND:-0.0.0.0}
# The API is only for the dashboard: loopback until one needs it.
API_BIND=${API_BIND:-127.0.0.1}
for v in MANAGER_BIND API_BIND; do
  [[ ${!v} =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || err "$v" "must be an IPv4 address (0.0.0.0: every interface)"
done
IFS=, read -r -a extra_sans <<< "$CERT_SAN"
for s in "${extra_sans[@]}"; do
  s=$(trim "$s")
  [ -z "$s" ] || [[ $s =~ ^[A-Za-z0-9.-]+$ ]] || err CERT_SAN "'$s' is neither an IPv4 address nor a host name"
done
AGENT_PORT=${AGENT_PORT:-1514}
ENROLLMENT_PORT=${ENROLLMENT_PORT:-1515}
API_PORT=${API_PORT:-55000}
for p in AGENT_PORT ENROLLMENT_PORT API_PORT; do
  [[ ${!p} =~ ^[0-9]{1,5}$ ]] && [ "${!p}" -ge 1 ] && [ "${!p}" -le 65535 ] || err "$p" "must be a port number (1-65535)"
done
indexers=()
IFS=, read -r -a indexer_hosts <<< "$INDEXER_HOSTS"
for h in "${indexer_hosts[@]}"; do
  h=$(trim "$h")
  [ -n "$h" ] || continue
  if [[ $h =~ ^[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]]; then
    [[ $h == *:* ]] || h=$h:9200
    indexers+=("$h")
  else
    err INDEXER_HOSTS "'$h' must be a host name or IPv4 address, optionally with :port"
  fi
done
[ -z "$INDEXER_HOSTS" ] || [ ${#indexers[@]} -gt 0 ] || [ ${#errs[@]} -gt 0 ] ||
  err INDEXER_HOSTS "names no indexer node"
if [ -n "$API_PASSWORD" ]; then
  # The Wazuh API's rules: 8-64 characters, lower and upper case, a digit
  # and a symbol.
  [[ $API_PASSWORD =~ ^[A-Za-z0-9@%_+=.,:/-]{8,64}$ && $API_PASSWORD =~ [a-z] &&
    $API_PASSWORD =~ [A-Z] && $API_PASSWORD =~ [0-9] && $API_PASSWORD =~ [@%_+=.,:/-] ]] ||
    err API_PASSWORD "must be 8-64 letters, digits or @%_+=.,:/-, with a lowercase and an uppercase letter, a digit and one of @%_+=.,:/- (empty: generated)"
fi
[ -z "$ENROLLMENT_PASSWORD" ] || [[ $ENROLLMENT_PASSWORD =~ ^[A-Za-z0-9@%_+=.,:/-]{8,128}$ ]] ||
  err ENROLLMENT_PASSWORD "must be 8-128 letters, digits or @%_+=.,:/- (empty: generated)"
[ -z "$WAZUH_CLUSTER_NAME" ] || [[ $WAZUH_CLUSTER_NAME =~ ^[A-Za-z0-9_.-]{1,64}$ ]] ||
  err WAZUH_CLUSTER_NAME "must be 1-64 letters, digits or _.- (empty: left as it is)"
# Wazuh's rule: exactly 32 letters or digits.
[ -z "$WAZUH_CLUSTER_KEY" ] || [[ $WAZUH_CLUSTER_KEY =~ ^[A-Za-z0-9]{32}$ ]] ||
  err WAZUH_CLUSTER_KEY "must be exactly 32 letters or digits (empty: random on the first deploy)"
report_errs

# .env holding a secret: root only.
if [ -n "$API_PASSWORD$ENROLLMENT_PASSWORD$WAZUH_CLUSTER_KEY" ]; then env_mode=0600; else env_mode=0644; fi
command -v docker >/dev/null || die "docker not found"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
command -v curl >/dev/null || die "curl not found"
command -v openssl >/dev/null || die "openssl not found"
load_templates

image=wazuh/wazuh-manager:$WAZUH_VERSION
dir=$STACKS/$STACK_NAME
data=$dir/data
ca=$dir/config/certs/root-ca.pem
idx_cred=$dir/credentials/indexer.env
mgr_cred=$dir/credentials/manager.env
ossec=$data/etc/ossec.conf
# The Compose file in $dir holds its values: plain "docker compose" there
# runs the same.
compose=(docker compose --project-directory "$dir" -f "$dir/docker-compose.yml")

# --- /stacks -----------------------------------------------------------------
if ! mountpoint -q "$STACKS"; then
  [ "${STACKS_ON_SYSTEM_DISK:-}" = yes ] ||
    die "$STACKS is not a mounted data disk (see scripts/data-disk.sh). Alerts and logs on the system disk can fill it, and auditd halts the VM at 3 % free. Set STACKS_ON_SYSTEM_DISK=yes to deploy there anyway."
  warn "$STACKS is on the system disk (STACKS_ON_SYSTEM_DISK=yes)"
  ensure_dir 0755 0 0 "$STACKS"
fi

# --- directories -------------------------------------------------------------
log "directories in $dir"
ensure_dir 0755 0 0 "$dir"
# Root only: the folders inside belong to the container's user and group
# (999), which on the host may be some other group (e.g. systemd-journal).
ensure_dir 0750 0 0 "$data"
ensure_dir 0750 0 0 "$dir/config" "$dir/config/certs"
ensure_dir 0700 0 0 "$dir/credentials"
umask 077

if docker image inspect "$image" >/dev/null 2>&1; then
  log "using $image (already pulled)"
else
  log "pulling $image"
  docker pull -q "$image" >/dev/null
fi

# Each folder under data/ gets the owner and mode the image gives it (the
# manager runs as user wazuh, uid 999 in the 4.x image).
mounts=(
  api-configuration:/var/ossec/api/configuration
  etc:/var/ossec/etc
  logs:/var/ossec/logs
  queue:/var/ossec/queue
  agentless:/var/ossec/agentless
  var-multigroups:/var/ossec/var/multigroups
  integrations:/var/ossec/integrations
  active-response-bin:/var/ossec/active-response/bin
  wodles:/var/ossec/wodles
)
perms=$(docker run --rm --entrypoint /usr/bin/stat "$image" -c '%a %u %g %n' "${mounts[@]#*:}") ||
  die "can't read the folders' owners from $image"
for m in "${mounts[@]}"; do
  read -r mode uid gid _ < <(grep " ${m#*:}\$" <<< "$perms")
  [ -n "${mode:-}" ] || die "${m#*:} is missing in $image"
  ensure_dir "$mode" "$uid" "$gid" "$data/${m%%:*}"
done
# Filebeat (runs as root) creates its registry folder at runtime.
ensure_dir 0750 0 0 "$data/filebeat"
wazuh_gid=$(awk '$4 == "/var/ossec/etc" {print $3}' <<< "$perms")

# --- access to the indexer -----------------------------------------------------
[ -s "$ca" ] ||
  die "copy the indexer's CA to $ca (from /stacks/<indexer>/config/certs/root-ca.pem on an indexer node), then run again"
set_perm 0644 0 0 "$ca"
if [ ! -e "$idx_cred" ]; then
  cat > "$idx_cred" <<EOF
# Indexer user for this manager (Filebeat and the vulnerability detector).
# INDEXER_PASSWORD: WAZUH_INDEXER_MANAGER_PASSWORD in
# /stacks/<indexer>/credentials/indexer.env on the indexer node that holds
# the passwords.
INDEXER_USERNAME=$INDEXER_USER
INDEXER_PASSWORD=
EOF
fi
set_perm 0600 0 0 "$idx_cred"
idx_user=$(sed -n 's/^INDEXER_USERNAME=//p' "$idx_cred")
idx_pw=$(sed -n 's/^INDEXER_PASSWORD=//p' "$idx_cred")
[ -n "$idx_user" ] && [ -n "$idx_pw" ] ||
  die "put the indexer user's password into $idx_cred (INDEXER_PASSWORD=...), then run again"

# Every indexer node must answer with this CA, user and password.
for h in "${indexers[@]}"; do
  code=$(printf 'user = "%s:%s"\n' "$idx_user" "$idx_pw" |
    curl -s -o /dev/null -w '%{http_code}' -m 15 --cacert "$ca" --config - "https://$h/") || true
  case $code in
    200) ;;
    401) die "indexer $h refuses user $idx_user: check INDEXER_PASSWORD in $idx_cred" ;;
    403) die "indexer $h: user $idx_user lacks rights (run the indexer's deploy.sh again on the node with its passwords)" ;;
    *) die "indexer $h is not reachable over TLS with $ca (wrong CA, a name not in its certificate, or no connection); curl: $(printf 'user = "%s:%s"\n' "$idx_user" "$idx_pw" | curl -sS -o /dev/null -m 15 --cacert "$ca" --config - "https://$h/" 2>&1 | head -n 1)" ;;
  esac
done
log "indexer: ${indexers[*]} answer to $idx_user"
unset idx_pw

# --- manager passwords ---------------------------------------------------------
if [ ! -s "$mgr_cred" ]; then
  log "new $mgr_cred (API and enrollment passwords: from $env_file where set, else random)"
  tmp=$(mktemp "$dir/credentials/.manager.env.XXXXXX")
  {
    echo "# Wazuh manager $STACK_NAME, created $(date -u +%Y-%m-%dT%H:%M:%SZ)."
    echo "# The only record of these passwords: keep it, back it up."
    echo "# API user for the dashboard (the image sets it at every start):"
    echo "API_USERNAME=$API_USER"
    echo "API_PASSWORD=${API_PASSWORD:-$(gen_password 32)}"
    echo "# Agents enroll with this password (deploy.sh writes it to etc/authd.pass):"
    echo "ENROLLMENT_PASSWORD=${ENROLLMENT_PASSWORD:-$(gen_password 32)}"
  } > "$tmp"
  chmod 0600 "$tmp"
  mv "$tmp" "$mgr_cred"
else
  log "keeping the existing passwords ($mgr_cred)"
fi
set_perm 0600 0 0 "$mgr_cred"
# A password set in .env wins, and credentials/manager.env follows it, so
# that file stays the one record (emptying it in .env later keeps the last
# one). A changed manager.env makes Compose recreate the container: the
# image then sets the API password, and authd reads the new authd.pass.
for var in API_PASSWORD ENROLLMENT_PASSWORD; do
  want=${!var}
  have=$(sed -n "s/^$var=//p" "$mgr_cred")
  if [ -n "$want" ] && [ "$have" != "$want" ]; then
    new_cred=$(grep -v "^$var=" "$mgr_cred"; echo "$var=$want")
    put_content "$mgr_cred" 0600 0 0 "$new_cred" || true
    log "$var changed to the one in $env_file ($mgr_cred updated)"
  elif [ -z "$have" ]; then
    die "$var is missing in $mgr_cred (set it there, or in $env_file)"
  fi
done
unset want have
enroll_pw=$(sed -n 's/^ENROLLMENT_PASSWORD=//p' "$mgr_cred")

# --- data/etc and ossec.conf ---------------------------------------------------
# The image fills an empty etc/ on its first start, then starts the manager
# with open enrollment and no indexer. Fill it here instead, from the same
# copy in the image, and set it up before the container ever runs.
config_changed=0
if [ -z "$(ls -A "$data/etc")" ]; then
  [ -z "$(ls -A "$data/queue")" ] ||
    die "$data/etc is empty but $data/queue is not: restore etc from a backup (agent keys, ossec.conf)"
  log "filling $data/etc from $image"
  docker run --rm --entrypoint /bin/cp -v "$data/etc:/seed" "$image" \
    -a /var/ossec/data_tmp/permanent/var/ossec/etc/. /seed/
  # The image ships one enrollment TLS key for everyone: replaced below.
  rm -f "$data/etc/sslmanager.key" "$data/etc/sslmanager.cert"
fi
[ -s "$ossec" ] || die "$ossec is missing"

# <indexer>: always from INDEXER_HOSTS.
host_lines=$(printf '      <host>https://%s</host>\n' "${indexers[@]}")
indexer_block="  <indexer>
    <!-- Written by deploy.sh from INDEXER_HOSTS in $dir/.env: change it there. -->
    <enabled>yes</enabled>
    <hosts>
${host_lines}
    </hosts>
    <ssl>
      <certificate_authorities>
        <ca>/etc/ssl/root-ca.pem</ca>
      </certificate_authorities>
    </ssl>
  </indexer>"
new_conf=$(BLOCK=$indexer_block awk '
  !done && /^[[:space:]]*<indexer>/ { skip = 1 }
  skip { if (/<\/indexer>/) { skip = 0; done = 1; print ENVIRON["BLOCK"] } ; next }
  !done && /^[[:space:]]*<\/ossec_config>/ { print ENVIRON["BLOCK"]; done = 1 }
  { print }' "$ossec")
# First deploy (no marker yet): enrollment password on, node name and a
# cluster key of this instance (the cluster stays disabled).
if ! grep -qF "$MARKER_ID" "$ossec"; then
  log "ossec.conf: first set-up (enrollment password, node name $STACK_NAME)"
  key=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
  new_conf=$(MARKER=$MARKER NAME=$STACK_NAME KEY=$key awk '
    !m && /^<ossec_config>/ { print ENVIRON["MARKER"]; m = 1 }
    /<auth>/ { a = 1 } /<\/auth>/ { a = 0 }
    a && /<use_password>/ { sub(/<use_password>[^<]*</, "<use_password>yes<") }
    /<cluster>/ { c = 1 } /<\/cluster>/ { c = 0 }
    c && /<node_name>/ { sub(/<node_name>[^<]*</, "<node_name>" ENVIRON["NAME"] "<") }
    c && /<key>/ { sub(/<key>[^<]*</, "<key>" ENVIRON["KEY"] "<") }
    { print }' <<< "$new_conf")
fi
# Every run: the marker's current text; cluster name and key from .env when
# set there (first <cluster> block only; empty settings leave the file as
# it is).
new_conf=$(MARKER=$MARKER MARKER_ID=$MARKER_ID CNAME=$WAZUH_CLUSTER_NAME CKEY=$WAZUH_CLUSTER_KEY awk '
  index($0, ENVIRON["MARKER_ID"]) == 1 { print ENVIRON["MARKER"]; next }
  !done && /<cluster>/ { c = 1 } c && /<\/cluster>/ { c = 0; done = 1 }
  c && ENVIRON["CNAME"] != "" && /<name>/ { sub(/<name>[^<]*</, "<name>" ENVIRON["CNAME"] "<") }
  c && ENVIRON["CKEY"] != "" && /<key>/ { sub(/<key>[^<]*</, "<key>" ENVIRON["CKEY"] "<") }
  { print }' <<< "$new_conf")
read -r conf_mode conf_uid conf_gid < <(stat -c '%a %u %g' "$ossec")
if put_content "$ossec" "$conf_mode" "$conf_uid" "$conf_gid" "$new_conf"; then
  log "wrote $ossec"
  config_changed=1
fi
grep -q '<use_password>yes</use_password>' "$ossec" ||
  warn "agent enrollment does not ask for a password (<use_password> in $ossec)"
if put_content "$data/etc/authd.pass" 0640 0 "$wazuh_gid" "$enroll_pw"; then
  log "wrote $data/etc/authd.pass (enrollment password)"
  config_changed=1
fi
unset enroll_pw

# --- enrollment certificate (port 1515) -------------------------------------------
# Agents that verify the manager (WAZUH_REGISTRATION_CA=sslmanager.cert)
# check that the name they connect to is in it. The image would make one
# with only CN=<STACK_NAME>; this one also holds the host's names and IPv4
# addresses (not Docker's bridges), loopback and CERT_SAN.
sans=("DNS:$STACK_NAME" "DNS:localhost" "IP:127.0.0.1")
for n in "$(hostname -s)" "$(hostname -f 2>/dev/null || true)"; do
  [ -n "$n" ] && sans+=("DNS:$n")
done
while read -r _ ifname _ addr _; do
  case $ifname in docker0 | br-* | veth*) continue ;; esac
  sans+=("IP:${addr%/*}")
done < <(ip -4 -o addr show scope global)
for s in "${extra_sans[@]}"; do
  s=$(trim "$s")
  [ -n "$s" ] || continue
  if [[ $s =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then sans+=("IP:$s"); else sans+=("DNS:$s"); fi
done
mapfile -t sans < <(printf '%s\n' "${sans[@]}" | awk '!seen[$0]++')
ssl_key=$data/etc/sslmanager.key
ssl_cert=$data/etc/sslmanager.cert
if [ -s "$ssl_key" ] && [ -s "$ssl_cert" ]; then
  have=$(openssl x509 -in "$ssl_cert" -noout -ext subjectAltName 2>/dev/null |
    tail -n +2 | tr -d ' ' | sed 's/IPAddress:/IP:/g' | tr ',' '\n')
  missing=$(printf '%s\n' "${sans[@]}" | grep -vxF -f <(printf '%s\n' "$have") || true)
  if [ -n "$missing" ]; then
    warn "the enrollment certificate $ssl_cert does not cover: $(printf '%s' "$missing" | paste -sd' ' -)"
    warn "agents verifying the manager under those names will refuse it; to reissue: sudo rm $ssl_key $ssl_cert && sudo $0 ${1:-} (then give verifying agents the new $ssl_cert)"
  fi
  set_perm 0640 0 0 "$ssl_key" "$ssl_cert"
else
  san_list=$(printf '%s\n' "${sans[@]}" | paste -sd, -)
  log "enrollment certificate CN=$STACK_NAME, $san_list"
  rm -f "$ssl_key" "$ssl_cert"
  openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days 3650 -subj "/CN=$STACK_NAME" \
    -addext "subjectAltName=$san_list" -keyout "$ssl_key.new" -out "$ssl_cert.new" 2>/dev/null ||
    die "openssl could not create the enrollment certificate"
  chmod 0640 "$ssl_key.new" "$ssl_cert.new"
  chown 0:0 "$ssl_key.new" "$ssl_cert.new"
  mv "$ssl_key.new" "$ssl_key"
  mv "$ssl_cert.new" "$ssl_cert"
  config_changed=1
fi

# --- Compose files ---------------------------------------------------------------
# The image's start script writes INDEXER_URL into Filebeat's
# hosts: ['<INDEXER_URL>']; with several nodes the value carries the quotes
# between them.
indexer_url=$(printf "https://%s', '" "${indexers[@]}")
indexer_url=${indexer_url%"', '"}
if put_content "$dir/config/$STACK_NAME-manager.env" 0640 0 0 "# Written by deploy.sh from INDEXER_HOSTS; run deploy.sh to change it.
INDEXER_URL=$indexer_url
SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/root-ca.pem
FILEBEAT_SSL_VERIFICATION_MODE=full"; then
  log "wrote $dir/config/$STACK_NAME-manager.env"
fi
compose_yml=$(render docker-compose.yml.in)
if put_content "$dir/docker-compose.yml" 0644 0 0 "$compose_yml"; then
  log "wrote $dir/docker-compose.yml"
fi
if [ ! -f "$env_file" ]; then
  :
elif [ "$env_file" -ef "$dir/.env" ]; then
  set_perm "$env_mode" 0 0 "$dir/.env"
elif put_copy "$env_file" "$dir/.env" "$env_mode" 0 0; then
  log "wrote $dir/.env from $env_file"
fi
# The copy under /stacks is root only when it holds a secret; the file it
# came from is the admin's, so only say so.
if [ "$env_mode" = 0600 ] && ! [ "$env_file" -ef "$dir/.env" ] &&
  [ $((8#$(stat -c %a "$env_file") & 8#077)) -ne 0 ]; then
  warn "$env_file holds a password or the cluster key and other accounts can read it ($(stat -c '%a %U' "$env_file")). Run: chmod 600 $env_file, or keep secrets only in $dir/.env (root only)"
fi

# --- start -------------------------------------------------------------------
existed=0
docker container inspect "$STACK_NAME" >/dev/null 2>&1 && existed=1
before=$(docker inspect -f '{{.Id}}' "$STACK_NAME" 2>/dev/null || true)
log "starting $STACK_NAME"
"${compose[@]}" up -d
after=$(docker inspect -f '{{.Id}}' "$STACK_NAME")
if [ "$existed" = 1 ] && [ "$config_changed" = 1 ] && [ "$before" = "$after" ]; then
  log "restarting $STACK_NAME for the new ossec.conf / enrollment password"
  "${compose[@]}" restart manager
fi

log "waiting for $STACK_NAME to become healthy (up to 10 minutes)"
status=""
for _ in $(seq 120); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$STACK_NAME" 2>/dev/null || echo missing)
  [ "$status" = healthy ] && break
  sleep 5
done
if [ "$status" != healthy ]; then
  docker logs --tail 40 "$STACK_NAME" >&2 || true
  die "$STACK_NAME is not healthy (status: $status)"
fi

# --- checks --------------------------------------------------------------------
api_host=$API_BIND
[ "$api_host" = 0.0.0.0 ] && api_host=127.0.0.1
token=$(printf 'user = "%s:%s"\n' "$API_USER" "$(sed -n 's/^API_PASSWORD=//p' "$mgr_cred")" |
  curl -sk -m 20 -X POST --config - "https://$api_host:$API_PORT/security/user/authenticate?raw=true" || true)
[[ $token =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] ||
  die "API login as $API_USER failed: $token"
daemons=$(curl -sk -m 20 -H "Authorization: Bearer $token" "https://$api_host:$API_PORT/manager/status?pretty=false" || true)
stopped=$(grep -o '"[a-z-]*":"stopped"' <<< "$daemons" | cut -d'"' -f2 | grep -vxE 'wazuh-(agentlessd|integratord|dbd|csyslogd|maild|clusterd)' | paste -sd' ' - || true)
[ -z "$stopped" ] || warn "manager daemons stopped: $stopped"
fb=$(docker exec "$STACK_NAME" filebeat test output 2>&1 || true)
fb_ok=$(grep -c 'talk to server... OK' <<< "$fb" || true)
[ "$fb_ok" -ge 1 ] || die "Filebeat can't reach the indexer: $(tail -n 5 <<< "$fb")"
unset token

# --- replicas of the manager's indices -------------------------------------------
# Wazuh creates its indices without replicas (Filebeat's template and the
# manager's own templates for the states indices), so in an indexer cluster
# one node down takes some of them offline. auto_expand_replicas 0-1: one
# replica when the indexer has two nodes or more, none on a single node.
# As the manager's indexer user, through the first node that answers.
idx_api() { # METHOD PATH [JSON]
  local h out body=()
  [ -z "${3:-}" ] || body=(--data-binary "$3")
  for h in "${indexers[@]}"; do
    out=$(printf 'user = "%s:%s"\n' "$idx_user" "$(sed -n 's/^INDEXER_PASSWORD=//p' "$idx_cred")" |
      curl -sS -m 30 -X "$1" --cacert "$ca" --config - -H 'Content-Type: application/json' \
        "${body[@]}" -w '\n%{http_code}' "https://$h/$2" 2>/dev/null) || continue
    printf '%s\n' "$out"
    return 0
  done
  return 1
}
replicas_state="auto_expand_replicas 0-1"
out=$(idx_api GET "_template/docker-stacks-wazuh-replicas") || out=""
if ! grep -q '"auto_expand_replicas":"0-1"' <<< "$out"; then
  out=$(idx_api PUT "_template/docker-stacks-wazuh-replicas" \
    '{"order": 1, "index_patterns": ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"], "settings": {"index.auto_expand_replicas": "0-1"}}') || out=""
  if [ "$(tail -n 1 <<< "$out")" = 200 ]; then
    log "indexer template docker-stacks-wazuh-replicas: new alerts and archives indices get a replica"
  else
    warn "can't set the replicas template: $(head -n 1 <<< "$out")"
    replicas_state="NOT SET (see the warning above)"
  fi
fi
# The states indices appear a few seconds after the manager starts.
for _ in $(seq 24); do
  n_states=$(idx_api GET "_cat/indices/wazuh-states-*-$STACK_NAME?h=index" | head -n -1 | grep -c . || true)
  [ "$n_states" -gt 0 ] && break
  sleep 5
done
[ "${n_states:-0}" -gt 0 ] || warn "no wazuh-states-*-$STACK_NAME indices yet: run deploy.sh again later to give them a replica"
for pattern in "wazuh-alerts-4.x-*" "wazuh-archives-4.x-*" "wazuh-states-*-$STACK_NAME"; do
  # All open indices of the pattern, then those that have the setting
  # already (the settings answer lists only indices where it is set).
  out=$(idx_api GET "_cat/indices/$pattern?h=index&expand_wildcards=open") || continue
  [ "$(tail -n 1 <<< "$out")" = 200 ] || continue
  total=$(head -n -1 <<< "$out" | grep -c . || true)
  out=$(idx_api GET "$pattern/_settings/index.auto_expand_replicas?flat_settings=true&expand_wildcards=open") || continue
  [ "$(tail -n 1 <<< "$out")" = 200 ] || continue
  done_=$(head -n -1 <<< "$out" | grep -o '"index.auto_expand_replicas":"0-1"' | wc -l || true)
  [ "$total" -gt 0 ] && [ "$done_" -lt "$total" ] || continue
  out=$(idx_api PUT "$pattern/_settings" '{"index.auto_expand_replicas": "0-1"}') || out=""
  if [ "$(tail -n 1 <<< "$out")" = 200 ]; then
    log "replicas for $((total - done_)) $pattern indices"
  else
    warn "can't set replicas on $pattern: $(head -n 1 <<< "$out")"
    replicas_state="NOT SET (see the warning above)"
  fi
done

cat <<EOF

$STACK_NAME is running: API login ok, Filebeat reaches the indexer.
  agents       port $AGENT_PORT (events), $ENROLLMENT_PORT (enrollment, password required)
  API          https://$API_BIND:$API_PORT  user $API_USER$([ "$API_BIND" = 127.0.0.1 ] && echo "  (this host only: set API_BIND for a dashboard)")
  enrollment   $ssl_cert: give it to agents that verify the manager (docs/wazuh-manager.md)
  passwords    $mgr_cred  (root only: API and enrollment)
  indexer      ${indexers[*]}  as $idx_user ($idx_cred)
  replicas     $replicas_state
  config       $ossec  (yours to edit; deploy.sh keeps only <indexer> and, when set in .env, the cluster name/key)
  manage       cd $dir && sudo docker compose ps | logs | restart

Enroll an agent (Debian/Ubuntu, Wazuh repository set up):
  sudo WAZUH_MANAGER=<this host> WAZUH_REGISTRATION_PASSWORD=<ENROLLMENT_PASSWORD> apt-get install wazuh-agent

Next:
  - scripts/harden.sh, once per host, if not done yet (needs a reboot)
$([ "$API_BIND" = 127.0.0.1 ] || echo "  - restrict who can reach port $API_PORT: docs/wazuh-manager.md")
EOF
