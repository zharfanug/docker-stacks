#!/usr/bin/env bash
# Deploys one Wazuh indexer instance into /stacks/<STACK_NAME> and starts it.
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
# Safe to run again: existing certificates, passwords and data are kept.
# Temporary files stay inside /stacks/<STACK_NAME> (never /tmp).
set -euo pipefail

STACKS=/stacks
SRC=$(cd "$(dirname "$0")" && pwd)
INDEXER_ID=1000   # user and group of the indexer process in the 4.x image
CERT_SUBJECT="/C=US/L=California/O=Wazuh/OU=Wazuh"
REPO=zharfanug/docker-stacks
STACK=wazuh-indexer
TEMPLATES=(docker-compose.yml.in opensearch.yml.in init-certs.sh watchdog.sh watchdog-wazuh-indexer@.service)
# Every setting .env may hold; the required ones; the secrets (never shown).
SETTINGS=(STACK_NAME WAZUH_VERSION INDEXER_HEAP INDEXER_BIND INDEXER_PORT CLUSTER_NAME CLUSTER_HOSTS
  CLUSTER_MANAGER_NODES CLUSTER_JOIN INDEXER_PUBLISH_HOST INDEXER_TRANSPORT_BIND NODE_ROLES NODE_ATTRS
  INDEXER_WATCHDOG CERT_SAN STACKS_VERSION STACKS_ON_SYSTEM_DISK)
REQUIRED=(STACK_NAME WAZUH_VERSION)
SECRETS=()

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
    [ "${quiet_perm:-0}" = 1 ] || log "owner/mode of $p -> $uid:$gid $mode"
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
  4.14.* | '') ;;
  *) err WAZUH_VERSION "this stack supports Wazuh 4.14.x; 5.x changes the user, passwords and mounts and needs a migration" ;;
esac
if [ -n "$INDEXER_HEAP" ]; then
  [[ $INDEXER_HEAP =~ ^[0-9]+[mg]$ ]] || err INDEXER_HEAP "must look like 8g or 4096m (empty: half of the RAM, at most 31g)"
  heap_from="INDEXER_HEAP"
else
  # Half of the RAM, at most 31g (keeps compressed object pointers), at least 512m.
  mem_mb=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
  heap_mb=$((mem_mb / 2))
  [ "$heap_mb" -le 31744 ] || heap_mb=31744
  [ "$heap_mb" -ge 512 ] || heap_mb=512
  INDEXER_HEAP=${heap_mb}m
  heap_from="half of ${mem_mb} MB RAM"
fi
INDEXER_BIND=${INDEXER_BIND:-0.0.0.0}
INDEXER_PORT=${INDEXER_PORT:-9200}
INDEXER_TRANSPORT_BIND=${INDEXER_TRANSPORT_BIND:-127.0.0.1}
for v in INDEXER_BIND INDEXER_TRANSPORT_BIND; do
  [[ ${!v} =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || err "$v" "must be an IPv4 address (0.0.0.0: every interface)"
done
[[ $INDEXER_PORT =~ ^[0-9]{1,5}$ ]] && [ "$INDEXER_PORT" -ge 1 ] && [ "$INDEXER_PORT" -le 65535 ] ||
  err INDEXER_PORT "must be a port number (1-65535)"
CLUSTER_JOIN=${CLUSTER_JOIN:-no}
case $CLUSTER_JOIN in yes | no) ;; *) err CLUSTER_JOIN "must be yes or no" ;; esac
CLUSTER_NAME=${CLUSTER_NAME:-wazuh-cluster}
[[ $CLUSTER_NAME =~ ^[A-Za-z0-9._-]{1,64}$ ]] || err CLUSTER_NAME "must be 1-64 letters, digits, '.', '_' or '-'"
roles=()
IFS=, read -r -a node_roles <<< "$NODE_ROLES"
for r in "${node_roles[@]}"; do
  r=$(trim "$r")
  [ -n "$r" ] || continue
  case $r in
    cluster_manager | data | ingest | remote_cluster_client) [[ " ${roles[*]} " == *" $r "* ]] || roles+=("$r") ;;
    *) err NODE_ROLES "'$r' is not one of cluster_manager, data, ingest, remote_cluster_client" ;;
  esac
done
if [ ${#roles[@]} -gt 0 ] && [[ " ${roles[*]} " != *" cluster_manager "* ]] && [ "$CLUSTER_JOIN" != yes ]; then
  err NODE_ROLES "a node without the cluster_manager role can't start a cluster: set CLUSTER_JOIN=yes, or add cluster_manager"
fi
attrs=()
IFS=, read -r -a node_attrs <<< "$NODE_ATTRS"
for a in "${node_attrs[@]}"; do
  a=$(trim "$a")
  [ -n "$a" ] || continue
  if [[ $a =~ ^[a-z][a-z0-9_]{0,31}=[A-Za-z0-9._-]{1,64}$ ]]; then attrs+=("$a")
  else err NODE_ATTRS "'$a' must look like name=value (e.g. temp=warm)"; fi
done
INDEXER_WATCHDOG=${INDEXER_WATCHDOG:-yes}
case $INDEXER_WATCHDOG in yes | no) ;; *) err INDEXER_WATCHDOG "must be yes or no" ;; esac
seeds=()
IFS=, read -r -a cluster_hosts <<< "$CLUSTER_HOSTS"
for h in "${cluster_hosts[@]}"; do
  h=$(trim "$h")
  [ -n "$h" ] || continue
  if [[ $h =~ ^[A-Za-z0-9.-]+$ ]]; then seeds+=("$h")
  else err CLUSTER_HOSTS "'$h' is neither an IPv4 address nor a host name"; fi
done
managers=()
IFS=, read -r -a cluster_managers <<< "$CLUSTER_MANAGER_NODES"
for m in "${cluster_managers[@]}"; do
  m=$(trim "$m")
  [ -n "$m" ] || continue
  if [[ $m =~ ^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then managers+=("$m")
  else err CLUSTER_MANAGER_NODES "'$m' is not a node name (a STACK_NAME)"; fi
done
IFS=, read -r -a extra_sans <<< "$CERT_SAN"
for s in "${extra_sans[@]}"; do
  s=$(trim "$s")
  [ -z "$s" ] || [[ $s =~ ^[A-Za-z0-9.-]+$ ]] || err CERT_SAN "'$s' is neither an IPv4 address nor a host name"
done
[ -z "$INDEXER_PUBLISH_HOST" ] || [[ $INDEXER_PUBLISH_HOST =~ ^[A-Za-z0-9.-]+$ ]] ||
  err INDEXER_PUBLISH_HOST "must be an IPv4 address or host name of this host"
if [ -n "$CLUSTER_HOSTS" ]; then
  cluster_mode=1
  [ "$INDEXER_TRANSPORT_BIND" != 127.0.0.1 ] ||
    err INDEXER_TRANSPORT_BIND "in a cluster the other nodes must reach port 9300: set an address of this host, or 0.0.0.0"
  publish_host=${INDEXER_PUBLISH_HOST:-$(ip -4 -o addr show scope global | awk '$2 !~ /^(docker0|br-|veth)/ {sub(/\/.*/, "", $4); print $4; exit}')}
  [ -n "$publish_host" ] || err INDEXER_PUBLISH_HOST "can't tell this host's address: set it"
else
  cluster_mode=0
  [ "$CLUSTER_JOIN" != yes ] || err CLUSTER_JOIN "joining needs CLUSTER_HOSTS (the nodes of the cluster to join)"
  [ -z "$CLUSTER_MANAGER_NODES" ] || err CLUSTER_MANAGER_NODES "needs CLUSTER_HOSTS"
fi
report_errs

command -v docker >/dev/null || die "docker not found"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
command -v openssl >/dev/null || die "openssl not found"
command -v curl >/dev/null || die "curl not found"
load_templates

image=wazuh/wazuh-indexer:$WAZUH_VERSION
dir=$STACKS/$STACK_NAME
ca=$dir/ca
certs=$dir/config/certs
cred=$dir/credentials/indexer.env
users=$dir/config/$STACK_NAME-internal_users.yml
os_yml=$dir/config/$STACK_NAME-opensearch.yml
# The Compose file in $dir holds its values: plain "docker compose" there
# runs the same.
compose=(docker compose --project-directory "$dir" -f "$dir/docker-compose.yml")

# --- /stacks -----------------------------------------------------------------
if ! mountpoint -q "$STACKS"; then
  [ "${STACKS_ON_SYSTEM_DISK:-}" = yes ] ||
    die "$STACKS is not a mounted data disk (see scripts/data-disk.sh). Indexer data on the system disk can fill it, and auditd halts the VM at 3 % free. Set STACKS_ON_SYSTEM_DISK=yes to deploy there anyway."
  warn "$STACKS is on the system disk (STACKS_ON_SYSTEM_DISK=yes)"
  ensure_dir 0755 0 0 "$STACKS"
fi

# --- kernel setting required by the indexer ----------------------------------
sysctl_file=/etc/sysctl.d/90-wazuh-indexer.conf
if put_content "$sysctl_file" 0644 0 0 \
  $'# Wazuh indexer (OpenSearch): memory-mapped index files.\nvm.max_map_count = 262144'; then
  log "vm.max_map_count = 262144 ($sysctl_file)"
fi
if [ "$(sysctl -n vm.max_map_count)" -lt 262144 ]; then
  sysctl -q -p "$sysctl_file"
fi

# --- directories -------------------------------------------------------------
log "directories in $dir"
ensure_dir 0755 0 0 "$dir"
# config/ root only: the indexer's uid/gid 1000 is often the host's first
# account, which would otherwise read the certificates and keys. The
# container gets certs/ and its files through bind mounts, not through it.
ensure_dir 0750 0 0 "$dir/config"
ensure_dir 0750 0 "$INDEXER_ID" "$certs" "$certs/nodes"
ensure_dir 0700 0 0 "$ca" "$dir/credentials"
ensure_dir 0750 "$INDEXER_ID" "$INDEXER_ID" "$dir/data" "$dir/logs"
umask 077

if docker image inspect "$image" >/dev/null 2>&1; then
  log "using $image (already pulled)"
else
  log "pulling $image"
  docker pull -q "$image" >/dev/null
fi

# --- certificates ------------------------------------------------------------
# Names and addresses in the indexer certificate: the instance name, this
# host's names and IPv4 addresses (not Docker's bridges), loopback, CERT_SAN.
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
  if [[ $s =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then sans+=("IP:$s")
  else sans+=("DNS:$s"); fi
done
san_list=$(printf '%s\n' "${sans[@]}" | awk '!seen[$0]++' | paste -sd, -)

# Signs <name>.pem / <name>-key.pem in $ca for CN=<cn>, optional SAN list.
issue() {
  local name=$1 cn=$2 san=${3:-}
  {
    echo "basicConstraints = CA:FALSE"
    echo "keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment"
    echo "authorityKeyIdentifier = keyid,issuer"
    if [ -n "$san" ]; then echo "subjectAltName = $san"; fi
  } > "$ca/$name.ext"
  openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$ca/$name-key.pem"
  openssl req -new -key "$ca/$name-key.pem" -subj "$CERT_SUBJECT/CN=$cn" -out "$ca/$name.csr"
  openssl x509 -req -in "$ca/$name.csr" -CA "$ca/root-ca.pem" -CAkey "$ca/root-ca.key" \
    -CAcreateserial -sha256 -days 3650 -extfile "$ca/$name.ext" -out "$ca/$name.pem" 2>/dev/null
  rm -f "$ca/$name.csr" "$ca/$name.ext"
}

# Moves a pair from $ca into config/certs, readable by the indexer's group.
place() {
  install -m 0640 -o 0 -g "$INDEXER_ID" "$ca/$1.pem" "$certs/$1.pem"
  install -m 0640 -o 0 -g "$INDEXER_ID" "$ca/$1-key.pem" "$certs/$1-key.pem"
  rm -f "$ca/$1.pem" "$ca/$1-key.pem"
}

# Certificates in config/certs that this stack's CA did not issue were put
# there by the administrator: keep all of them, only check them.
external=0
if [ -s "$certs/indexer.pem" ] &&
  ! { [ -s "$ca/root-ca.pem" ] && openssl verify -CAfile "$ca/root-ca.pem" "$certs/indexer.pem" >/dev/null 2>&1; }; then
  external=1
fi

# Public key of a certificate or private key, to compare the two.
pubkey() {
  if [ "$1" = x509 ]; then openssl x509 -in "$2" -noout -pubkey; else openssl pkey -in "$2" -pubout; fi 2>/dev/null |
    openssl pkey -pubin -outform DER 2>/dev/null | sha256sum
}

if [ "$CLUSTER_JOIN" = yes ] && [ "$external" = 0 ]; then
  die "joining a cluster needs the cluster's certificates (root-ca.pem, indexer.pem, indexer-key.pem, admin.pem, admin-key.pem) in $certs; copy them there (root:$INDEXER_ID, 0640) and run again"
fi

if [ "$external" = 1 ]; then
  log "keeping the certificates in $certs: not issued by this stack's CA (provided by the administrator)"
  for f in root-ca.pem indexer.pem indexer-key.pem admin.pem admin-key.pem; do
    [ -s "$certs/$f" ] || die "$certs/$f is missing"
  done
  for n in indexer admin; do
    head -n 1 "$certs/$n-key.pem" | grep -qx -- '-----BEGIN PRIVATE KEY-----' ||
      die "$certs/$n-key.pem must be an unencrypted PKCS#8 key (BEGIN PRIVATE KEY); convert it with: openssl pkcs8 -topk8 -nocrypt -in old.pem -out $n-key.pem"
    [ "$(pubkey pkey "$certs/$n-key.pem")" = "$(pubkey x509 "$certs/$n.pem")" ] ||
      die "$certs/$n-key.pem does not belong to $certs/$n.pem"
    out=$(openssl verify -CAfile "$certs/root-ca.pem" -untrusted "$certs/$n.pem" "$certs/$n.pem" 2>&1) ||
      die "$certs/$n.pem does not verify against $certs/root-ca.pem: $out"
  done
  set_perm 0640 0 "$INDEXER_ID" "$certs"/{root-ca,indexer,indexer-key,admin,admin-key}.pem
  log "  indexer: $(openssl x509 -in "$certs/indexer.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
  log "  admin:   $(openssl x509 -in "$certs/admin.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
else
  if [ ! -s "$ca/root-ca.key" ]; then
    log "new root CA in $ca (back it up: it issues the certificates of every other Wazuh node)"
    openssl req -x509 -new -nodes -newkey rsa:2048 -sha256 -days 3650 \
      -subj "/OU=Wazuh/O=Wazuh/L=California" -keyout "$ca/root-ca.key" -out "$ca/root-ca.pem" 2>/dev/null
    rm -f "$certs"/admin*.pem   # signed by a CA that is gone
  fi
  put_copy "$ca/root-ca.pem" "$certs/root-ca.pem" 0640 0 "$INDEXER_ID" || true

  if [ -s "$certs/indexer.pem" ] && [ -s "$certs/indexer-key.pem" ]; then
    log "keeping the indexer certificate (delete $certs/indexer*.pem and run again to issue a new one)"
    have=$(openssl x509 -in "$certs/indexer.pem" -noout -ext subjectAltName 2>/dev/null |
      tail -n +2 | tr -d ' ' | sed 's/IPAddress:/IP:/g' | tr ',' '\n')
    missing=$(printf '%s\n' "${sans[@]}" | grep -vxF -f <(printf '%s\n' "$have") || true)
    if [ -n "$missing" ]; then
      warn "the indexer certificate does not cover: $(printf '%s' "$missing" | paste -sd' ' -)"
      warn "clients using those names or addresses will fail TLS checks; to reissue: sudo rm $certs/indexer.pem $certs/indexer-key.pem && sudo $0 ${1:-}"
    fi
  else
    log "indexer certificate CN=$STACK_NAME, $san_list"
    issue indexer "$STACK_NAME" "$san_list"
    place indexer
  fi
  if [ -s "$certs/admin.pem" ] && [ -s "$certs/admin-key.pem" ]; then
    log "keeping the admin certificate"
  else
    log "admin certificate CN=admin"
    issue admin admin
    place admin
  fi
fi

# config/certs/nodes/: certificates of the cluster's nodes (no keys); their
# subjects join nodes_dn at container start (init-certs.sh).
node_certs=()
for f in "$certs/nodes"/*.pem; do
  [ -e "$f" ] || continue
  case $f in *-key.pem) die "$f: private keys don't belong in $certs/nodes, only the nodes' certificates" ;; esac
  ! grep -q 'PRIVATE KEY' "$f" || die "$f holds a private key; put only the nodes' certificates in $certs/nodes"
  out=$(openssl verify -CAfile "$certs/root-ca.pem" -untrusted "$f" "$f" 2>&1) ||
    die "$f does not verify against $certs/root-ca.pem: $out"
  set_perm 0640 0 "$INDEXER_ID" "$f"
  node_certs+=("$f")
done
if [ ${#node_certs[@]} -gt 0 ]; then
  log "nodes_dn: this node's certificate and ${#node_certs[@]} in $certs/nodes"
  for f in "${node_certs[@]}"; do
    log "  $(basename "$f"): $(openssl x509 -in "$f" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
  done
elif [ "$cluster_mode" = 1 ]; then
  log "nodes_dn: only this node's own certificate; with a certificate per node, put every node's certificate in $certs/nodes"
fi

# --- passwords ---------------------------------------------------------------
# 32 characters, at least one upper, lower, digit and symbol, from the set
# the Wazuh tools accept.
gen_password() {
  local p=""
  until [[ $p =~ [a-z] && $p =~ [A-Z] && $p =~ [0-9] && $p =~ [.,_+:@%^=~-] ]]; do
    p=$(head -c 1024 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9.,_+:@%^=~-' | cut -c1-32)
  done
  printf '%s' "$p"
}

# bcrypt hash with the indexer's own tool; the password goes in through the
# environment, not the command line.
hash_password() {
  local h
  h=$(PW=$1 docker run --rm -e PW --entrypoint /bin/bash "$image" -c \
    'JAVA_HOME=/usr/share/wazuh-indexer/jdk bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env PW' |
    tail -n 1)
  [[ $h =~ ^\$2[aby]\$[0-9]{2}\$ ]] || die "hash.sh did not return a bcrypt hash"
  printf '%s' "$h"
}

if [ "$CLUSTER_JOIN" = yes ]; then
  # The users live in the cluster's security index; this node only needs
  # the file to exist (it is read when a cluster is created, never here).
  if [ ! -s "$users" ]; then
    log "joining a cluster: no users or passwords of its own (they are the cluster's)"
    printf -- '---\n# This node joined an existing cluster: its users are in the cluster.\n_meta:\n  type: "internalusers"\n  config_version: 2\n' > "$users"
    chown 0:"$INDEXER_ID" "$users"
    chmod 0640 "$users"
  fi
elif [ -s "$cred" ] && [ -s "$users" ]; then
  log "keeping the existing passwords ($cred)"
elif [ -e "$cred" ] || [ -e "$users" ]; then
  die "only one of $cred and $users exists; restore the other from a backup"
else
  [ -z "$(ls -A "$dir/data")" ] ||
    die "$dir/data already holds an indexer, but there are no passwords for it; restore $cred and $users from a backup"
  log "new passwords for admin and kibanaserver"
  admin_pw=$(gen_password)
  kibana_pw=$(gen_password)
  admin_hash=$(hash_password "$admin_pw")
  kibana_hash=$(hash_password "$kibana_pw")
  tmp=$(mktemp "$dir/config/.internal_users.XXXXXX")
  cat > "$tmp" <<EOF
---
# Users of the indexer's security plugin, loaded into the security index on
# the first start only. Change passwords later with securityadmin.sh
# (docs/wazuh-indexer.md); editing this file alone changes nothing.
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "$admin_hash"
  reserved: true
  backend_roles:
  - "admin"
  description: "Administrator (Wazuh manager and dashboard log in as admin)"

kibanaserver:
  hash: "$kibana_hash"
  reserved: true
  description: "Wazuh dashboard server"
EOF
  chown 0:"$INDEXER_ID" "$tmp"
  chmod 0640 "$tmp"
  mv "$tmp" "$users"
  tmp=$(mktemp "$dir/credentials/.indexer.env.XXXXXX")
  {
    echo "# Wazuh indexer $STACK_NAME, created $(date -u +%Y-%m-%dT%H:%M:%SZ)."
    echo "# The only record of these passwords: keep it, back it up."
    echo "WAZUH_INDEXER_ADMIN_PASSWORD=$admin_pw"
    echo "WAZUH_INDEXER_KIBANASERVER_PASSWORD=$kibana_pw"
  } > "$tmp"
  chmod 0600 "$tmp"
  mv "$tmp" "$cred"
  unset admin_pw kibana_pw
fi

# --- configuration and Compose files -----------------------------------------
config_changed=0
if [ "$cluster_mode" = 1 ]; then
  seed_list=$(printf '"%s:9300", ' "${seeds[@]}")
  discovery="discovery.seed_hosts: [${seed_list%, }]"$'\n'"network.publish_host: \"$publish_host\""
  # The nodes that may form the cluster. Ignored by a node that already
  # belongs to one; a new node needs a majority of them to bootstrap.
  # Without CLUSTER_MANAGER_NODES only a new first node names itself.
  if [ ${#managers[@]} -gt 0 ]; then
    manager_list=$(printf '"%s", ' "${managers[@]}")
    discovery+=$'\n'"cluster.initial_cluster_manager_nodes: [${manager_list%, }]"
  elif [ "$CLUSTER_JOIN" = no ] && [ -z "$(ls -A "$dir/data")" ]; then
    discovery+=$'\n'"cluster.initial_cluster_manager_nodes: [\"$STACK_NAME\"]"
  fi
  log "cluster: seed hosts ${seeds[*]}, publishing $publish_host:9300$([ "$CLUSTER_JOIN" = yes ] && echo ", joining")${managers:+, initial cluster managers ${managers[*]}}"
else
  discovery="discovery.type: single-node"
fi
# Node roles and attributes, written after node.name.
node_extra=""
if [ ${#roles[@]} -gt 0 ]; then
  role_list=$(printf '"%s", ' "${roles[@]}")
  node_extra+="node.roles: [${role_list%, }]"
fi
for a in "${attrs[@]}"; do
  [ -z "$node_extra" ] || node_extra+=$'\n'
  node_extra+="node.attr.${a%%=*}: \"${a#*=}\""
done
[ ${#roles[@]} -eq 0 ] || log "node roles: ${roles[*]}"
[ ${#attrs[@]} -eq 0 ] || log "node attributes: ${attrs[*]}"
os_content=$(DISCOVERY=$discovery NODE_EXTRA=$node_extra CLUSTER_NAME=$CLUSTER_NAME awk '
  $0 == "discovery.type: single-node" { print ENVIRON["DISCOVERY"]; next }
  $0 == "cluster.name: \"wazuh-cluster\"" { print "cluster.name: \"" ENVIRON["CLUSTER_NAME"] "\""; next }
  { print }
  /^node\.name:/ && ENVIRON["NODE_EXTRA"] != "" { print ENVIRON["NODE_EXTRA"] }' <<< "${TPL[opensearch.yml.in]}" |
  sed "s/@NODE_NAME@/$STACK_NAME/g")
if put_content "$os_yml" 0640 0 "$INDEXER_ID" "$os_content"; then
  log "wrote $os_yml"
  config_changed=1
fi
log "JVM heap $INDEXER_HEAP ($heap_from)"
if put_content "$dir/config/$STACK_NAME-jvm.env" 0644 0 0 \
  "$(printf '# Written by deploy.sh from INDEXER_HEAP; run deploy.sh to change it.\nOPENSEARCH_JAVA_OPTS=-Xms%s -Xmx%s' "$INDEXER_HEAP" "$INDEXER_HEAP")"; then
  log "wrote $dir/config/$STACK_NAME-jvm.env"
fi
if put_content "$dir/init-certs.sh" 0644 0 0 "${TPL[init-certs.sh]}"; then
  log "wrote $dir/init-certs.sh"
  config_changed=1
fi
compose_yml=$(render docker-compose.yml.in)
if put_content "$dir/docker-compose.yml" 0644 0 0 "$compose_yml"; then
  log "wrote $dir/docker-compose.yml"
fi
if [ ! -f "$env_file" ]; then
  :
elif [ "$env_file" -ef "$dir/.env" ]; then
  set_perm 0644 0 0 "$dir/.env"
elif put_copy "$env_file" "$dir/.env" 0644 0 0; then
  log "wrote $dir/.env from $env_file"
fi

# --- start -------------------------------------------------------------------
existed=0
docker container inspect "$STACK_NAME" >/dev/null 2>&1 && existed=1
log "starting $STACK_NAME"
"${compose[@]}" up -d
if [ "$existed" = 1 ] && [ "$config_changed" = 1 ]; then
  log "restarting $STACK_NAME for the new opensearch.yml / init-certs.sh"
  "${compose[@]}" restart indexer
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

host=$INDEXER_BIND
[ "$host" = 0.0.0.0 ] && host=127.0.0.1
# Connect to $host, but check the certificate against a name it holds (the
# first DNS name; "*" of a wildcard replaced by the instance name).
tls_name=$(openssl x509 -in "$certs/indexer.pem" -noout -ext subjectAltName 2>/dev/null |
  tail -n +2 | tr ',' '\n' | sed -n 's/^ *DNS://p' | head -n 1)
tls_name=${tls_name/#\*/$STACK_NAME}
tls_name=${tls_name:-$host}
# As admin: with the password where this node has one, else (a node that
# joined a cluster) with the admin certificate.
api() {
  local auth=(--cert "$certs/admin.pem" --key "$certs/admin-key.pem")
  if [ -s "$cred" ]; then
    printf 'user = "admin:%s"\n' "$(sed -n 's/^WAZUH_INDEXER_ADMIN_PASSWORD=//p' "$cred")" |
      curl -sS --cacert "$certs/root-ca.pem" --connect-to "$tls_name:$INDEXER_PORT:$host:$INDEXER_PORT" \
        --config - "https://$tls_name:$INDEXER_PORT/$1"
  else
    curl -sS --cacert "$certs/root-ca.pem" --connect-to "$tls_name:$INDEXER_PORT:$host:$INDEXER_PORT" \
      "${auth[@]}" "https://$tls_name:$INDEXER_PORT/$1"
  fi
}
health=$(api _cluster/health) ||
  die "the indexer does not answer on https://$host:$INDEXER_PORT (checked as $tls_name)"
cluster=$(printf '%s' "$health" | grep -o '"status":"[a-z]*"' | cut -d'"' -f4)
[ -n "$cluster" ] || die "admin login failed: $health"
nodes=$(api '_cat/nodes?h=name' | sort | paste -sd' ' -)
if [ "$cluster_mode" = 1 ]; then
  grep -qw -- "$STACK_NAME" <<< "$nodes" || die "$STACK_NAME is not in the cluster's nodes ($nodes)"
fi

# --- user for the Wazuh manager ------------------------------------------------
# The manager (alerts through Filebeat, vulnerability and inventory states)
# logs in as "wazuh-manager", not as admin: role wazuh_manager may only write
# the wazuh-alerts/archives/states indices and their templates. Created on
# the node that holds the passwords; the password goes into $cred. Bump
# MANAGER_ROLE_VERSION when the role changes, so existing clusters get it.
MANAGER_USER=wazuh-manager
MANAGER_ROLE=wazuh_manager
MANAGER_ROLE_VERSION=2
# As the admin certificate (the security plugin's super admin), with the
# request body on stdin when DATA=1. Prints the HTTP status, then the body.
sec_api() {
  local method=$1 path=$2 data=()
  [ "${DATA:-0}" = 1 ] && data=(-H 'Content-Type: application/json' --data-binary @-)
  curl -sS -X "$method" -w '\n%{http_code}' --cacert "$certs/root-ca.pem" \
    --cert "$certs/admin.pem" --key "$certs/admin-key.pem" \
    --connect-to "$tls_name:$INDEXER_PORT:$host:$INDEXER_PORT" "${data[@]}" \
    "https://$tls_name:$INDEXER_PORT/_plugins/_security/api/$path" < "${DATA_FILE:-/dev/null}" |
    { body=$(cat); printf '%s\n%s\n' "${body##*$'\n'}" "${body%$'\n'*}"; }
}
manager_user_state="none on this node (created on the node that holds the passwords)"
if [ -s "$cred" ]; then
  role_desc="docker-stacks $MANAGER_ROLE v$MANAGER_ROLE_VERSION: Wazuh manager writes alerts, archives and states"
  role_json=$(cat <<EOF
{
  "description": "$role_desc",
  "cluster_permissions": [
    "cluster_monitor", "cluster_composite_ops",
    "indices:admin/template/get", "indices:admin/template/put",
    "indices:admin/index_template/get", "indices:admin/index_template/put",
    "cluster:admin/ingest/pipeline/get", "cluster:admin/ingest/pipeline/put",
    "indices:data/write/reindex"
  ],
  "index_permissions": [
    { "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
      "allowed_actions": ["crud", "create_index", "indices:admin/mapping/put",
        "indices:monitor/settings/get", "indices:admin/settings/update"] },
    { "index_patterns": ["wazuh-states-*"],
      "allowed_actions": ["crud", "create_index", "manage"] },
    { "index_patterns": ["*"],
      "allowed_actions": ["indices_monitor"] }
  ]
}
EOF
)
  out=$(sec_api GET "roles/$MANAGER_ROLE")
  if [ "$(head -n 1 <<< "$out")" != 200 ] || ! grep -qF "\"$role_desc\"" <<< "$out"; then
    out=$(DATA=1 DATA_FILE=<(printf '%s' "$role_json") sec_api PUT "roles/$MANAGER_ROLE")
    [[ $(head -n 1 <<< "$out") == 20[01] ]] || die "creating role $MANAGER_ROLE failed: $(tail -n +2 <<< "$out")"
    log "indexer role $MANAGER_ROLE (v$MANAGER_ROLE_VERSION)"
  fi
  out=$(sec_api GET "rolesmapping/$MANAGER_ROLE")
  if [ "$(head -n 1 <<< "$out")" != 200 ] || ! grep -qF "\"users\":[\"$MANAGER_USER\"]" <<< "$out"; then
    out=$(DATA=1 DATA_FILE=<(printf '{"users": ["%s"], "description": "%s"}' "$MANAGER_USER" "$role_desc") \
      sec_api PUT "rolesmapping/$MANAGER_ROLE")
    [[ $(head -n 1 <<< "$out") == 20[01] ]] || die "mapping role $MANAGER_ROLE failed: $(tail -n +2 <<< "$out")"
    log "indexer role $MANAGER_ROLE mapped to user $MANAGER_USER"
  fi
  manager_pw=$(sed -n 's/^WAZUH_INDEXER_MANAGER_PASSWORD=//p' "$cred")
  user_status=$(sec_api GET "internalusers/$MANAGER_USER" | head -n 1)
  if [ -z "$manager_pw" ] || [ "$user_status" != 200 ]; then
    if [ -z "$manager_pw" ]; then
      manager_pw=$(gen_password)
      new_pw=1
    else
      new_pw=0
    fi
    out=$(DATA=1 DATA_FILE=<(printf '{"password": "%s", "description": "Wazuh manager (docker-stacks)"}' "$manager_pw") \
      sec_api PUT "internalusers/$MANAGER_USER")
    [[ $(head -n 1 <<< "$out") == 20[01] ]] || die "creating user $MANAGER_USER failed: $(tail -n +2 <<< "$out")"
    if [ "$new_pw" = 1 ]; then
      tmp=$(mktemp "$dir/credentials/.indexer.env.XXXXXX")
      cat "$cred" > "$tmp"
      echo "WAZUH_INDEXER_MANAGER_PASSWORD=$manager_pw" >> "$tmp"
      chmod 0600 "$tmp"
      mv "$tmp" "$cred"
      log "indexer user $MANAGER_USER: new password in $cred"
    else
      log "indexer user $MANAGER_USER created with the password in $cred"
    fi
  fi
  # The user must log in and hold the role.
  authinfo=$(printf 'user = "%s:%s"\n' "$MANAGER_USER" "$manager_pw" |
    curl -sS --cacert "$certs/root-ca.pem" --connect-to "$tls_name:$INDEXER_PORT:$host:$INDEXER_PORT" \
      --config - "https://$tls_name:$INDEXER_PORT/_plugins/_security/authinfo" 2>&1) || true
  grep -q "\"$MANAGER_ROLE\"" <<< "$authinfo" || die "user $MANAGER_USER can't log in or lacks role $MANAGER_ROLE: $authinfo"
  unset manager_pw
  manager_user_state="$MANAGER_USER (password WAZUH_INDEXER_MANAGER_PASSWORD in $cred)"
fi

# --- watchdog (cluster only) ---------------------------------------------------
# Restarts this node's container when OpenSearch bug #19150 leaves a primary
# shard "not in primary mode" after the cluster lost its cluster manager
# (watchdog.sh). A long-running service, not a timer: no systemd start/stop
# records every minute.
wd_unit=/etc/systemd/system/watchdog-wazuh-indexer@.service
wd_svc=watchdog-wazuh-indexer@$STACK_NAME.service
wd_halted=/var/lib/watchdog-wazuh-indexer/$STACK_NAME/halted
if [ "$cluster_mode" = 1 ] && [ "$INDEXER_WATCHDOG" = yes ]; then
  wd_changed=0
  if put_content "$dir/watchdog.sh" 0750 0 0 "${TPL[watchdog.sh]}"; then
    log "wrote $dir/watchdog.sh"
    wd_changed=1
  fi
  if put_content "$wd_unit" 0644 0 0 "${TPL[watchdog-wazuh-indexer@.service]}"; then
    log "wrote $wd_unit"
    systemctl daemon-reload
    wd_changed=1
  fi
  if ! systemctl is-enabled -q "$wd_svc" 2>/dev/null; then
    systemctl enable -q "$wd_svc"
    log "watchdog $wd_svc enabled"
  fi
  if [ -e "$wd_halted" ]; then
    # Halted after 3 restarts in 24 hours: leave it failed for the admin.
    warn "watchdog $wd_svc is halted (3 restarts in 24 hours); check the cluster, then: sudo rm $wd_halted && sudo systemctl restart $wd_svc"
    watchdog_state="HALTED ($wd_svc): see the warning above"
  else
    if ! systemctl is-active -q "$wd_svc"; then
      systemctl start "$wd_svc"
      log "watchdog $wd_svc started"
    elif [ "$wd_changed" = 1 ]; then
      systemctl restart "$wd_svc"
      log "watchdog $wd_svc restarted (new version)"
    fi
    wd_count=0
    if [ -s "${wd_halted%/*}/restarts" ]; then
      wd_count=$(awk -v s=$(( $(date +%s) - 86400 )) '$1 >= s' "${wd_halted%/*}/restarts" | wc -l)
    fi
    watchdog_state="running ($wd_svc), $wd_count of 3 restarts used in the last 24 hours"
  fi
else
  if systemctl is-enabled -q "$wd_svc" 2>/dev/null || systemctl is-active -q "$wd_svc" 2>/dev/null; then
    systemctl disable -q --now "$wd_svc"
    log "watchdog $wd_svc stopped and disabled"
  fi
  watchdog_state="off$([ "$cluster_mode" = 1 ] && echo " (INDEXER_WATCHDOG=no)" || echo " (single node)")"
fi

cat <<EOF

$STACK_NAME is running: cluster status $cluster, nodes: $nodes.
  REST API     https://$INDEXER_BIND:$INDEXER_PORT  (published on every interface when 0.0.0.0)
  passwords    $([ -s "$cred" ] && echo "$cred  (root only)" || echo "none on this node: those of the cluster")
  manager user $manager_user_state
  root CA      $ca  (root only; back it up)
  manage       cd $dir && sudo docker compose ps | logs | restart
  watchdog     $watchdog_state

Next:
  - scripts/harden.sh, once per host, if not done yet (needs a reboot)
  - restrict who can reach port $INDEXER_PORT: docs/wazuh-indexer.md
EOF
