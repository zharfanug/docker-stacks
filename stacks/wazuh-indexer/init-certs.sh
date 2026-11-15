#!/usr/bin/env bash
# Runs in the indexer container before the image's own entrypoint, on every
# start. Writes the indexer's opensearch.yml from the file in /init, with
#   plugins.security.authcz.admin_dn = subject (DN) of config/certs/admin.pem
#   plugins.security.nodes_dn        = subject of config/certs/indexer.pem,
#                                      then those of config/certs/nodes/*.pem
# whatever they held before. config/certs/nodes/ holds the certificates of
# the cluster's nodes (no keys), so that every node accepts the others.
# Replacing certificates and restarting the container is then enough: the
# names follow the certificates.
#
# Uses the JDK's keytool (the image has no openssl).
#
# Sourcing this file only defines the functions (used by the tests).
set -euo pipefail

CONF=/usr/share/wazuh-indexer/config
CERTS=$CONF/certs
NODES_DIR=$CERTS/nodes
TEMPLATE=/init/opensearch.yml
KEYTOOL=/usr/share/wazuh-indexer/jdk/bin/keytool

die() { printf 'init-certs: %s\n' "$*" >&2; exit 1; }

# A DN exactly as OpenSearch compares it (Java's RFC 2253 form of the
# certificate subject), e.g. CN=*.example.net,OU=Ops,O=Example,C=ID.
# Only what keytool and Java print the same way is accepted:
#  - attributes Java writes by name: CN L ST O OU C STREET DC UID (others,
#    such as EMAILADDRESS or SERIALNUMBER, Java writes as OID=#hex);
#  - values without the characters Java escapes: , + = " \ < > ; #, and
#    without spaces at either end;
#  - "," between attributes, "+" inside a multi-valued name, no spaces.
DN_ATTR='(CN|L|ST|O|OU|C|STREET|DC|UID)'
DN_VALUE='[^,+="\<>;#[:cntrl:][:space:]]([^,+="\<>;#[:cntrl:]]*[^,+="\<>;#[:cntrl:][:space:]])?'
DN_RE="^${DN_ATTR}=${DN_VALUE}([,+]${DN_ATTR}=${DN_VALUE})*\$"
valid_dn() { [[ $1 =~ $DN_RE ]]; }

# keytool prints subjects as "CN=x, O=y, C=z" and "CN=a + UID=b"; Java's
# RFC 2253 form has no spaces there. Only ", " or " + " followed by "attr="
# is a separator.
normalize_dn() { sed -E 's/, ([A-Za-z][A-Za-z0-9.]*=)/,\1/g; s/ \+ ([A-Za-z][A-Za-z0-9.]*=)/+\1/g'; }

# Subject of the first certificate in a PEM file, RFC 2253. keytool writes
# UTF-8 whatever the container's locale (otherwise non-ASCII letters come
# out as "?").
subject_dn() {
  local out dn
  [ -r "$1" ] || die "$1 is missing or not readable by user $(id -u)"
  out=$("$KEYTOOL" -J-Dstdout.encoding=UTF-8 -J-Dsun.stdout.encoding=UTF-8 -printcert -file "$1" 2>&1) ||
    die "keytool can't read $1: $out"
  dn=$(printf '%s\n' "$out" | sed -n 's/^Owner: //p' | head -n 1 | normalize_dn)
  valid_dn "$dn" ||
    die "unsupported subject in $1: '$dn' (supported: attributes CN L ST O OU C STREET DC UID, values without , + = \" \\ < > ; #)"
  printf '%s' "$dn"
}

# Subjects of the certificates in a folder: the first certificate of each
# *.pem, in name order, one per line. A private key in the folder (a
# *-key.pem file, or "PRIVATE KEY" in a file) is refused: only the nodes'
# certificates belong there. A missing or empty folder gives nothing.
folder_dns() {
  local dir=$1 f
  [ -d "$dir" ] || return 0
  for f in "$dir"/*.pem; do
    [ -e "$f" ] || continue
    case $f in *-key.pem) die "$f: private keys don't belong in $dir, only the nodes' certificates" ;; esac
    ! grep -q 'PRIVATE KEY' "$f" || die "$f holds a private key; put only the nodes' certificates in $dir"
    subject_dn "$f" || exit 1
    echo
  done
}

# The DNs for nodes_dn: $1 (this node's own) first, then those of the
# certificates in folder $2, without duplicates.
node_dn_list() {
  local extra
  extra=$(folder_dns "$2") || return 1
  printf '%s\n%s\n' "$1" "$extra" | awk 'NF && !seen[$0]++'
}

# opensearch.yml on stdin, written to stdout with the list under each key
# replaced:
#   plugins.security.authcz.admin_dn   <- $1
#   plugins.security.nodes_dn          <- $2, $3, ... (one item each)
# A key matches at the start of a line (flat keys, as opensearch.yml uses
# them): ^plugins\.security\.authcz\.admin_dn[ \t]*: and
# ^plugins\.security\.nodes_dn[ \t]*: . Everything on the key line after
# the colon (an inline value or list) is replaced. The list items after it,
# ^[ \t]*-([ \t]|$) , are dropped whatever they hold; comments and blank
# lines among them are kept. Each key must appear exactly once; a multi-line
# flow list ("key: [" ... "]") or block scalar ("key: |") is refused.
# CRLF line ends are written as LF.
set_dns() {
  local admin=${1-} dn
  shift || true
  [ $# -ge 1 ] || { printf 'init-certs: no node DN\n' >&2; return 1; }
  for dn in "$admin" "$@"; do
    valid_dn "$dn" || { printf 'init-certs: not a DN: %s\n' "$dn" >&2; return 1; }
  done
  ADMIN_DN=$admin NODE_DNS=$(printf '%s\n' "$@") awk '
    function value_ok(line,   v) {
      v = line
      sub(/^[^:]*:[ \t]*/, "", v)
      sub(/[ \t]+#.*$/, "", v)
      if (v ~ /^\[/ && v !~ /\][ \t]*$/) return "a flow list over several lines"
      if (v ~ /^[|>]/) return "a block scalar"
      return ""
    }
    function key(name, dns,   why, n, i, d) {
      why = value_ok($0)
      if (why != "") { err = err sprintf("line %d: %s is %s, not supported\n", NR, name, why) }
      print name ":"
      n = split(dns, d, "\n")
      for (i = 1; i <= n; i++) print "- \"" d[i] "\""
      skip = 1
    }
    { sub(/\r$/, "") }
    skip && /^[ \t]*-([ \t]|$)/ { next }
    skip && /^[ \t]*(#|$)/      { print; next }
    { skip = 0 }
    /^plugins\.security\.authcz\.admin_dn[ \t]*:/ { na++; key("plugins.security.authcz.admin_dn", ENVIRON["ADMIN_DN"]); next }
    /^plugins\.security\.nodes_dn[ \t]*:/         { nn++; key("plugins.security.nodes_dn", ENVIRON["NODE_DNS"]); next }
    { print }
    END {
      if (na != 1) err = err sprintf("plugins.security.authcz.admin_dn found %d times, expected once\n", na)
      if (nn != 1) err = err sprintf("plugins.security.nodes_dn found %d times, expected once\n", nn)
      if (err != "") { printf "%s", err > "/dev/stderr"; exit 2 }
    }'
}

main() {
  local node_dn admin_dn list out dn
  local -a node_dns
  [ -r "$TEMPLATE" ] || die "$TEMPLATE is missing"
  node_dn=$(subject_dn "$CERTS/indexer.pem")
  admin_dn=$(subject_dn "$CERTS/admin.pem")
  list=$(node_dn_list "$node_dn" "$NODES_DIR") || die "can't read the certificates in $NODES_DIR"
  mapfile -t node_dns <<< "$list"
  out=$(set_dns "$admin_dn" "${node_dns[@]}" < "$TEMPLATE") || die "can't set the DNs in $TEMPLATE"
  printf '%s\n' "$out" > "$CONF/opensearch.yml.tmp"
  chmod 0640 "$CONF/opensearch.yml.tmp"
  mv -f "$CONF/opensearch.yml.tmp" "$CONF/opensearch.yml"
  for dn in "${node_dns[@]}"; do printf 'init-certs: nodes_dn "%s"\n' "$dn"; done
  printf 'init-certs: admin_dn "%s"\n' "$admin_dn"
  exec /entrypoint.sh "$@"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
