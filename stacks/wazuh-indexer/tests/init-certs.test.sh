#!/usr/bin/env bash
# Tests for init-certs.sh: valid_dn, normalize_dn and set_dns (the
# rewriting of nodes_dn / admin_dn in opensearch.yml).
#
#   bash tests/init-certs.test.sh
#
# Needs bash, awk and sed. With python3 + PyYAML, every rewritten file is
# also parsed as YAML. Where keytool and a JDK are found (the indexer
# image: /usr/share/wazuh-indexer/jdk), certificates with various subjects
# are created and the DN init-certs.sh reads with keytool is compared with
# the one Java (and so OpenSearch) computes:
#
#   docker run --rm -v "$PWD:/t:ro" --entrypoint bash wazuh/wazuh-indexer:4.14.1 /t/tests/init-certs.test.sh
#
# SC2015: "check && ok ... || nok ..." is safe here, ok and nok always succeed.
# SC2317: the subject_dn stub in scan() is called by init-certs.sh.
# shellcheck disable=SC2015,SC2317 source-path=SCRIPTDIR
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../init-certs.sh
. "$HERE/../init-certs.sh"
set +e   # init-certs.sh sets -e; the tests check exit codes themselves

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
# Lines that differ between two texts (- first, + second); the indexer
# image has no diff.
show_diff() {
  if command -v diff > /dev/null; then
    diff <(printf '%s\n' "$1") <(printf '%s\n' "$2") | grep '^[<>]' | sed 's/^</-/; s/^>/+/'
  else
    printf -- '- %s\n' "$1"; printf -- '+ %s\n' "$2"
  fi
}
# Number of lines that differ, for texts with the same number of lines.
count_diff() {
  local -a x y
  local i n=0
  mapfile -t x <<< "$1"
  mapfile -t y <<< "$2"
  [ ${#x[@]} -eq ${#y[@]} ] || { echo 999; return; }
  for i in "${!x[@]}"; do [ "${x[$i]}" = "${y[$i]}" ] || n=$((n + 1)); done
  echo $n
}
ok() { pass=$((pass + 1)); printf 'ok    %s\n' "$1"; }
nok() {
  fail=$((fail + 1))
  printf 'FAIL  %s\n' "$1"
  shift
  [ $# -eq 0 ] || printf '%s\n' "$@" | sed 's/^/      /'
}

YAML=0
python3 -c 'import yaml' 2>/dev/null && YAML=1
# Prints the two lists of a YAML file as JSON.
yaml_lists() {
  python3 -c '
import json, sys, yaml
d = yaml.safe_load(sys.stdin) or {}
print(json.dumps([d.get("plugins.security.authcz.admin_dn"), d.get("plugins.security.nodes_dn")]))'
}

A='CN=admin,O=Example Corp,OU=Security,L=Jakarta,ST=DKI Jakarta,C=ID'
N='CN=*.example.net,O=Example Corp,OU=Security,L=Jakarta,ST=DKI Jakarta,C=ID'

# pos NAME INPUT EXPECTED [ADMIN] [NODE]: set_dns succeeds, prints exactly
# EXPECTED, and the result parses as YAML with one DN in each list.
pos() {
  local name=$1 in=$2 exp=$3 a=${4-$A} n=${5-$N} out rc got want
  out=$(printf '%s' "$in" | set_dns "$a" "$n" 2> "$TMP/err")
  rc=$?
  if [ $rc -ne 0 ]; then nok "$name" "exit $rc" "$(cat "$TMP/err")"; return; fi
  if [ "$out" != "$exp" ]; then
    nok "$name" "output differs (- expected, + got):" "$(show_diff "$exp" "$out")"
    return
  fi
  if [ $YAML = 1 ]; then
    got=$(printf '%s\n' "$out" | yaml_lists 2>&1)
    want=$(A="$a" N="$n" python3 -c 'import json, os; print(json.dumps([[os.environ["A"]], [os.environ["N"]]]))')
    [ "$got" = "$want" ] || { nok "$name" "YAML lists: $got" "expected:   $want"; return; }
  fi
  ok "$name"
}

# neg NAME INPUT PATTERN [ADMIN] [NODE]: set_dns fails and its error
# message matches PATTERN (grep -E).
neg() {
  local name=$1 in=$2 pat=$3 a=${4-$A} n=${5-$N} rc
  printf '%s' "$in" | set_dns "$a" "$n" > /dev/null 2> "$TMP/err"
  rc=$?
  if [ $rc -eq 0 ]; then nok "$name" "succeeded, should have failed"; return; fi
  grep -qE -- "$pat" "$TMP/err" || { nok "$name" "exit $rc, but the error doesn't match /$pat/:" "$(cat "$TMP/err")"; return; }
  ok "$name"
}

echo "== valid_dn: accepted"
for dn in \
  "$A" "$N" \
  'CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US' \
  'CN=a' 'C=ID' 'CN=*' 'CN=*.example.net' 'O=A&B /|x' 'CN=a[1]' "CN=O'Brien" \
  'DC=example,DC=net' 'UID=jdoe,DC=example,DC=net' 'STREET=Jl. Sudirman 1,CN=x' \
  'CN=a+UID=b,O=c' 'CN=Café,O=Sûr' 'CN=idx-c.example.net,OU=Ops,O=Example Corp,L=Jakarta,ST=DKI Jakarta,C=ID'; do
  if valid_dn "$dn"; then ok "valid_dn '$dn'"; else nok "valid_dn '$dn'" "refused"; fi
done

echo "== valid_dn: refused"
for dn in \
  '' ' ' '@ADMIN_DN@' '@NODES_DN@' 'admin' 'cn' '=a' 'CN=' 'CN=a,' ',CN=a' 'CN=a,,O=b' \
  '1CN=a' '-CN=a' 'C N=a' 'CN=a, O=b' 'CN=a ,O=b' ' CN=a' 'CN=a ' 'CN=a,O=b ' 'CN= a' \
  'CN=a\,b,O=c' 'CN=\#a' 'CN=#a' 'CN=x#y' 'CN=x#' 'CN="a"' 'O="Foo, Inc.",C=US' 'CN=a=b' 'CN=a;O=b' 'CN=<a>' \
  'cn=a' 'Cn=a' 'EMAILADDRESS=a@b.c,CN=x' 'OID.2.5.4.5=123,CN=x' 'SERIALNUMBER=1,CN=x' '2.5.4.3=a' \
  'CN=a+' '+CN=a' 'CN=a+UID' 'CN=a + UID=b' 'CN=a+ UID=b' 'CN=a +UID=b' \
  $'CN=a\n- "CN=evil"' $'CN=a"\nplugins.security.authcz.admin_dn:' $'CN=a\tO=b' $'CN=a\r' $'CN=a\x01'; do
  if valid_dn "$dn"; then nok "valid_dn $(printf '%q' "$dn")" "accepted"; else ok "valid_dn refuses $(printf '%q' "$dn")"; fi
done

echo "== normalize_dn (keytool form -> RFC 2253)"
while IFS='|' read -r in want; do
  got=$(printf '%s\n' "$in" | normalize_dn)
  if [ "$got" = "$want" ]; then ok "normalize '$in'"; else nok "normalize '$in'" "got  '$got'" "want '$want'"; fi
done <<'EOF'
CN=admin, OU=Wazuh, O=Wazuh, L=California, C=US|CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US
CN=*.example.net, O=Example Corp, OU=Security, L=Jakarta, ST=DKI Jakarta, C=ID|CN=*.example.net,O=Example Corp,OU=Security,L=Jakarta,ST=DKI Jakarta,C=ID
CN=a|CN=a
EMAILADDRESS=a@b.c, CN=x|EMAILADDRESS=a@b.c,CN=x
OID.2.5.4.5=123, CN=x|OID.2.5.4.5=123,CN=x
DC=example, DC=net|DC=example,DC=net
CN=x, O="Foo, Inc.", C=US|CN=x,O="Foo, Inc.",C=US
CN=Doe, John, O=x|CN=Doe, John,O=x
CN=a,O=b|CN=a,O=b
CN=a + UID=b, O=c|CN=a+UID=b,O=c
CN=a + b, O=c|CN=a + b,O=c
EOF

echo "== keytool output -> DN is refused when it can't be compared safely"
for in in 'CN=x, O="Foo, Inc.", C=US' 'CN=Doe, John, O=x' 'CN=a\, b, O=x' 'CN="a=b", O=c' 'CN=x, EMAILADDRESS=a@b.c' 'CN=a + b, O=c'; do
  dn=$(printf '%s\n' "$in" | normalize_dn)
  if valid_dn "$dn"; then nok "refuse '$in'" "accepted as '$dn'"; else ok "refuse '$in'"; fi
done

echo "== set_dns: rewrites"

in=$(cat <<'EOF'
network.host: "0.0.0.0"
plugins.security.authcz.admin_dn:
- "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.nodes_dn:
- "CN=wdl01,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.restapi.roles_enabled:
- "all_access"
- "security_rest_api_access"
EOF
)
exp=$(cat <<EOF
network.host: "0.0.0.0"
plugins.security.authcz.admin_dn:
- "$A"
plugins.security.nodes_dn:
- "$N"
plugins.security.restapi.roles_enabled:
- "all_access"
- "security_rest_api_access"
EOF
)
pos "deploy.sh defaults; the next list is kept" "$in" "$exp"

in=$(cat <<'EOF'
plugins.security.nodes_dn:
  - "CN=wazuh1.indexer,OU=Wazuh,O=Wazuh,L=California,C=US"
  - "CN=wazuh2.indexer,OU=Wazuh,O=Wazuh,L=California,C=US"
  - "CN=wazuh3.indexer,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.authcz.admin_dn:
  - "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.ssl.http.enabled: true
EOF
)
exp=$(cat <<EOF
plugins.security.nodes_dn:
- "$N"
plugins.security.authcz.admin_dn:
- "$A"
plugins.security.ssl.http.enabled: true
EOF
)
pos "three node DNs, indented items, nodes_dn first" "$in" "$exp"

in=$(cat <<'EOF'
plugins.security.authcz.admin_dn:
- CN=admin,O=x   # old admin
plugins.security.nodes_dn:
- 'CN=a,O=x'
-   "CN=b,O=x"
-
cluster.name: "wazuh-cluster"
EOF
)
exp=$(cat <<EOF
plugins.security.authcz.admin_dn:
- "$A"
plugins.security.nodes_dn:
- "$N"
cluster.name: "wazuh-cluster"
EOF
)
pos "unquoted, single-quoted, extra spaces, commented and empty items" "$in" "$exp"

in=$(cat <<'EOF'
plugins.security.authcz.admin_dn: ["CN=a,O=x", "CN=b,O=x"]
plugins.security.nodes_dn: "CN=n,O=x"   # inline
path.data: /var/lib/wazuh-indexer
EOF
)
exp=$(cat <<EOF
plugins.security.authcz.admin_dn:
- "$A"
plugins.security.nodes_dn:
- "$N"
path.data: /var/lib/wazuh-indexer
EOF
)
pos "inline flow list and inline scalar" "$in" "$exp"

in=$(cat <<'EOF'
plugins.security.authcz.admin_dn :   # admins
- "CN=a"
plugins.security.nodes_dn	:
- "CN=n"
EOF
)
exp=$(cat <<EOF
plugins.security.authcz.admin_dn:
- "$A"
plugins.security.nodes_dn:
- "$N"
EOF
)
pos "space / tab before the colon, comment on the key line" "$in" "$exp"

in=$(cat <<'EOF'
plugins.security.authcz.admin_dn:
  # the admin certificate
  - "CN=old1"

  - "CN=old2"
plugins.security.nodes_dn:
- "CN=n"

# --- audit
plugins.security.audit.type: internal_opensearch
EOF
)
exp=$(cat <<EOF
plugins.security.authcz.admin_dn:
- "$A"
  # the admin certificate

plugins.security.nodes_dn:
- "$N"

# --- audit
plugins.security.audit.type: internal_opensearch
EOF
)
pos "comments and blank lines among the items are kept, items dropped" "$in" "$exp"

in=$(cat <<'EOF'
#plugins.security.authcz.admin_dn:
#- "CN=commented"
plugins.security.nodes_dn_dynamic_config_enabled: false
plugins.security.authcz.admin_dn_extra:
- "CN=keep1"
plugins.security.authcz.impersonation_dn:
  "CN=spock,OU=client":
    - worf
plugins.security.authcz.admin_dn:
- "CN=old"
xplugins.security.nodes_dn:
- "CN=keep2"
plugins.security.nodesdn:
- "CN=keep3"
plugins.security.nodes_dn:
- "CN=old"
EOF
)
exp=$(cat <<EOF
#plugins.security.authcz.admin_dn:
#- "CN=commented"
plugins.security.nodes_dn_dynamic_config_enabled: false
plugins.security.authcz.admin_dn_extra:
- "CN=keep1"
plugins.security.authcz.impersonation_dn:
  "CN=spock,OU=client":
    - worf
plugins.security.authcz.admin_dn:
- "$A"
xplugins.security.nodes_dn:
- "CN=keep2"
plugins.security.nodesdn:
- "CN=keep3"
plugins.security.nodes_dn:
- "$N"
EOF
)
pos "look-alike keys are left alone" "$in" "$exp"

in=$(cat <<'EOF'
plugins.security.authcz.admin_dn:
- "@ADMIN_DN@"
plugins.security.nodes_dn:
- "@NODES_DN@"
EOF
)
exp=$(cat <<EOF
plugins.security.authcz.admin_dn:
- "$A"
plugins.security.nodes_dn:
- "$N"
EOF
)
pos "placeholder values are replaced like any value" "$in" "$exp"

in=$(cat <<'EOF'
plugins.security.authcz.admin_dn:
- "CN=old"
-weird.key: 1
plugins.security.nodes_dn:
- "CN=old"
--x: 2
EOF
)
exp=$(cat <<EOF
plugins.security.authcz.admin_dn:
- "$A"
-weird.key: 1
plugins.security.nodes_dn:
- "$N"
--x: 2
EOF
)
pos "a key starting with '-' is not a list item" "$in" "$exp"

in=$(printf 'plugins.security.authcz.admin_dn:\nnode.name: "wdl01"\nplugins.security.nodes_dn:\n- "CN=old"')
exp=$(printf 'plugins.security.authcz.admin_dn:\n- "%s"\nnode.name: "wdl01"\nplugins.security.nodes_dn:\n- "%s"' "$A" "$N")
pos "empty list; last line without a newline" "$in" "$exp"

in=$(printf 'node.name: "wdl01"\r\nplugins.security.authcz.admin_dn:\r\n- "CN=a"\r\nplugins.security.nodes_dn:\r\n- "CN=n"\r\n')
exp=$(printf 'node.name: "wdl01"\nplugins.security.authcz.admin_dn:\n- "%s"\nplugins.security.nodes_dn:\n- "%s"' "$A" "$N")
pos "CRLF line ends" "$in" "$exp"

S1='CN=*.example.net,O=A&B /|x,C=ID'
in=$(printf 'plugins.security.authcz.admin_dn:\n- "x"\nplugins.security.nodes_dn:\n- "y"\n')
exp=$(printf 'plugins.security.authcz.admin_dn:\n- "%s"\nplugins.security.nodes_dn:\n- "%s"' "CN=a&b" "$S1")
pos "& * / | in a DN are written literally" "$in" "$exp" "CN=a&b" "$S1"

echo "== set_dns: repeated changes"
base=$(sed "s/@NODE_NAME@/wdl01/g" "$HERE/../opensearch.yml.in")
once=$(printf '%s\n' "$base" | set_dns "$A" "$N")
twice=$(printf '%s\n' "$once" | set_dns "$A" "$N")
[ "$once" = "$twice" ] && ok "same DNs twice: identical file" || nok "same DNs twice: identical file" "$(show_diff "$once" "$twice")"

f=$base
for i in 1 2 3 4 5; do
  f=$(printf '%s\n' "$f" | set_dns "CN=admin$i,O=x" "CN=node$i.example.net,O=x") || nok "change $i" "set_dns failed"
done
direct=$(printf '%s\n' "$base" | set_dns "CN=admin5,O=x" "CN=node5.example.net,O=x")
[ "$f" = "$direct" ] && ok "five changes in a row = one change to the last DNs" || nok "five changes in a row" "$(show_diff "$direct" "$f")"
grep -qE 'admin[1-4]|node[1-4]' <<< "$f" && nok "no earlier DN left behind" "$(grep -nE 'admin[1-4]|node[1-4]' <<< "$f")" || ok "no earlier DN left behind"

changed=$(count_diff "$base" "$once")
[ "$changed" -eq 2 ] && ok "repository template: only the two DN lines change" ||
  nok "repository template: only the two DN lines change ($changed)" "$(show_diff "$base" "$once")"
if [ $YAML = 1 ]; then
  keys_in=$(printf '%s\n' "$base" | python3 -c 'import sys, yaml; print(sorted(yaml.safe_load(sys.stdin)))')
  keys_out=$(printf '%s\n' "$once" | python3 -c 'import sys, yaml; print(sorted(yaml.safe_load(sys.stdin)))')
  [ "$keys_in" = "$keys_out" ] && ok "repository template: same YAML keys before and after" || nok "repository template: same YAML keys"
fi

echo "== set_dns: refused"
neg "admin_dn missing" $'plugins.security.nodes_dn:\n- "CN=n"\n' 'admin_dn found 0 times'
neg "nodes_dn missing" $'plugins.security.authcz.admin_dn:\n- "CN=a"\n' 'nodes_dn found 0 times'
neg "admin_dn twice" $'plugins.security.authcz.admin_dn:\n- "CN=a"\nplugins.security.nodes_dn:\n- "CN=n"\nplugins.security.authcz.admin_dn:\n- "CN=b"\n' 'admin_dn found 2 times'
neg "nodes_dn twice" $'plugins.security.nodes_dn: ["CN=n"]\nplugins.security.authcz.admin_dn:\n- "CN=a"\nplugins.security.nodes_dn:\n- "CN=m"\n' 'nodes_dn found 2 times'
neg "keys only commented out" $'#plugins.security.authcz.admin_dn:\n#- "CN=a"\n# plugins.security.nodes_dn:\n' 'admin_dn found 0 times'
neg "nested YAML form" $'plugins:\n  security:\n    authcz:\n      admin_dn:\n      - "CN=a"\n    nodes_dn:\n    - "CN=n"\n' 'found 0 times'
neg "quoted keys" $'"plugins.security.authcz.admin_dn":\n- "CN=a"\n"plugins.security.nodes_dn":\n- "CN=n"\n' 'found 0 times'
neg "indented keys" $'  plugins.security.authcz.admin_dn:\n  - "CN=a"\n  plugins.security.nodes_dn:\n  - "CN=n"\n' 'found 0 times'
neg "flow list over several lines" $'plugins.security.authcz.admin_dn: [\n  "CN=a",\n  "CN=b"\n]\nplugins.security.nodes_dn:\n- "CN=n"\n' 'flow list over several lines'
neg "block scalar |" $'plugins.security.authcz.admin_dn: |\n  CN=a\nplugins.security.nodes_dn:\n- "CN=n"\n' 'block scalar'
neg "block scalar >-" $'plugins.security.authcz.admin_dn:\n- "CN=a"\nplugins.security.nodes_dn: >-\n  CN=n\n' 'block scalar'
neg "empty file" '' 'found 0 times'
good=$'plugins.security.authcz.admin_dn:\n- "CN=a"\nplugins.security.nodes_dn:\n- "CN=n"\n'
for bad in '' '@ADMIN_DN@' 'CN=a, O=b' 'CN="a"' 'CN=a\,b' $'CN=a\n- "CN=evil"' $'CN=a"\nplugins.security.nodes_dn:'; do
  neg "admin DN refused: $(printf '%q' "$bad")" "$good" 'not a DN' "$bad" "$N"
  neg "node DN refused: $(printf '%q' "$bad")" "$good" 'not a DN' "$A" "$bad"
done

echo "== set_dns: several node DNs"
N1='CN=wdl01.example.net,O=Example Corp,OU=Security,L=Jakarta,ST=DKI Jakarta,C=ID'
N2='CN=wdl02.example.net,O=Example Corp,OU=Security,L=Jakarta,ST=DKI Jakarta,C=ID'
N3='CN=wdl03.example.net,O=Example Corp,OU=Security,L=Jakarta,ST=DKI Jakarta,C=ID'
# multi NAME INPUT EXPECTED NODE...: like pos, with several node DNs
multi() {
  local name=$1 in=$2 exp=$3 out rc got want
  shift 3
  out=$(printf '%s' "$in" | set_dns "$A" "$@" 2> "$TMP/err")
  rc=$?
  if [ $rc -ne 0 ]; then nok "$name" "exit $rc" "$(cat "$TMP/err")"; return; fi
  [ "$out" = "$exp" ] || { nok "$name" "output differs (- expected, + got):" "$(show_diff "$exp" "$out")"; return; }
  if [ $YAML = 1 ]; then
    got=$(printf '%s\n' "$out" | yaml_lists)
    want=$(A="$A" python3 -c 'import json, os, sys; print(json.dumps([[os.environ["A"]], sys.argv[1:]]))' "$@")
    [ "$got" = "$want" ] || { nok "$name" "YAML lists: $got" "expected:   $want"; return; }
  fi
  ok "$name"
}
in=$(cat <<'EOF'
plugins.security.authcz.admin_dn:
- "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.nodes_dn:
- "CN=wdl01,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.restapi.roles_enabled:
- "all_access"
EOF
)
exp=$(cat <<EOF
plugins.security.authcz.admin_dn:
- "$A"
plugins.security.nodes_dn:
- "$N1"
- "$N2"
- "$N3"
- "$N"
plugins.security.restapi.roles_enabled:
- "all_access"
EOF
)
multi "four node DNs (three nodes and the wildcard), in the given order" "$in" "$exp" "$N1" "$N2" "$N3" "$N"
f=$(printf '%s' "$in" | set_dns "$A" "$N1" "$N2" "$N3")
f=$(printf '%s\n' "$f" | set_dns "$A" "$N2")
exp=$(printf '%s' "$in" | set_dns "$A" "$N2")
[ "$f" = "$exp" ] && ok "three node DNs, then one: the other two are gone" || nok "three node DNs, then one" "$(show_diff "$exp" "$f")"
f=$(printf '%s\n' "$f" | set_dns "$A" "$N1" "$N2" "$N3" "$N")
exp=$(printf '%s' "$in" | set_dns "$A" "$N1" "$N2" "$N3" "$N")
[ "$f" = "$exp" ] && ok "then four: same as setting four directly" || nok "then four" "$(show_diff "$exp" "$f")"
good=$'plugins.security.authcz.admin_dn:\n- "CN=a"\nplugins.security.nodes_dn:\n- "CN=n"\n'
printf '%s' "$good" | set_dns "$A" > /dev/null 2> "$TMP/err" && nok "no node DN refused" "succeeded" || {
  grep -q 'no node DN' "$TMP/err" && ok "no node DN refused" || nok "no node DN refused" "$(cat "$TMP/err")"; }
for bad in '' '@NODES_DN@' 'CN=a, O=b' $'CN=a\n- "CN=evil"'; do
  if printf '%s' "$good" | set_dns "$A" "$N1" "$bad" "$N3" > /dev/null 2> "$TMP/err"; then
    nok "one bad DN among three refused: $(printf '%q' "$bad")" "succeeded"
  else
    grep -q 'not a DN' "$TMP/err" && ok "one bad DN among three refused: $(printf '%q' "$bad")" || nok "bad DN among three" "$(cat "$TMP/err")"
  fi
done

echo "== folder_dns / node_dn_list (subjects stubbed: '# subject: <dn>' in each file)"
# In a subshell, so that the stub and die's exit stay there.
scan() { ( subject_dn() { local d; d=$(sed -n 's/^# subject: //p' "$1"); valid_dn "$d" || die "unsupported subject in $1"; printf '%s' "$d"; }
           node_dn_list "$@" ) 2> "$TMP/err"; }
mkpem() { printf '# subject: %s\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n' "$2" > "$1"; }
D=$TMP/nodes-unit
rm -rf "$D"; mkdir -p "$D"
mkpem "$D/wdl02.pem" "$N2"; mkpem "$D/wdl01.pem" "$N1"; mkpem "$D/wdl03.pem" "$N3"; mkpem "$D/wildcard.pem" "$N"
printf 'notes\n' > "$D/README"; mkpem "$D/old.crt" 'CN=ignored,O=x'
got=$(scan "$N" "$D"); exp=$(printf '%s\n' "$N" "$N1" "$N2" "$N3")
[ "$got" = "$exp" ] && ok "own DN first, folder in name order, own DN not repeated, non-.pem files ignored" ||
  nok "folder scan" "got:" "$got" "expected:" "$exp"
got=$(scan "CN=other,O=x" "$D"); exp=$(printf '%s\n' "CN=other,O=x" "$N1" "$N2" "$N3" "$N")
[ "$got" = "$exp" ] && ok "own DN not in the folder: listed first, then all four" || nok "own DN not in the folder" "$got"
got=$(scan "$N1" "$TMP/does-not-exist"); [ "$got" = "$N1" ] && ok "missing folder: only the own DN" || nok "missing folder" "$got"
mkdir -p "$TMP/empty"; got=$(scan "$N1" "$TMP/empty"); [ "$got" = "$N1" ] && ok "empty folder: only the own DN" || nok "empty folder" "$got"
mkpem "$D/wdl04.pem" "$N1"; got=$(scan "$N" "$D"); exp=$(printf '%s\n' "$N" "$N1" "$N2" "$N3")
[ "$got" = "$exp" ] && ok "two files with the same subject: listed once" || nok "duplicate subjects" "$got"
rm -f "$D/wdl04.pem"
mkpem "$D/wdl01-key.pem" "$N1"
scan "$N" "$D" > /dev/null && nok "a *-key.pem file is refused" "accepted" ||
  { grep -q "private keys don't belong" "$TMP/err" && ok "a *-key.pem file is refused" || nok "a *-key.pem file is refused" "$(cat "$TMP/err")"; }
rm -f "$D/wdl01-key.pem"
{ mkpem /dev/stdout "$N1"; printf -- '-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----\n'; } > "$D/bundle.pem"
scan "$N" "$D" > /dev/null && nok "a certificate file holding a private key is refused" "accepted" ||
  { grep -q 'holds a private key' "$TMP/err" && ok "a certificate file holding a private key is refused" || nok "private key in a .pem" "$(cat "$TMP/err")"; }
rm -f "$D/bundle.pem"
mkpem "$D/mail.pem" 'EMAILADDRESS=a@b.c,CN=x'
scan "$N" "$D" > /dev/null && nok "an unsupported subject in the folder is refused" "accepted" ||
  { grep -q 'unsupported subject' "$TMP/err" && ok "an unsupported subject in the folder is refused" || nok "unsupported subject" "$(cat "$TMP/err")"; }
rm -f "$D/mail.pem"
got=$(scan "$N" "$D"); in=$(printf 'plugins.security.authcz.admin_dn:\n- "x"\nplugins.security.nodes_dn:\n- "y"\n')
mapfile -t list <<< "$got"
out=$(printf '%s' "$in" | set_dns "$A" "${list[@]}")
exp=$(printf 'plugins.security.authcz.admin_dn:\n- "%s"\nplugins.security.nodes_dn:\n- "%s"\n- "%s"\n- "%s"\n- "%s"' "$A" "$N" "$N1" "$N2" "$N3")
[ "$out" = "$exp" ] && ok "folder scan into set_dns, as main does" || nok "folder scan into set_dns" "$(show_diff "$exp" "$out")"

# --- keytool vs Java ----------------------------------------------------------
KT=${KEYTOOL:-}
JAVA=$(dirname "$KT")/java
if [ -x "$KT" ] && [ -x "$JAVA" ]; then
  echo "== keytool + normalize_dn vs Java's RFC 2253 subject (what OpenSearch compares)"
  cat > "$TMP/Subject.java" <<'EOF'
import java.io.FileInputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
public class Subject {
  public static void main(String[] a) throws Exception {
    X509Certificate c = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new FileInputStream(a[0]));
    System.out.println(c.getSubjectX500Principal().getName());
  }
}
EOF
  # Expected outcome, then the subject given to keytool:
  #   match   accepted, and equal to Java's subject
  #   refuse  refused (keytool prints it differently from Java)
  # Certificates are created under a UTF-8 locale, so that keytool reads
  # non-ASCII letters in -dname correctly.
  while read -r expect dname; do
    case $expect in '' | '#'*) continue ;; esac
    rm -f "$TMP/ks.p12" "$TMP/c.pem"
    LC_ALL=C.UTF-8 "$KT" -genkeypair -keystore "$TMP/ks.p12" -storetype PKCS12 -storepass changeit -alias c \
      -keyalg EC -groupname secp256r1 -dname "$dname" -validity 2 > /dev/null 2>&1 ||
      { nok "fixture '$dname': keytool can't create it"; continue; }
    "$KT" -exportcert -rfc -keystore "$TMP/ks.p12" -storepass changeit -alias c -file "$TMP/c.pem" > /dev/null 2>&1
    java_dn=$("$JAVA" -Dstdout.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 "$TMP/Subject.java" "$TMP/c.pem" 2>&1)
    raw=$("$KT" -J-Dstdout.encoding=UTF-8 -printcert -file "$TMP/c.pem" | sed -n 's/^Owner: //p' | head -n 1)
    if our_dn=$( (subject_dn "$TMP/c.pem") 2>/dev/null); then
      if [ "$our_dn" != "$java_dn" ]; then
        nok "fixture '$dname': accepted but differs from Java" "ours: $our_dn" "java: $java_dn"
      elif [ "$expect" = match ]; then
        ok "fixture '$dname': $our_dn"
      else
        nok "fixture '$dname': accepted ($our_dn), expected refusal"
      fi
    elif [ "$expect" = refuse ]; then
      ok "fixture '$dname': refused (keytool: $raw; java: $java_dn)"
    else
      nok "fixture '$dname': refused, expected a match" "keytool: $raw" "java:    $java_dn"
    fi
  done <<'EOF'
match  CN=admin, OU=Wazuh, O=Wazuh, L=California, C=US
match  CN=wdl01, OU=Wazuh, O=Wazuh, L=California, C=US
match  CN=*.example.net, OU=Security, O=Example Corp, L=Jakarta, ST=DKI Jakarta, C=ID
match  C=ID, ST=DKI Jakarta, L=Jakarta, O=Example Corp, OU=Security, CN=admin
match  CN=idx-c.example.net, OU=Ops, O=Example Corp, L=Jakarta, ST=DKI Jakarta, C=ID
match  CN=a
match  CN=node-1.example.net, DC=example, DC=net
match  CN=x, STREET=Jl. Sudirman 1, UID=jdoe
match  CN=a+UID=b, O=c
match  CN=a&b/c|d*[1], O=x
match  CN=O'Brien, O=x
match  CN=Café, O=Sûr, L=Zürich
# keytool trims the spaces when it creates the certificate: the value is "spaced"
match  CN=x, O=" spaced "
refuse CN=x, EMAILADDRESS=admin@example.net
refuse CN=x, SERIALNUMBER=12345
refuse CN=a=b, O=c
refuse CN=x, O=Foo\, Inc., C=US
refuse CN=x, O=Foo\+Bar, C=US
refuse CN=x, O="a;b"
refuse CN=x, O="<a>"
refuse CN=\#x, O=y
refuse CN=x, O=a#b
EOF

  echo "== node_dn_list on a folder of real certificates (keytool vs Java)"
  mkdir -p "$TMP/nodes"
  want=()
  for n in b-node a-node c-node; do
    rm -f "$TMP/ks.p12"
    "$KT" -genkeypair -keystore "$TMP/ks.p12" -storetype PKCS12 -storepass changeit -alias c -keyalg EC -groupname secp256r1 \
      -dname "CN=$n.example.net, OU=Security, O=Example Corp, L=Jakarta, ST=DKI Jakarta, C=ID" -validity 2 > /dev/null 2>&1
    "$KT" -exportcert -rfc -keystore "$TMP/ks.p12" -storepass changeit -alias c -file "$TMP/nodes/$n.pem" > /dev/null 2>&1
  done
  for n in a-node b-node c-node; do want+=("$("$JAVA" "$TMP/Subject.java" "$TMP/nodes/$n.pem")"); done
  own="CN=own.example.net,O=x"
  got=$( (node_dn_list "$own" "$TMP/nodes") 2>&1)
  exp=$(printf '%s\n' "$own" "${want[@]}")
  [ "$got" = "$exp" ] && ok "folder of 3 certificates: own DN, then the 3 in name order, equal to Java" ||
    nok "folder of real certificates" "got:" "$got" "expected:" "$exp"
  got=$( (node_dn_list "${want[1]}" "$TMP/nodes") 2>&1)
  exp=$(printf '%s\n' "${want[1]}" "${want[0]}" "${want[2]}")
  [ "$got" = "$exp" ] && ok "own certificate also in the folder: listed once" || nok "own certificate also in the folder" "$got"
else
  echo "== keytool + JDK not found: skipped the certificate fixtures (run in the indexer image)"
fi

echo
echo "passed $pass, failed $fail"
[ "$fail" -eq 0 ]
