# Stack: wazuh-indexer

One Wazuh indexer node (OpenSearch, image `wazuh/wazuh-indexer`), on its own
host or next to other stacks. The Wazuh manager and dashboard connect to it
over HTTPS on port 9200. First read [deploying.md](deploying.md).

## Requirements

| | Minimum | Recommended |
|---|---|---|
| CPU | 2 | 4 or more |
| RAM | 4 GB | 8 GB or more; half of it for the JVM heap |
| `/stacks` disk | 50 GB | 100 GB or more, fast storage (SSD) |

The indexer is usually the bottleneck of a Wazuh deployment: heap first,
then disk throughput and latency, then CPU.

## Deploy

```sh
cd stacks/wazuh-indexer
cp .env.example .env
```

| Setting | Meaning |
|---|---|
| `STACK_NAME` | instance name: `/stacks/<STACK_NAME>/`, container, Compose project, node name (certificate CN). E.g. `wdl01` |
| `WAZUH_VERSION` | image tag, e.g. `4.14.1`. Manager and dashboard must run the same version |
| `INDEXER_HEAP` | JVM heap (`-Xms` = `-Xmx`), e.g. `8g`. Empty: half of the host's RAM, at most `31g`; the rest stays free for the file system cache. Set it when the host runs other things too |
| `INDEXER_BIND`, `INDEXER_PORT` | where the REST API is published on the host (default every interface, port 9200) |
| `CERT_SAN` | extra names / IPv4 addresses in the certificate, comma separated |

```sh
sudo ./deploy.sh
```

On the first run it:

1. sets `vm.max_map_count = 262144` (`/etc/sysctl.d/90-wazuh-indexer.conf`),
   required by the indexer;
2. creates `/stacks/<STACK_NAME>/`;
3. creates a root CA and issues the indexer certificate (`CN=<STACK_NAME>`;
   names: the instance name, the host's short and full name, its IPv4
   addresses, `localhost`, `127.0.0.1`, plus `CERT_SAN`) and the `admin`
   client certificate (RSA 2048, SHA-256, 10 years);
4. creates random passwords for the indexer users `admin` and
   `kibanaserver` (the demo users of the image are not created);
5. starts the indexer and waits until it answers and `admin` can log in.

Settings in the configuration: memory locking (`bootstrap.memory_lock`;
the heap never goes to swap), default disk watermarks (at 85 / 90 / 95 % the
indexer stops allocating shards, then makes indices read-only, instead of
failing at 100 %).

## Files

`/stacks/<STACK_NAME>/`:

| Path | Content | Owner, mode |
|---|---|---|
| `docker-compose.yml` | written by `deploy.sh` from `docker-compose.yml.in` with the settings filled in; edits are overwritten | root, 0644 |
| `.env` | the instance's settings, copied from the `.env` given to `deploy.sh` | root, 0644 |
| `config/` | the folder: root only, so host accounts (the indexer's uid 1000 is often the host's first account) can't read the certificates and keys in it; the container gets them through its bind mounts | root, 0750 |
| `config/<STACK_NAME>-opensearch.yml` | indexer configuration, written from `opensearch.yml.in`; the node and admin names are filled in at container start | root:1000, 0640 |
| `init-certs.sh` | runs at every container start: reads the names of `config/certs/indexer.pem` and `admin.pem` and writes the indexer's `opensearch.yml` | root, 0644 |
| `config/<STACK_NAME>-jvm.env` | JVM heap, written from `INDEXER_HEAP` on every run | root, 0644 |
| `config/<STACK_NAME>-internal_users.yml` | password hashes, loaded on the first start | root:1000, 0640 |
| `config/certs/` | `root-ca.pem`, `indexer.pem` + `indexer-key.pem`, `admin.pem` + `admin-key.pem` | root:1000, 0640 |
| `credentials/indexer.env` | the passwords, the **only** record of them | root, 0600 |
| `ca/` | root CA key: issues the certificates of the other Wazuh nodes | root, 0700 |
| `data/` | indexes (Docker volume `<STACK_NAME>-data`) | 1000:1000, 0750 |
| `logs/` | indexer logs (Docker volume `<STACK_NAME>-logs`) | 1000:1000, 0750 |

`data/` and `logs/` are mounted through named volumes bound to these
folders, so `docker volume ls` shows them, but the files stay on the data
disk: `docker compose down -v` or `docker volume rm` removes only the
volume entry, not the files.

The indexer runs as user and group 1000 inside the container, so on the
host these files show the name of whatever account has ID 1000 (often the
first admin account). Members of the `docker` group can read everything
anyway.

Read a password:

```sh
sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /stacks/<STACK_NAME>/credentials/indexer.env | cut -d= -f2-
```

The manager logs in as `wazuh-manager` (below), the dashboard as
`kibanaserver` (and `admin`); both need `config/certs/root-ca.pem` to
verify the indexer.

### User for the Wazuh manager

On the node that holds the passwords, `deploy.sh` also creates the user
`wazuh-manager` with role `wazuh_manager` (security REST API, admin
certificate) and adds its password to `credentials/indexer.env`
(`WAZUH_INDEXER_MANAGER_PASSWORD`). The role may only write the
`wazuh-alerts-*`, `wazuh-archives-*` and `wazuh-states-*` indices, change
their settings and mappings, and put index templates and ingest pipelines;
it can't read other indices or change users. A run on an indexer deployed
before this user existed creates it; a newer version of the role replaces
the old one on the next run. Joining nodes skip this step: the user lives
in the cluster. See [wazuh-manager.md](wazuh-manager.md).

## Port 9200 is reachable from every network

The REST API is published on every interface, and the `admin` account
administers all data. Docker publishes ports through NAT and the forward
path, **not** the host's input firewall: `custom-input.nft` does not
restrict it. Either:

- set `INDEXER_BIND` to one address of the host and run `deploy.sh` again;
- or allow only the Wazuh manager and dashboard in Docker's `DOCKER-USER`
  chain (checked before Docker's own rules), e.g.:

  ```sh
  sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 9200 --ctdir ORIGINAL -j DROP
  sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 9200 --ctdir ORIGINAL -s <manager-ip> -j RETURN
  sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 9200 --ctdir ORIGINAL -s <dashboard-ip> -j RETURN
  ```

  `iptables` rules are lost at reboot unless saved (a systemd unit that
  runs after `docker.service`, or `iptables-persistent`).

## Check

```sh
cd /stacks/<STACK_NAME>
sudo docker compose ps                      # healthy
sudo docker compose logs --tail 50
```

```sh
d=/stacks/<STACK_NAME>
sudo sh -c "printf 'user = \"admin:%s\"\n' \"\$(sed -n 's/^WAZUH_INDEXER_ADMIN_PASSWORD=//p' $d/credentials/indexer.env)\" \
  | curl -s --cacert $d/config/certs/root-ca.pem --config - 'https://127.0.0.1:9200/_cluster/health?pretty'"
```

With your own certificate (below), use a name it holds instead of
`127.0.0.1`, e.g. `--connect-to <name>:9200:127.0.0.1:9200
https://<name>:9200/...`.

A single node reports `green` until indices with replicas exist, then
`yellow` (replicas can't be placed on the same node).

## Change a password

`<STACK_NAME>-internal_users.yml` is read on the first start only; afterwards the
users live in the indexer's security index. To change e.g. `kibanaserver`:

```sh
d=/stacks/<STACK_NAME>
# 1. hash the new password (12-64 characters, upper, lower, digit and one of . , _ + : @ % ^ = ~ -)
read -rs PW && export PW
docker exec -e PW <STACK_NAME> bash -c \
  'JAVA_HOME=/usr/share/wazuh-indexer/jdk bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env PW'
unset PW
# 2. replace the user's hash in $d/config/<STACK_NAME>-internal_users.yml (sudo), and
#    the password in $d/credentials/indexer.env
# 3. load the file into the security index
docker exec <STACK_NAME> bash -c 'C=/usr/share/wazuh-indexer/config; JAVA_HOME=/usr/share/wazuh-indexer/jdk \
  bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
  -f $C/opensearch-security/internal_users.yml -t internalusers -icl -nhnv -h 127.0.0.1 \
  -cacert $C/certs/root-ca.pem -cert $C/certs/admin.pem -key $C/certs/admin-key.pem'
```

Then update the password wherever the manager or dashboard use it.

## New certificate

When the host's names or addresses change (the certificate holds the IPv4
addresses it had at deploy time; `deploy.sh` warns when they no longer
match):

```sh
sudo rm /stacks/<STACK_NAME>/config/certs/indexer.pem /stacks/<STACK_NAME>/config/certs/indexer-key.pem
sudo ./deploy.sh
cd /stacks/<STACK_NAME> && sudo docker compose restart
```

The new certificate is signed by the same root CA, so clients keep
trusting it. To start over with a new CA, delete `ca/` and the files in
`config/certs/`, then run `deploy.sh`: every client then needs the new
`root-ca.pem`.

## Use your own certificates

`deploy.sh` creates its own CA and certificates. To use certificates from
your own CA instead, replace the five files in
`/stacks/<STACK_NAME>/config/certs/` and restart the container:

| File | Content |
|---|---|
| `indexer.pem` | the indexer's certificate first, then its intermediate CA(s); a wildcard works. Key usage for both server and client authentication |
| `indexer-key.pem` | its private key, unencrypted PKCS#8 (`BEGIN PRIVATE KEY`) |
| `admin.pem`, `admin-key.pem` | the client certificate for `securityadmin.sh`, same rules |
| `root-ca.pem` | the root CA (and intermediates not in the files above) |

```sh
c=/stacks/<STACK_NAME>/config/certs
sudo install -m 0640 -o root -g 1000 wildcard.pem     $c/indexer.pem
sudo install -m 0640 -o root -g 1000 wildcard-key.pem $c/indexer-key.pem
sudo install -m 0640 -o root -g 1000 admin.pem        $c/admin.pem
sudo install -m 0640 -o root -g 1000 admin-key.pem    $c/admin-key.pem
sudo install -m 0640 -o root -g 1000 root-ca.pem      $c/root-ca.pem
cd /stacks/<STACK_NAME> && sudo docker compose restart
sudo docker compose logs | grep init-certs       # the names now in use
```

At every start `init-certs.sh` reads the subjects of `indexer.pem` and
`admin.pem` and puts them into `plugins.security.nodes_dn` and
`plugins.security.authcz.admin_dn`, so nothing else needs editing.
`nodes_dn` also gets the subject of every certificate in
`config/certs/nodes/` (see Cluster). The
subjects may use the attributes `CN L ST O OU C STREET DC UID` (the usual
ones), with values that don't contain `, + = " \ < > ; #`. Other subjects
(e.g. with `EMAILADDRESS`) stop the container with an error, because the
indexer would compare them in a different form. Test changes to the script
with `bash stacks/wazuh-indexer/tests/init-certs.test.sh`.

Running `deploy.sh` again keeps these certificates: it notices that its own
CA did not issue them, checks that each key matches its certificate and
that both verify against `root-ca.pem`, and fixes their owner and mode. It
stops with an error instead of starting the indexer with a broken set.

Clients (manager, dashboard) then need the new `root-ca.pem`, and connect
by a name the certificate holds (with a wildcard `*.example.net`: any
`<host>.example.net` that resolves to the indexer).

## Cluster

Three nodes on three hosts, e.g. `idx1`, `idx2`, `idx3`, all with
certificates from one CA: either one certificate per node, or one wildcard
certificate (`*.example.net`) shared by all of them.

Every node must accept the others' certificates on port 9300
(`nodes_dn`). Put the certificates of **all** nodes (no keys) in
`/stacks/<STACK_NAME>/config/certs/nodes/` on every node, e.g.
`idx1.pem`, `idx2.pem`, `idx3.pem`. At every start `init-certs.sh` writes
the node's own subject and the subject of each `*.pem` there into
`nodes_dn`; `sudo docker compose logs | grep nodes_dn` shows them. With one
shared wildcard certificate the folder can stay empty. A private key in
the folder stops the container (and `deploy.sh`).

Adding a node later: put its certificate in `config/certs/nodes/` on every
existing node and restart them one at a time (`sudo docker compose restart`),
then deploy the new node with all the certificates in its own folder.

1. **First node.** Deploy it as usual, put the cluster's certificates in
   (see above), then add to its `/stacks/<STACK_NAME>/.env`:

   ```sh
   CLUSTER_HOSTS=idx1.example.net,idx2.example.net,idx3.example.net
   CLUSTER_MANAGER_NODES=idx1,idx2,idx3
   CLUSTER_JOIN=no
   INDEXER_TRANSPORT_BIND=0.0.0.0
   ```

   and run `sudo ./deploy.sh /stacks/<STACK_NAME>/.env`. It restarts as a
   cluster of one, keeping its data and users.

2. **Every other node**, each with its own `STACK_NAME`, the same
   `CLUSTER_HOSTS`, `CLUSTER_MANAGER_NODES` and `INDEXER_TRANSPORT_BIND`,
   and `CLUSTER_JOIN=yes`:

   ```sh
   sudo ./deploy.sh      # stops: copy the node's five PEM files into
                         # /stacks/<STACK_NAME>/config/certs and the nodes'
                         # certificates into .../config/certs/nodes
                         # (root:1000, 0640)
   sudo ./deploy.sh      # joins
   ```

   A joining node creates no CA, users or passwords: it uses the
   cluster's (log in with the first node's passwords). It never starts a
   cluster of its own: if it can't reach the others, it waits.

`CLUSTER_MANAGER_NODES` lists the node names (`STACK_NAME`s, not host
names) written as `cluster.initial_cluster_manager_nodes` on every node.
A node that already belongs to the cluster ignores it; a new node needs a
majority of the listed nodes before it could start a cluster, so a node
that can't reach the others never starts one of its own. By default all
nodes have every role (cluster manager eligible and data).

`CLUSTER_NAME` must be the same on every node (default `wazuh-cluster`).
To join a cluster that wasn't built with this stack, set it to that
cluster's name (`curl ... https://<node>:9200/` shows `cluster_name`) and
put that cluster's certificates in `config/certs`.

### Roles and attributes

`NODE_ROLES` limits what a node does, e.g. a data-only node that never
votes for the cluster manager:

```sh
NODE_ROLES=data,ingest
CLUSTER_JOIN=yes      # required: a node without cluster_manager can't start a cluster
```

Keep three (or another odd number of) cluster manager eligible nodes;
data-only nodes can come and go without changing the vote.

`NODE_ATTRS` adds `node.attr.<name>` for shard allocation filtering, e.g.
`NODE_ATTRS=temp=warm` on nodes with large, slow disks, then:

```sh
# move an index to the warm nodes
curl ... -X PUT 'https://<node>:9200/<index>/_settings' -H 'Content-Type: application/json' \
  -d '{"index.routing.allocation.require.temp": "warm"}'
```

Changing `NODE_ROLES` or `NODE_ATTRS` rewrites `opensearch.yml` and
restarts the node on the next `deploy.sh`. Before removing the `data`
role, move the node's shards away
(`cluster.routing.allocation.exclude._name`); the node refuses to start
while it still holds shard data.

The nodes reach each other on port 9300 at `INDEXER_PUBLISH_HOST` (default:
the host's first IPv4 address). Port 9300 accepts only clients with a
certificate whose subject is in `nodes_dn`, but restrict it to the other
nodes anyway, like 9200 (`DOCKER-USER`, see above). A wildcard subject in
`nodes_dn` (`CN=*.example.net,...`) is a pattern: it matches every
certificate of that CA with a name under the domain. Prefer one
certificate per node; with a wildcard, don't issue certificates under that
domain to anything but indexer nodes.

Check:

```sh
curl ... 'https://<node>:9200/_cat/nodes?v&h=name,ip,node.role,cluster_manager'
```

A brand-new cluster (no first node yet): the first node with
`CLUSTER_HOSTS` set, `CLUSTER_JOIN=no` and empty data starts the cluster
(`cluster.initial_cluster_manager_nodes`); deploy it first, then the others
with `CLUSTER_JOIN=yes`.

### Watchdog

One node down, or all of them, is no problem: the cluster comes back green
by itself. Two of three nodes down at once is different: the node left
alone has no majority and stops serving, as it should, but after the others
return, an OpenSearch bug
([opensearch-project/OpenSearch#19150](https://github.com/opensearch-project/OpenSearch/issues/19150),
open in OpenSearch 2.19 and 3.x) can leave a shard whose primary, on the
node that stayed up, is not "in primary mode":

- its replica stays `INITIALIZING` forever, the cluster stays yellow;
- writes to that shard fail (`shard_not_in_primary_mode_exception`);
- cancelling the recovery, closing the index or waiting doesn't help;
  restarting the container of the node holding that primary does.

In a cluster, `deploy.sh` runs a watchdog on every node that does that
restart:
systemd service `watchdog-wazuh-indexer@<STACK_NAME>`, script
`/stacks/<STACK_NAME>/watchdog.sh`. Every minute it checks, about its own
node only:

1. the cluster has a cluster manager and all the nodes in `CLUSTER_HOSTS`;
2. a replica is recovering from this node and stays at stage `init`;
3. this node holds that shard's primary;
4. a write that can never succeed (a version condition no document can
   meet), sent to that shard, fails with "not in primary mode" instead of
   a version conflict. Nothing is written.

When all four hold for 5 minutes, it restarts its own container, unless:

| Guard | Why |
|---|---|
| `/stacks/<STACK_NAME>/watchdog.disabled` exists | switch it off for maintenance: `sudo touch` the file; remove it afterwards |
| `cluster.routing.allocation.enable` is not `all` | planned maintenance under way |
| a node has been up less than 5 minutes | a restart is under way somewhere: never two nodes at once |
| it restarted the container less than 30 minutes ago | the problem is something else |
| 3 restarts in 24 hours | it halts: see below |

A slow recovery (big shards, throttled) passes check 4, so it never causes
a restart. The other nodes never act: the stuck primary isn't theirs.

**Halted.** After 3 restarts in 24 hours the problem is something else and
the watchdog gives up: the service exits with code 3 and stays **failed**,
also after a reboot. It shows in `systemctl --failed`, in
`systemctl status`, in the service list at login on the hardened image, and
in any monitoring that checks failed units. Check the cluster
(`_cluster/health`, `_cat/shards`), then:

```sh
sudo rm /var/lib/watchdog-wazuh-indexer/<STACK_NAME>/halted
sudo systemctl restart watchdog-wazuh-indexer@<STACK_NAME>
```

While halted, `deploy.sh` leaves the service alone and prints the same two
commands.

**How close to halting.** Each restart line in the journal says how many of
the 3 are used (`restarts_24h=2/3`), and so does the `deploy.sh` summary.
To check at any time:

```sh
sudo awk -v s=$(( $(date +%s) - 86400 )) '$1 >= s' \
  /var/lib/watchdog-wazuh-indexer/<STACK_NAME>/restarts | wc -l
```

At 3 the node can't restart again: the next stuck shard within 24 hours of
the oldest of those halts it. Below 3 it still acts.

**Logs.** One journal line per event, each with a fixed `event=` keyword:
`start`, `stuck`, `waiting` (a guard holds it back), `recovered`,
`restart`, `restarted`, `restart_failed`, `halted`, `inactive`.

```sh
journalctl -t watchdog-wazuh-indexer                          # everything it did
journalctl -t watchdog-wazuh-indexer -g 'event=(restart|halted)' --since -7d
systemctl status watchdog-wazuh-indexer@<STACK_NAME>
```

A restart is also a `USER` record in the audit log
(`sudo ausearch -i -m USER | grep watchdog-wazuh-indexer`). The lines are
`key=value`, e.g.
`event=restart container=idx3 shards=wazuh-alerts-4.x-2026.11.15/0 stuck_for=327s restarts_24h=1/3 reason="..."`,
so a log collector (a Wazuh agent reading the journal, for one) can alert
on `watchdog-wazuh-indexer` with `event=restart` or `event=halted`.

`INDEXER_WATCHDOG=no` in the instance's `.env` and `deploy.sh` stop and
disable it. It is only active for `WAZUH_VERSION` 4.14.x: when upgrading,
check whether the OpenSearch in the new version has the fix before keeping
it.

## Backup

Keep a copy of `ca/`, `credentials/`, `config/` and `.env` (root only, as
restricted as the originals). For the indexes, either stop the stack and
copy `data/`, or use the indexer's snapshot API.

```sh
cd /stacks/<STACK_NAME> && sudo docker compose stop
sudo tar -C /stacks -czf /root/<STACK_NAME>-$(date +%F).tgz <STACK_NAME>
sudo docker compose start
```

## Upgrade

Within 4.14.x only: `deploy.sh` refuses other versions, because 5.x
changes the image's user, password handling and mounts and needs a
migration. Set the new `WAZUH_VERSION` in `/stacks/<STACK_NAME>/.env`
(manager and dashboard to the same version) and run
`sudo ./deploy.sh /stacks/<STACK_NAME>/.env`: Compose replaces the
container, data, certificates and passwords stay. Check Wazuh's release notes first; going
back to an older version is not possible once the data has been upgraded.
