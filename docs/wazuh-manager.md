# Stack: wazuh-manager

One Wazuh manager (image `wazuh/wazuh-manager`, with Filebeat inside), on
its own host or next to other stacks. Agents connect to it; it analyses
their events and sends alerts and inventory to the
[Wazuh indexer](wazuh-indexer.md). First read [deploying.md](deploying.md).

## Requirements

| | Minimum | Recommended |
|---|---|---|
| CPU | 2 | 4 or more (more agents, more CPU) |
| RAM | 2 GB | 8 GB or more |
| `/stacks` disk | 50 GB | 100 GB or more: alerts and archives are kept on disk too |

A Wazuh indexer (one node or a cluster) of the same version, deployed
with this repository's `wazuh-indexer` stack or any other way.

## Deploy

### 1. On the indexer

The manager logs in to the indexer as `wazuh-manager`, a user that may only
write the Wazuh indices (alerts, archives, states) and their templates.
The indexer's `deploy.sh` creates it on the node that holds the indexer's
passwords (the first node), with role `wazuh_manager`; run it again there
if the indexer was deployed before this user existed. Then take, from that
node:

- `/stacks/<indexer>/config/certs/root-ca.pem`, the indexer's CA;
- the password: `sudo grep '^WAZUH_INDEXER_MANAGER_PASSWORD=' /stacks/<indexer>/credentials/indexer.env | cut -d= -f2-`.

An indexer not deployed with this repository: create a user with the same
rights (the role is in `stacks/wazuh-indexer/deploy.sh`, "user for the
Wazuh manager"), or use any user that has them.

### 2. On the manager host

```sh
cd stacks/wazuh-manager
cp .env.example .env
```

| Setting | Meaning |
|---|---|
| `STACK_NAME` | instance name: `/stacks/<STACK_NAME>/`, container, Compose project, the manager's host and node name. E.g. `wdm01` |
| `WAZUH_VERSION` | image tag, e.g. `4.14.1`; the same as the indexer |
| `INDEXER_HOSTS` | the indexer's nodes, comma separated, `host` or `host:port` (default port 9200). Every name must be in that node's certificate |
| `MANAGER_BIND` | where ports 1514 and 1515 (agents) are published (default every interface) |
| `API_BIND` | where port 55000 (API) is published. Default `127.0.0.1`: this host only, until a dashboard needs it; then the address it reaches, or `0.0.0.0` |
| `AGENT_PORT`, `ENROLLMENT_PORT`, `API_PORT` | default 1514 (agent events), 1515 (enrollment), 55000 (API, used by the dashboard) |
| `API_PASSWORD` | password of the API user `wazuh-wui` (the dashboard logs in with it): 8-64 letters, digits or `@%_+=.,:/-`, with a lowercase and an uppercase letter, a digit and a symbol (the Wazuh API's rules). Empty (default): generated on the first deploy |
| `CERT_SAN` | extra names or IPv4 addresses for the enrollment certificate, comma separated (e.g. a DNS alias agents use) |
| `ENROLLMENT_PASSWORD` | the password agents enroll with, 8-128 letters, digits or `@%_+=.,:/-`. Empty (default): generated on the first deploy |
| `WAZUH_CLUSTER_NAME` | `<cluster><name>` in `ossec.conf`, 1-64 letters, digits or `_.-`. Empty (default): left as it is (`wazuh`) |
| `WAZUH_CLUSTER_KEY` | `<cluster><key>` in `ossec.conf`, exactly 32 letters or digits. Empty (default): random on the first deploy, then left as it is |

```sh
sudo ./deploy.sh      # stops: copy the indexer's CA to /stacks/<STACK_NAME>/config/certs/root-ca.pem
sudo ./deploy.sh      # stops: put the password into /stacks/<STACK_NAME>/credentials/indexer.env
                      #   (INDEXER_PASSWORD=..., the file is created for you)
sudo ./deploy.sh      # deploys
```

Before it starts anything, `deploy.sh` checks that every indexer node
answers over TLS with that CA, user and password. On the first deploy it:

1. writes the passwords of the API user `wazuh-wui` and for agent
   enrollment to `credentials/manager.env`: `API_PASSWORD` and
   `ENROLLMENT_PASSWORD` from `.env`, random where those are empty. The image's default API users
   keep no default password: `wazuh-wui` gets the new one, `wazuh` is
   disabled (random password);
2. fills `data/etc` from the image and sets up `ossec.conf` before the
   container ever runs: enrollment needs the password, the indexer block
   points at `INDEXER_HOSTS`, node name `<STACK_NAME>`. The image's shared
   enrollment TLS key is replaced by one of this instance
   (`etc/sslmanager.key`/`.cert`, `CN=<STACK_NAME>`, with the host's names
   and addresses: see "Agents that verify the manager");
3. starts the manager and waits until it is healthy;
4. checks that `wazuh-wui` can log in to the API and that Filebeat reaches
   the indexer;
5. gives the manager's indices a replica when the indexer has more than one
   node (below).

## ossec.conf is yours

`/stacks/<STACK_NAME>/data/etc/ossec.conf` is set up once, on the first
deploy. Afterwards change it by hand or from the dashboard (Server
management > Settings): `deploy.sh` keeps your changes. It rewrites only:

- the indexer block, from `INDEXER_HOSTS`;
- the cluster name and key, when `WAZUH_CLUSTER_NAME` or
  `WAZUH_CLUSTER_KEY` is set in `.env`. The cluster stays disabled (single
  manager).

When one of those differs, `deploy.sh` writes it and restarts the manager.
After changing the file by hand, restart the manager yourself
(`sudo docker compose restart` in `/stacks/<STACK_NAME>`).

Custom rules and decoders go in `data/etc/rules/` and `data/etc/decoders/`
as usual.

## Enroll an agent

Agents enroll on port 1515 with the enrollment password, then send events
on port 1514:

```sh
sudo grep '^ENROLLMENT_PASSWORD=' /stacks/<STACK_NAME>/credentials/manager.env | cut -d= -f2-
```

On a Debian or Ubuntu host with the Wazuh repository:

```sh
sudo WAZUH_MANAGER=<manager host> WAZUH_REGISTRATION_PASSWORD='<password>' apt-get install wazuh-agent
sudo systemctl enable --now wazuh-agent
```

A wrong or missing password is refused and logged in `data/logs/ossec.log`
(`Invalid password provided by <address>`).

### Agents that verify the manager

By default an agent enrolls with any server that answers on port 1515: on
a network someone else controls, that server could take the password and
hand the agent a key of its own. An agent given the manager's enrollment
certificate refuses any other server.

`deploy.sh` creates that certificate on the first deploy,
`/stacks/<STACK_NAME>/data/etc/sslmanager.cert` (self-signed, CN
`<STACK_NAME>`). It holds the instance name, the host's names and IPv4
addresses, and `CERT_SAN`: the agent checks that the name in
`WAZUH_MANAGER` is one of them. Copy it to the agent (it is public; the key
`sslmanager.key` stays on the manager), then:

```sh
sudo WAZUH_MANAGER=<manager host> WAZUH_REGISTRATION_PASSWORD='<password>' \
  WAZUH_REGISTRATION_CA=/path/to/sslmanager.cert apt-get install wazuh-agent
```

An agent already installed: `<server_ca_path>/path/to/sslmanager.cert</server_ca_path>`
in the `<enrollment>` block of its `ossec.conf`. The agent's log then shows
`Manager has been verified successfully`.

A name added later (`CERT_SAN`, a new address) isn't in the existing
certificate: `deploy.sh` warns and tells how to reissue it. Verifying
agents need the new file afterwards.

## Change a password

Set `API_PASSWORD` or `ENROLLMENT_PASSWORD` in `/stacks/<STACK_NAME>/.env`
and run `deploy.sh` with it. `deploy.sh` updates `credentials/manager.env`
(and `etc/authd.pass`) and recreates the manager container, which applies
them. Enrolled agents keep working: the enrollment password is only needed
to enroll. After changing the API password, update it in the dashboard's
API connection. While `.env` holds a password, `deploy.sh` makes it root
only (0600). Emptying the setting again keeps the last password.

Set passwords and the cluster key in `/stacks/<STACK_NAME>/.env`, not in
the `.env` of the checkout: that one keeps the mode it was created with,
usually readable by every account on the host. `deploy.sh` warns when the
`.env` it is given holds a secret and others can read it.

## Files

`/stacks/<STACK_NAME>/`:

| Path | Content | Owner, mode |
|---|---|---|
| `docker-compose.yml` | written by `deploy.sh` from `docker-compose.yml.in` with the settings filled in; edits are overwritten | root, 0644 |
| `.env` | the instance's settings, copied from the `.env` given to `deploy.sh` | root, 0644 (0600 while it holds a password or the cluster key) |
| `config/<STACK_NAME>-manager.env` | indexer addresses and TLS settings for Filebeat, written from `INDEXER_HOSTS` | root, 0640 |
| `config/certs/root-ca.pem` | the indexer's CA | root, 0644 |
| `credentials/indexer.env` | indexer user and password | root, 0600 |
| `credentials/manager.env` | API and enrollment passwords, the **only** record of them | root, 0600 |
| `data/etc/` | `ossec.conf`, agent keys (`client.keys`), rules, decoders, `authd.pass` | from the image (user/group 999) |
| `data/logs/` | `ossec.log`, `api.log`, alerts and archives (`alerts/`, `archives/`) | 999 |
| `data/queue/` | agent databases, queues | 999 |
| `data/api-configuration/`, `data/var-multigroups/`, `data/agentless/`, `data/integrations/`, `data/active-response-bin/`, `data/wodles/` | the rest the image keeps | 999 |
| `data/filebeat/` | Filebeat's registry (which alerts it has sent) | root, 0750 |

`data/` itself is root only (0750): inside the container the manager runs
as user and group 999, which on the host may be some other group (e.g.
`systemd-journal`).

Because the Compose file reads `credentials/`, run `docker compose` for
this stack with `sudo`.

## Ports

| Port | Who connects |
|---|---|
| 1514/tcp | agents (events) |
| 1515/tcp | agents (enrollment, password required) |
| 55000/tcp | the Wazuh dashboard (API) |

1514 and 1515 are published on every interface by default
(`MANAGER_BIND`), 55000 on this host only (`API_BIND=127.0.0.1`): nothing
needs the API until there is a dashboard. When one does, set `API_BIND` to
the address it reaches. Docker's published ports bypass the host's input
firewall: to limit who reaches a port, use Docker's `DOCKER-USER` chain
(example in [wazuh-indexer.md](wazuh-indexer.md), "Port 9200 is reachable
from every network").

## Replicas in an indexer cluster

Wazuh creates its indices without replicas: Filebeat's template for the
alerts and the manager's own templates for the states (inventory,
vulnerabilities). In an indexer cluster, one node down then takes some of
them offline (cluster `red`). `deploy.sh` sets
`index.auto_expand_replicas: 0-1`, one replica when the indexer has two
nodes or more and none on a single node:

- template `docker-stacks-wazuh-replicas` (order 1, after Filebeat's) for
  new `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*` indices;
- directly on the existing alerts, archives and `wazuh-states-*-<STACK_NAME>`
  indices.

Run `deploy.sh` again after an upgrade: the manager may recreate its states
indices from its templates.

## Check

```sh
cd /stacks/<STACK_NAME>
sudo docker compose ps                 # healthy
sudo docker compose logs --tail 50
sudo tail -n 50 data/logs/ossec.log
sudo docker exec <STACK_NAME> /var/ossec/bin/wazuh-control status
sudo docker exec <STACK_NAME> filebeat test output     # talk to server... OK
```

Agents through the API:

```sh
d=/stacks/<STACK_NAME>
t=$(sudo sh -c "printf 'user = \"wazuh-wui:%s\"\n' \"\$(sed -n 's/^API_PASSWORD=//p' $d/credentials/manager.env)\" \
  | curl -sk -X POST --config - 'https://127.0.0.1:55000/security/user/authenticate?raw=true'")
curl -sk -H "Authorization: Bearer $t" 'https://127.0.0.1:55000/agents?select=name,status&pretty=true'
```

## Backup

Keep a copy of `credentials/`, `config/`, `.env` and `data/etc/` (agent
keys, `ossec.conf`, rules), root only. For everything, stop the stack and
copy the folder:

```sh
cd /stacks/<STACK_NAME> && sudo docker compose stop
sudo tar -C /stacks -czf /root/<STACK_NAME>-$(date +%F).tgz <STACK_NAME>
sudo docker compose start
```

## Upgrade

Within 4.14.x only, and the indexer first. Set the new `WAZUH_VERSION` in
`/stacks/<STACK_NAME>/.env` and run
`sudo ./deploy.sh /stacks/<STACK_NAME>/.env`: Compose replaces the
container, everything under `data/` stays. `ossec.conf` stays as it is: if
a new version adds settings to the default configuration, add them by
hand (compare with the image's copy:
`docker run --rm --entrypoint cat wazuh/wazuh-manager:<version> /var/ossec/data_tmp/permanent/var/ossec/etc/ossec.conf`).
