# Docker Stacks

Docker Compose stacks with a deploy script each, for a hardened Debian host
running Docker Engine. Every instance lives in `/stacks/<name>/` on its own
data disk, with its configuration, certificates, passwords and data in one
place.

| Path | |
|---|---|
| `scripts/data-disk.sh` | puts `/stacks` on a blank disk (LVM + ext4) |
| `scripts/harden.sh` | adds `/stacks` and `docker` commands to auditd |
| `stacks/wazuh-indexer/` | Wazuh indexer, one node or a cluster |
| `stacks/wazuh-manager/` | Wazuh manager, one node, sends to the indexer |

Start with [docs/deploying.md](docs/deploying.md).

## Every stack

- **Audit, not AIDE.** Changes under `/stacks` are recorded by auditd
  (`scripts/harden.sh`) when they are made. `/stacks` is not in AIDE, so a
  change isn't reported in every daily AIDE report until accepted. Find
  an instance's changes with `sudo ausearch -i -f /stacks/<name>`.
- **`deploy.sh` can be run again at any time.** It changes a file, owner or
  mode only when it differs from what it should be: a run with nothing new
  writes nothing and restarts nothing, and a real change touches only the
  files it needs.
- **One folder per instance**, `/stacks/<name>/`, on the data disk.
  Container data and logs live in its `data/` and `logs/` folders.
