# Deploying a stack

The stacks are made for a hardened Debian host with Docker Engine (Docker
CE, the admin user in the `docker` group, `/tmp` mounted `noexec`, AIDE and
auditd with locked rules). They work on any Debian host with Docker and
the Compose plugin; the auditd step is then optional.

Every stack instance lives in its own folder, `/stacks/<STACK_NAME>/`: its
Compose file, configuration, certificates, passwords, data and logs (bind
mounts, or named volumes bound to a folder there). The repository checkout itself can be anywhere; a
stack's `deploy.sh` copies what the instance needs into its folder.

## Once per host

1. **Data disk.** Add a blank virtual disk for `/stacks`, so stack data
   can't fill the system disk (on the hardened image, auditd halts the VM
   when the system disk is 97 % full). Find it with `lsblk` (Linux may
   number disks differently from the hypervisor), then:

   ```sh
   sudo scripts/data-disk.sh /dev/sdX
   ```

   It refuses a disk that isn't blank, creates LVM volume group `vg_data`
   with one ext4 volume `lv_data`, mounts it on `/stacks` by UUID
   (`noatime,nodev,nosuid`) and makes `docker.service` wait for it. The
   empty mount point is made immutable, so nothing lands on the system
   disk if the data disk is ever missing.

   Without a data disk, `deploy.sh` refuses to run unless
   `STACKS_ON_SYSTEM_DISK=yes` is set (in `.env`).

2. **Audit.** After `/stacks` exists:

   ```sh
   sudo scripts/harden.sh
   sudo reboot
   ```

   - auditd records changes under `/stacks` made by logged-in users, also
     through `sudo`, key `docker-stacks`
     (`/etc/audit/rules.d/70-docker-stacks.rules`). Containers write with
     no login id, so the data the stacks write themselves is not
     recorded.
   - auditd also records every `docker` command run by a logged-in user,
     with its arguments, key `docker-cmd`: members of the `docker` group
     are root-equivalent.
   - The audit rules are locked at boot: the new rules are loaded by the
     reboot.

   - `/stacks` is not in AIDE: a change there is recorded once, when it is
     made, instead of being reported in every daily AIDE report until
     accepted. A host set up with an earlier `harden.sh` has
     `/etc/aide/aide.conf.d/70_aide_docker_stacks`: run `harden.sh` again
     to remove it, then `sudo aide-accept`.

   The rules cover every stack, present and future: there is no need to run
   it again for a new stack.

## Per stack

From a checkout of this repository:

```sh
cd stacks/<stack>
sudo ./deploy.sh          # no .env yet: says which settings to set
cp .env.example .env      # set STACK_NAME and the stack's other required settings
sudo ./deploy.sh
```

Or with only `deploy.sh`, without a checkout:

```sh
mkdir wazuh-manager && cd wazuh-manager
curl -fsSLO https://raw.githubusercontent.com/zharfanug/docker-stacks/main/stacks/wazuh-manager/deploy.sh
chmod +x deploy.sh
sudo ./deploy.sh          # downloads .env.example next to it
cp .env.example .env      # edit
sudo ./deploy.sh          # downloads the stack's other files, then deploys
```

`deploy.sh` takes the stack's other files (Compose template, scripts) from
next to itself; when one is missing it downloads all of them from GitHub,
at `STACKS_VERSION` (a tag or branch; empty: the latest release, or `main`
while there is none). Use the same version for `deploy.sh` itself.

`.env` holds plain `KEY=value` lines (quote a value with `"..."` or
`'...'` if needed); it is read, never run. Before changing anything,
`deploy.sh` checks every setting and lists every problem at once: values
that don't fit, required settings that are missing, names that aren't
settings of the stack (typos). Passwords are never shown.

`STACK_NAME` names the instance: its folder, container, Compose project
and certificate name. Lowercase letters, digits and `-`, starting with a
letter, at most 32 characters. Two instances of the same stack need two
names (and two checkouts or two `.env` files: `sudo ./deploy.sh
/path/to/other.env`).

`deploy.sh` copies `.env` into `/stacks/<STACK_NAME>/.env` and writes
`/stacks/<STACK_NAME>/docker-compose.yml` with the settings filled in (no
variables), so plain `docker compose` works in that folder:

```sh
cd /stacks/<STACK_NAME> && sudo docker compose ps     # logs, restart, ...
```

Don't edit that `docker-compose.yml`: the next run of `deploy.sh`
overwrites it. From then on `/stacks/<STACK_NAME>/.env` is the instance's
settings: edit it and run

```sh
sudo ./deploy.sh /stacks/<STACK_NAME>/.env
```

`deploy.sh` can be run again at any time: it keeps existing certificates,
passwords and data, and applies changed settings. Running it with a
different `.env` for the same `STACK_NAME` overwrites the instance's copy
(it says so). The image is pulled only when it isn't on the host yet.

## Reading the audit log

```sh
sudo ausearch -i -f /stacks/<STACK_NAME>   # every change to that instance
sudo ausearch -i -k docker-cmd             # docker commands, with arguments
```

Search by path (`-f`), not only by key: auditd stores one key per event,
the first matching rule's. Writes, new and deleted files under `/stacks`
get `docker-stacks`, but owner and mode changes (`chown`, `chmod`) match
the host's own rule first and get its key (`perm_mod` on the hardened
image).

`deploy.sh` changes a file only when it differs from what it should be,
so a run with nothing new leaves nothing in the audit log; a real change
shows only the files it touched.

In scripts, add `--input-logs`: without it `ausearch` reads standard input
when that isn't a terminal.

## Stacks

| Stack | Docs |
|---|---|
| `wazuh-indexer` | [wazuh-indexer.md](wazuh-indexer.md) |
| `wazuh-manager` | [wazuh-manager.md](wazuh-manager.md) |
