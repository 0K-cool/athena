# Kali backend guard

MCP-Kali-Server's `kali_server.py` serves its tool API on `0.0.0.0:5000` with no
inbound authentication, and runs tool commands as root through a shell. Anyone who
can reach the port has a root shell on the Kali box. This directory closes that
without modifying the upstream file:

| Piece | What it does |
|---|---|
| `guard.py` | Launcher. Imports `kali_server` unchanged, wraps its app in `KeyGuard` (WSGI middleware, `hmac.compare_digest`), runs it with the Werkzeug debugger forced off. Every path needs `X-API-Key`; there are no exemptions, `/health` included. |
| `guard.nft.in` | Host firewall table `inet athena_kali_guard`: the tool API (5000), Neo4j (7474, 7687) and RDP (3389) accept only the `--allow-src` addresses, with one drop counter per port. Port 22 and everything else stay unfiltered, so a wrong allow list cannot lock out ssh. |
| `athena-kali-guard-fw.service` | Loads the table at boot, after anything that flushes the ruleset (`nftables`, `ufw`, `firewalld`) and before the services it protects. `kali_server`, `neo4j` and `xrdp` get drop-ins that `Requires=` it, so if the firewall cannot load they do not start. |
| `athena-kali-guard-check.{service,timer}` | Every 30 s: if the firewall unit is active but the table is gone (someone ran `nft flush ruleset`), reload it; if the reload fails, stop `kali_server`. |
| `install.sh` / `verify.sh` | Install, then prove it by effect: status codes, the tool environment, the systemd wiring, and dropped packets from a probe namespace on every guarded port over IPv4 and IPv6. `install.sh --render-to DIR` renders every generated file without root, for review and tests. |

## What it does not do

- `kali_server` still runs as root with `shell=True`. The guard decides who can reach
  it, not what it runs. The key is removed from the server's environment before the
  server loads, so `env` from a tool command shows nothing, but a root tool command
  can still read it another way: `/etc/athena-kali/api-key`, the systemd credential
  under `/run/credentials/`, or `/proc/<pid>/environ` of other processes. Anyone who
  holds the key can run root commands anyway, so this is not a new exposure, but do
  not treat the key as secret from the tools.
- IPv6 sources are all dropped on the guarded ports (no IPv6 allow list yet).
- TCP only. None of the guarded services listen on UDP.
- Ports published by Docker are filtered in the `forward` path, not `input`, so this
  table would not see them. The reference box runs Neo4j and xrdp as systemd units
  and has no Docker; if yours publishes a guarded port through Docker, filter it in
  `DOCKER-USER` as well.
- If the ruleset is flushed, the guarded ports are open (the API key is still
  required) until the watchdog's next run, at most about 30 s.
- The dashboard API itself is a separate concern (dashboard auth).

## Install

1. Create the key in your secret manager, then write it to the box without it
   passing through argv or a terminal. With 1Password, from your own terminal.
   Keep the item title to letters, digits and spaces: secret references reject
   parentheses, and with `pipefail` off a failed `op read` still runs `ssh` and
   leaves an empty key file.

   ```bash
   set -o pipefail
   op item create --vault <vault> --category password \
     --title "ATHENA Kali API Key <backend>" --generate-password=64,letters,digits >/dev/null
   op read "op://<vault>/ATHENA Kali API Key <backend>/password" \
     | ssh <kali-host> 'sudo sh -c "umask 077; mkdir -p /etc/athena-kali; cat > /etc/athena-kali/api-key"'
   ```

   `install.sh` refuses a key file the launcher would refuse (missing, empty, short,
   CRLF or other control characters), before it changes anything.

2. On the Kali box, from a checkout of this repo:

   ```bash
   sudo tools/kali-backend-guard/install.sh --allow-src <operator-ip> [--allow-src <cidr>]
   sudo tools/kali-backend-guard/verify.sh [--bind <addr>] [--test-watchdog]
   ```

   `--allow-src` takes a host or a network of /24 or narrower. Give the operator
   machine a fixed address first (a DHCP reservation, with private/rotating MAC
   addresses turned off for that network). Pass `verify.sh` the same `--bind` as
   `install.sh` if you set one.

3. On the dashboard host, supply the key at launch, never in a file in the repo:

   | Backend | Variable |
   |---|---|
   | external | `KALI_EXTERNAL_API_KEY` |
   | internal | `KALI_INTERNAL_API_KEY` (falls back to the older `KALI_API_KEY`) |

   The agents reach Kali through the Kali MCP server configured in `.mcp.json`, which
   reads `KALI_API_KEY` from its own environment. Use substitution there, not a literal
   (see `.mcp.json.example`):

   ```json
   "kali_external": { "...": "...", "env": { "KALI_API_KEY": "${KALI_EXTERNAL_API_KEY}" } },
   "kali_internal": { "...": "...", "env": { "KALI_API_KEY": "${KALI_INTERNAL_API_KEY}" } }
   ```

   and start the dashboard under `op run` (or your secret manager's equivalent) so
   both variables are set. A backend that answers 401 shows as unavailable, with the
   variable to check.

   The reference deployment's 1Password items are below. The internal item predates
   the naming in step 1, so its title and field differ:

   | Variable | Secret reference |
   |---|---|
   | `KALI_EXTERNAL_API_KEY` | `op://Vex/ATHENA Kali API Key External/password` |
   | `KALI_INTERNAL_API_KEY` | `op://Vex/Kali Mini-PC API Key/credential` |

   An env file for `op run --env-file` holds those references, never the values:

   ```bash
   KALI_EXTERNAL_API_KEY="op://Vex/ATHENA Kali API Key External/password"
   KALI_INTERNAL_API_KEY="op://Vex/Kali Mini-PC API Key/credential"
   ```

## Revert

```bash
sudo systemctl disable --now athena-kali-guard-check.timer
sudo rm /etc/systemd/system/{kali_server,neo4j,xrdp}.service.d/zz-athena-guard.conf
sudo systemctl disable --now athena-kali-guard-fw
sudo systemctl daemon-reload && sudo systemctl restart kali_server
```

Restarting `athena-kali-guard-fw` (rather than reloading it) restarts `kali_server`,
`neo4j` and `xrdp` through `Requires=`, which drops an open RDP session. To change
the allow list, re-run `install.sh`; it reloads.
