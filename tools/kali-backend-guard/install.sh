#!/usr/bin/env bash
# Put MCP-Kali-Server behind an API key and a host firewall.
#
# Usage (as root, from a checkout of this repo):
#   sudo ./install.sh --allow-src IPV4[/PREFIX] [--allow-src ...] [--bind ADDR]
#                     [--key-file PATH] [--server-dir DIR]
#   ./install.sh --render-to DIR --allow-src ...   # render only, no root, no changes
#
# --allow-src   Source allowed to reach the guarded ports (5000 tool API, 7474/7687
#               Neo4j, 3389 RDP). Repeatable, at least one. A host, or a network of
#               /24 or narrower. Other sources are dropped.
#               Port 22 is never filtered, so a wrong value cannot lock out ssh.
# --bind        Address kali_server listens on. Default 0.0.0.0 (the firewall scopes it).
# --key-file    API key, root-owned, mode 0600, at least 32 characters.
#               Default /etc/athena-kali/api-key. This script never creates or prints it.
# --server-dir  MCP-Kali-Server directory. Default /opt/MCP-Kali-Server.
# --render-to   Write the rendered firewall and systemd drop-ins to DIR and stop.
#               The install renders through the same function.
#
# kali_server.py is not modified. Every check runs before anything changes. Idempotent.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_DIR=/opt/MCP-Kali-Server
KEY_FILE=/etc/athena-kali/api-key
BIND=0.0.0.0
ALLOW_SRC=()
RENDER_TO=
GUARD_DIR=/opt/athena-kali-guard
CONF_DIR=/etc/athena-kali
UNIT_DIR=/etc/systemd/system
# Sorts after venv.conf (written by the screenshot worker installer), so its ExecStart wins.
DROPIN_NAME=zz-athena-guard.conf
# Services that listen on a guarded port and must not run without the firewall.
GUARDED_UNITS=(neo4j xrdp)

die() { echo "install.sh: $*" >&2; exit 1; }
trap 'echo "install.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR

while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "$1 needs a value"
  case "$1" in
    --allow-src) ALLOW_SRC+=("$2") ;;
    --bind) BIND="$2" ;;
    --key-file) KEY_FILE="$2" ;;
    --server-dir) SERVER_DIR="$2" ;;
    --render-to) RENDER_TO="$2" ;;
    *) die "unknown argument: $1" ;;
  esac
  shift 2
done

path_re='^/[A-Za-z0-9._/-]+$'

# valid_ipv4 ADDR: four decimal octets, each 0-255.
valid_ipv4() {
  local o
  local -a parts
  [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  IFS=. read -r -a parts <<<"$1"
  for o in "${parts[@]}"; do [ "$((10#$o))" -le 255 ] || return 1; done
}

# valid_src SRC: a host, or a network no wider than /24. Never 0.0.0.0 or /0.
valid_src() {
  local addr="${1%/*}" prefix=32
  [[ "$1" == */* ]] && prefix="${1#*/}"
  valid_ipv4 "$addr" || return 1
  [[ "$prefix" =~ ^[0-9]{1,2}$ ]] || return 1
  [ "$((10#$prefix))" -ge 24 ] && [ "$((10#$prefix))" -le 32 ] || return 1
  [ "$addr" != "0.0.0.0" ]
}

# ---------------------------------------------------------------- arguments
[ "${#ALLOW_SRC[@]}" -gt 0 ] || die "at least one --allow-src is required"
for s in "${ALLOW_SRC[@]}"; do
  valid_src "$s" || die "--allow-src must be an IPv4 host or a /24-/32 network, got '$s'"
done
valid_ipv4 "$BIND" || die "--bind must be an IPv4 address, got '$BIND'"
[[ "$SERVER_DIR" =~ $path_re ]] || die "--server-dir must be an absolute path of [A-Za-z0-9._/-]"
[[ "$KEY_FILE" =~ $path_re ]] || die "--key-file must be an absolute path of [A-Za-z0-9._/-]"

PY="$SERVER_DIR/.venv/bin/python"
[ -x "$PY" ] || PY=/usr/bin/python3
# Where a local client reaches the API: the bound address, or loopback for a wildcard.
PROBE_HOST="$BIND"
[ "$BIND" = "0.0.0.0" ] && PROBE_HOST=127.0.0.1

# render DIR: every generated file, from validated values only.
render() {
  local out="$1" allow unit
  allow="$(IFS=,; echo "${ALLOW_SRC[*]}")"
  allow="${allow//,/, }"
  mkdir -p "$out"
  sed "s|@ALLOW_SRC@|$allow|" "$SRC/guard.nft.in" > "$out/guard.nft"
  cat > "$out/kali_server.conf" <<EOF
# Rendered by tools/kali-backend-guard/install.sh. See its README to revert.
[Unit]
# Fail closed: if the firewall cannot load, the tool API does not start.
Requires=athena-kali-guard-fw.service
After=athena-kali-guard-fw.service

[Service]
# And if something flushed the ruleset since, do not start without the table.
ExecStartPre=/usr/sbin/nft list table inet athena_kali_guard
LoadCredential=kali-api-key:$KEY_FILE
ExecStart=
ExecStart=$PY $GUARD_DIR/guard.py --server-dir $SERVER_DIR --bind $BIND
EOF
  for unit in "${GUARDED_UNITS[@]}"; do
    cat > "$out/$unit.conf" <<EOF
# Rendered by tools/kali-backend-guard/install.sh. $unit listens on a guarded
# port, so it does not run without the firewall.
[Unit]
Requires=athena-kali-guard-fw.service
After=athena-kali-guard-fw.service
EOF
  done
  echo "$PROBE_HOST" > "$out/probe-host"
}

if [ -n "$RENDER_TO" ]; then
  render "$RENDER_TO"
  echo "rendered to $RENDER_TO"
  exit 0
fi

# ---------------------------------------------------------------- preflight
[ "$(id -u)" -eq 0 ] || die "run as root"
[ -f "$SERVER_DIR/kali_server.py" ] || die "kali_server.py not found in $SERVER_DIR"
command -v nft >/dev/null || die "nft (nftables) is required"
command -v curl >/dev/null || die "curl is required"
systemctl cat kali_server.service >/dev/null 2>&1 || die "kali_server.service not found"
[ -x "$PY" ] || die "no python interpreter at $SERVER_DIR/.venv/bin/python or /usr/bin/python3"

[ -f "$KEY_FILE" ] || die "key file $KEY_FILE not found; create it first (see README)"
[ "$(stat -c '%u:%a' "$KEY_FILE")" = "0:600" ] || die "key file must be owned by root with mode 0600"
# The launcher's own loader, so a key it would refuse (short, CRLF, control
# characters) fails here instead of after the restart. It never prints the key.
"$PY" -I -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("athena_kali_guard", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.load_key(sys.argv[2])
' "$SRC/guard.py" "$KEY_FILE" || die "the launcher refuses $KEY_FILE; nothing was changed"

# Import kali_server from a scratch copy of its whole directory, before touching the
# live service: a broken import fails here instead of after a restart.
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir "$STAGE/server"
tar -C "$SERVER_DIR" --exclude=./.venv --exclude=./.git -cf - . | tar -C "$STAGE/server" -xf -
(cd "$STAGE/server" && "$PY" -c "import sys; sys.path.insert(0, '.'); import kali_server; kali_server.app.wsgi_app") \
  || die "kali_server does not import under $PY; nothing was changed"

render "$STAGE/out"
nft -c -f "$STAGE/out/guard.nft" || die "rendered guard.nft failed to parse; nothing was changed"

# ---------------------------------------------------------------- install
echo "==> launcher $GUARD_DIR"
install -d -o root -g root -m 0755 "$GUARD_DIR"
install -o root -g root -m 0644 "$SRC/guard.py" "$GUARD_DIR/guard.py"
install -o root -g root -m 0644 "$SRC/README.md" "$GUARD_DIR/README.md"

echo "==> firewall (allowed: ${ALLOW_SRC[*]}; port 22 unfiltered)"
install -d -o root -g root -m 0755 "$CONF_DIR"
install -o root -g root -m 0644 "$STAGE/out/guard.nft" "$CONF_DIR/guard.nft"
for f in athena-kali-guard-fw.service athena-kali-guard-check.service athena-kali-guard-check.timer; do
  install -o root -g root -m 0644 "$SRC/$f" "$UNIT_DIR/$f"
done

echo "==> drop-ins"
install -d -m 0755 "$UNIT_DIR/kali_server.service.d"
install -o root -g root -m 0644 "$STAGE/out/kali_server.conf" "$UNIT_DIR/kali_server.service.d/$DROPIN_NAME"
for unit in "${GUARDED_UNITS[@]}"; do
  if systemctl cat "$unit.service" >/dev/null 2>&1; then
    install -d -m 0755 "$UNIT_DIR/$unit.service.d"
    install -o root -g root -m 0644 "$STAGE/out/$unit.conf" "$UNIT_DIR/$unit.service.d/$DROPIN_NAME"
    echo "    $unit.service now requires the firewall"
  fi
done

systemctl daemon-reload
systemctl enable athena-kali-guard-fw >/dev/null
# Reload when already active: a restart would propagate through Requires= and
# restart neo4j and xrdp (dropping an open RDP session).
systemctl reload-or-restart athena-kali-guard-fw
systemctl enable --now athena-kali-guard-check.timer >/dev/null
systemctl restart kali_server
sleep 3
systemctl is-active --quiet athena-kali-guard-fw || die "firewall unit failed: journalctl -u athena-kali-guard-fw"
systemctl is-active --quiet athena-kali-guard-check.timer || die "table watchdog timer failed"
systemctl is-active --quiet kali_server || die "kali_server failed: journalctl -u kali_server"
code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$PROBE_HOST:5000/health" || true)"
[ "$code" = "401" ] || die "expected 401 from /health without a key, got '$code'"
echo "==> done. Prove it with: sudo $SRC/verify.sh --bind $BIND"
