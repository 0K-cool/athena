#!/usr/bin/env bash
# Prove the screenshot isolation works by its effect, not its config. Run as root on the Kali box.
# Exit status is the number of failed checks (2 if the API key cannot be read).
#
# kali_server :5000 requires X-API-Key (tools/kali-backend-guard, #108). The key is read
# from a root-only file and leaves it only via the printf builtin (never argv, so never
# visible in ps) into curl's stdin (-H @-).
#   usage: verify.sh [--key-file PATH]   (default /etc/athena-kali/api-key)
set -uo pipefail

KEY_FILE=/etc/athena-kali/api-key
while [ $# -gt 0 ]; do
  case "$1" in
    --key-file) KEY_FILE="${2:-}"; shift 2 ;;
    *) echo "verify.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -r "$KEY_FILE" ] || { echo "verify.sh: cannot read $KEY_FILE (run as root, or pass --key-file)" >&2; exit 2; }
good_header() { printf 'X-API-Key: %s' "$(tr -d '\n' < "$KEY_FILE")"; }

SOCK=/run/athena-shot/shot.sock
FAIL=0
# Private scratch dir (runs as root: fixed /tmp names would be symlink-attackable).
TMPD="$(mktemp -d)" || { echo "verify.sh: mktemp failed" >&2; exit 2; }
trap 'rm -rf "$TMPD"' EXIT
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAIL=$((FAIL + 1)); }
# check NAME CMD...: PASS when CMD succeeds.
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }

# One request to the worker socket; prints "<success> <error>".
shot() {
  python3 - "$1" "$2" <<'EOF'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(90); s.connect("/run/athena-shot/shot.sock")
s.sendall(json.dumps({"kind": sys.argv[1], "data": json.loads(sys.argv[2])}).encode())
s.shutdown(socket.SHUT_WR)
b = b""
while c := s.recv(65536): b += c
body = json.loads(b)["body"]
print(body.get("success"), (body.get("error") or "").splitlines()[0][:80] if body.get("error") else "")
EOF
}

check "worker service active" systemctl is-active --quiet kali-screenshot
check "socket owned by athena-shot, mode 600" [ "$(stat -c '%U %a' "$SOCK" 2>/dev/null)" = "athena-shot 600" ]

# Browser identity and sandbox, sampled during a capture.
shot web '{"url":"https://example.com","wait_ms":6000}' >"$TMPD/shotv" 2>&1 &
sleep 4
# shellcheck disable=SC2009  # need full args (sandbox flags), which pgrep -a truncates per process
procs="$(ps -eo user:20,args | grep -E '[c]hrom')"
if [ -n "$procs" ] && ! grep -qv '^athena-shot ' <<<"$procs"; then pass "all Chromium processes run as athena-shot"; else fail "all Chromium processes run as athena-shot"; fi
# No processes observed proves nothing about the sandbox: that must fail, not pass.
if [ -n "$procs" ] && ! grep -q -- '--no-sandbox' <<<"$procs"; then pass "Chromium sandbox on"; else fail "Chromium sandbox on"; fi
wait
check "internet screenshot works" grep -q '^True' "$TMPD/shotv"

# Blocks are proven by the nft rule that made them: the probe must fail AND that rule's
# packet counter must rise. A closed port, a crash or a typo fails the probe without
# touching the counter, so it cannot pass as "blocked".
counter() { nft list table inet athena_shot 2>/dev/null | grep -F "$1" | grep -oE 'packets [0-9]+' | awk '{print $2}'; }
blocked_by() {  # blocked_by NAME RULE-FRAGMENT URL
  local before after r
  before="$(counter "$2")"; before="${before:-x}"
  r="$(shot web "{\"url\":\"$3\",\"wait_ms\":0}")"
  after="$(counter "$2")"
  if [[ "$r" == False* && "$before" != x && -n "$after" && "$after" -gt "$before" ]]; then
    pass "$1"
  else
    fail "$1 (result: ${r:0:60}; counter $before -> ${after:-none})"
  fi
}

blocked_by "loopback blocked by nft" "fib daddr type local" "http://127.0.0.1:5000/health"
lan="$(hostname -I | awk '{print $1}')"
blocked_by "own LAN address blocked by nft" "fib daddr type local" "http://$lan:5000/health"
resolver="$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' /etc/athena-shot/egress.nft | head -1)"
blocked_by "resolver pinned to DNS (port 80 blocked by nft)" "ip daddr $resolver counter" "http://$resolver/"

# Each write must fail with EROFS specifically; any other failure (no worker, nsenter
# error) proves nothing and must not count as read-only.
pid="$(systemctl show -p MainPID --value kali-screenshot)"
ro=0
if [ -n "$pid" ] && [ "$pid" != 0 ]; then
  ro=1
  for p in /opt/athena-shot/probe /etc/probe /usr/probe; do
    out="$(nsenter -t "$pid" -m touch "$p" 2>&1)"
    [[ "$out" == *"Read-only file system"* ]] || { ro=0; rm -f "$p"; }
  done
fi
check "system paths read-only inside worker" [ "$ro" -eq 1 ]

code="$(good_header | curl -s -o "$TMPD/shote" -w '%{http_code}' -X POST -H @- -H 'Content-Type: application/json' \
  -d '{"command":"id","output":"uid=0(root)"}' http://127.0.0.1:5000/api/tools/screenshot_terminal)"
if [ "$code" = 200 ] && grep -q '"success": *true' "$TMPD/shote"; then pass "end-to-end through kali_server :5000"; elif [ "$code" = 401 ]; then fail "end-to-end through kali_server :5000 (HTTP 401: key in $KEY_FILE rejected)"
else fail "end-to-end through kali_server :5000 (HTTP $code)"; fi

echo "$FAIL check(s) failed"
exit "$FAIL"
