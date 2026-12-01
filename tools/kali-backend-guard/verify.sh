#!/usr/bin/env bash
# Prove the Kali backend guard works by its effect, not its configuration.
#
# Usage: sudo ./verify.sh [--key-file PATH] [--bind ADDR] [--test-watchdog]
#
# --bind           The address install.sh was given (default 0.0.0.0, probed on 127.0.0.1).
# --test-watchdog  Also delete the firewall table and prove the watchdog restores it.
#                  The guarded ports are unfiltered (key still required) for about a second.
#
# The key leaves the key file only through `printf` (a shell builtin, so never in
# any process's argv) into curl's stdin, and the leak check reads the key file as a
# grep pattern file. A non-allowed source is simulated with a throwaway network
# namespace on a veth pair (TEST-NET-2 and 2001:db8::/32), because traffic from the
# box to its own addresses arrives on lo, which the firewall accepts by design.
# Exit 0 only if every check passes.
set -uo pipefail

KEY_FILE=/etc/athena-kali/api-key
BIND=0.0.0.0
TEST_WATCHDOG=0
while [ $# -gt 0 ]; do
  case "$1" in
    --key-file) KEY_FILE="${2:-}"; shift 2 ;;
    --bind) BIND="${2:-}"; shift 2 ;;
    --test-watchdog) TEST_WATCHDOG=1; shift ;;
    *) echo "verify.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "verify.sh: run as root" >&2; exit 2; }
[ -r "$KEY_FILE" ] || { echo "verify.sh: cannot read $KEY_FILE" >&2; exit 2; }
[[ "$BIND" =~ ^[0-9.]+$ ]] || { echo "verify.sh: --bind must be an IPv4 address" >&2; exit 2; }

PROBE_HOST="$BIND"
[ "$BIND" = "0.0.0.0" ] && PROBE_HOST=127.0.0.1
API="http://$PROBE_HOST:5000"
PASS=0; FAIL=0
check() { # check NAME CONDITION-RESULT(0=pass)
  if [ "$2" -eq 0 ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}
code_with() { # code_with HEADER PATH: HTTP status, header passed on stdin
  printf '%s\n' "$1" | curl -s -m 10 -o /dev/null -w '%{http_code}' -H @- "$API$2"
}
good_header() { printf 'X-API-Key: %s' "$(tr -d '\n' < "$KEY_FILE")"; }
expect_code() { # expect_code NAME WANT GOT
  local r=1; [ "$3" = "$2" ] && r=0; check "$1 (got $3)" "$r"
}

# units and wiring
systemctl is-active --quiet athena-kali-guard-fw; check "firewall unit active" $?
nft list table inet athena_kali_guard >/dev/null 2>&1; check "firewall table loaded" $?
systemctl is-active --quiet athena-kali-guard-check.timer; check "table watchdog timer active" $?
systemctl show -p ExecStart --value kali_server | grep -q 'athena-kali-guard/guard.py'
check "kali_server runs through the guard launcher" $?
systemctl show -p ExecStartPre --value kali_server | grep -q 'nft list table inet athena_kali_guard'
check "kali_server refuses to start without the table" $?
for unit in neo4j xrdp; do
  systemctl cat "$unit.service" >/dev/null 2>&1 || continue
  systemctl show -p Requires --value "$unit" | grep -qw athena-kali-guard-fw.service
  check "$unit requires the firewall" $?
done

# authentication
expect_code "no key -> 401 (/health is not exempt)" 401 "$(code_with 'X-Probe: none' /health)"
expect_code "wrong key -> 401" 401 "$(code_with 'X-API-Key: wrong-key-wrong-key-wrong-key-xx' /health)"
expect_code "unknown path without key -> 401" 401 "$(code_with 'X-Probe: none' /no-such-path)"
expect_code "right key -> 200" 200 "$(code_with "$(good_header)" /health)"

# a tool command cannot read the key from its environment
env_out="$(good_header | curl -s -m 20 -H @- -H 'Content-Type: application/json' \
  -d '{"command":"env"}' "$API/api/command")"
ran=1; leak=0
grep -q 'PATH=' <<<"$env_out" && ran=0
grep -q 'CREDENTIALS_DIRECTORY' <<<"$env_out" && leak=1
grep -qFf "$KEY_FILE" <<<"$env_out" && leak=1
[ "$ran" -eq 0 ]; check "tool command ran and printed its environment" $?
[ "$ran" -eq 0 ] && [ "$leak" -eq 0 ]; check "tool command environment holds no key or credential path" $?

# port 22 is not in the guard table
! nft list table inet athena_kali_guard | grep -qE 'dport (22|\{[^}]*\b22\b)'
check "ssh (22) is not filtered" $?

# a non-allowed, non-loopback source is dropped on every guarded port, IPv4 and IPv6
NS=athena-guard-probe
cleanup() { ip netns del "$NS" 2>/dev/null; ip link del vguard0 2>/dev/null; }
trap cleanup EXIT
cleanup
ip netns add "$NS" && ip link add vguard0 type veth peer name vguard1 \
  && ip link set vguard1 netns "$NS" \
  && ip addr add 198.51.100.1/30 dev vguard0 \
  && ip -6 addr add 2001:db8:a7e::1/64 dev vguard0 nodad && ip link set vguard0 up \
  && ip netns exec "$NS" ip addr add 198.51.100.2/30 dev vguard1 \
  && ip netns exec "$NS" ip -6 addr add 2001:db8:a7e::2/64 dev vguard1 nodad \
  && ip netns exec "$NS" ip link set vguard1 up && ip netns exec "$NS" ip link set lo up
check "probe namespace created" $?
drops() { # drops PORT: packets counted by that port's drop rule
  nft list table inet athena_kali_guard | awk -v p="$1" '$0 ~ "dport " p " counter packets" {
    for (i = 1; i <= NF; i++) if ($i == "packets") print $(i + 1) }'
}
probe() { # probe ADDR PORT: 0 = connected
  ip netns exec "$NS" timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null
}
for target in 198.51.100.1 2001:db8:a7e::1; do
  for port in 5000 7474 7687 3389; do
    before="$(drops "$port")"
    probe "$target" "$port"; connected=$?
    after="$(drops "$port")"
    [ "$connected" -ne 0 ] && [ -n "$before" ] && [ "${after:-0}" -gt "$before" ]
    check "non-allowed $target dropped on :$port (counter $before -> $after)" $?
  done
done

# optional: the watchdog restores a deleted table
if [ "$TEST_WATCHDOG" -eq 1 ]; then
  nft delete table inet athena_kali_guard
  systemctl start athena-kali-guard-check.service
  nft list table inet athena_kali_guard >/dev/null 2>&1; check "watchdog restores a deleted table" $?
  # Never leave the box unfiltered because the watchdog failed.
  nft list table inet athena_kali_guard >/dev/null 2>&1 || systemctl reload athena-kali-guard-fw
fi

echo "---"
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
