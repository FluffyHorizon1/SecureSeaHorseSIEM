#!/usr/bin/env bash
# A v5.1.1 agent still reports to this server.
#
# Live agents on v5.1.1 keep reporting while the server and newer agents move
# to a later release, so the server built here must accept the v5.1.1 wire
# protocol (mTLS, protocol v2 with HMAC-SHA256, device binding enforced).
#
# The v5.1.1 agent comes from, in order:
#   1. SEAHORSE_V511_CLIENT=/path/to/SeaHorseClient
#   2. a build of the v5.1.1 tag (fetched if the checkout does not have it)
# If neither is available the test fails rather than passing silently.
#
# Usage: test_compat_v511.sh <SeaHorseServer>
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SERVER="${1:-}"
INSTALLER="$ROOT/installer/install_linux.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

[ -n "$SERVER" ] && [ -x "$SERVER" ] || fail "server binary missing: $SERVER"
SERVER="$(cd "$(dirname "$SERVER")" && pwd)/$(basename "$SERVER")"

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
    local pid
    for pid in "${PIDS[@]+"${PIDS[@]}"}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 0.3
    for pid in "${PIDS[@]+"${PIDS[@]}"}"; do
        kill -KILL "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

wait_for() {
    local file="$1" pattern="$2" seconds="$3" i
    for ((i = 0; i < seconds * 10; i++)); do
        grep -q "$pattern" "$file" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

# --- find or build the v5.1.1 agent ---------------------------------------
OLD=""
if [ -n "${SEAHORSE_V511_CLIENT:-}" ]; then
    [ -x "$SEAHORSE_V511_CLIENT" ] || fail "SEAHORSE_V511_CLIENT is not executable: $SEAHORSE_V511_CLIENT"
    OLD="$SEAHORSE_V511_CLIENT"
elif git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    if ! git -C "$ROOT" rev-parse -q --verify "refs/tags/v5.1.1^{commit}" >/dev/null; then
        git -C "$ROOT" fetch -q --depth 1 origin refs/tags/v5.1.1:refs/tags/v5.1.1 2>/dev/null || true
    fi
    if git -C "$ROOT" rev-parse -q --verify "refs/tags/v5.1.1^{commit}" >/dev/null; then
        src="$WORK/v511-src"
        mkdir -p "$src"
        git -C "$ROOT" archive v5.1.1 client VERSION $(git -C "$ROOT" ls-tree --name-only v5.1.1 cmake) | tar -x -C "$src"
        gen=()
        command -v ninja >/dev/null 2>&1 && gen=(-G Ninja)
        if cmake -S "$src/client" -B "$WORK/v511-build" "${gen[@]}" -DCMAKE_BUILD_TYPE=Release >"$WORK/v511-cmake.log" 2>&1 \
           && cmake --build "$WORK/v511-build" -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" >"$WORK/v511-build.log" 2>&1; then
            OLD="$WORK/v511-build/SeaHorseClient"
        else
            echo "----- v5.1.1 build log -----" >&2
            tail -n 30 "$WORK/v511-cmake.log" "$WORK/v511-build.log" >&2 || true
        fi
    fi
fi
[ -n "$OLD" ] && [ -x "$OLD" ] || fail "no v5.1.1 agent available (set SEAHORSE_V511_CLIENT or make the v5.1.1 tag reachable)"
ver="$("$OLD" --version 2>&1 || true)"
case "$ver" in
    *"Client v5.1.1"*) ;;
    *) fail "the old agent does not report version 5.1.1: $ver" ;;
esac
ok "using v5.1.1 agent: $OLD"

# --- certificates: the installer's device-7001 client certificate ----------
SEAHORSE_PREFIX="$WORK/prefix" bash "$INSTALLER" certs >/dev/null 2>&1 || fail "installer certs failed"
C="$WORK/prefix/certs"
port="$(free_port)"

cat > "$WORK/server.conf" <<EOF
port = $port
ca_path = $C/ca.crt
server_crt = $C/server.crt
server_key = $C/server.key
log_file = $WORK/server.log
csv_output = $WORK/s_log.csv
db_enabled = false
alert_enabled = false
rest_enabled = false
hmac_enabled = true
allow_protocol_v1 = false
mtls_device_bind = enforce
EOF

cat > "$WORK/client.conf" <<EOF
server_ip = 127.0.0.1
port = $port
device_id = 7001
ca_path = $C/ca.crt
client_crt = $C/client.crt
client_key = $C/client.key
log_file = $WORK/client.log
hmac_enabled = true
EOF

dump() {
    echo "----- server -----" >&2
    tail -n 60 "$WORK/server.log" >&2 2>/dev/null || true
    echo "----- v5.1.1 client -----" >&2
    tail -n 60 "$WORK/cli.out" >&2 2>/dev/null || true
}

( cd "$WORK" && exec "$SERVER" --config "$WORK/server.conf" ) >"$WORK/srv.out" 2>&1 &
PIDS+=("$!")
wait_for "$WORK/server.log" "Secure mTLS Server started" 25 || { dump; fail "server did not start"; }

( cd "$WORK" && exec "$OLD" --config "$WORK/client.conf" ) >"$WORK/cli.out" 2>&1 &
PIDS+=("$!")

wait_for "$WORK/server.log" "TLS session established" 20 || { dump; fail "v5.1.1 agent did not establish TLS with this server"; }
wait_for "$WORK/server.log" "HMAC session key derived" 10 || { dump; fail "v5.1.1 agent session did not derive the HMAC key"; }
grep -q "mTLS peer status=bound device_id=7001" "$WORK/server.log" \
    || { dump; fail "v5.1.1 agent certificate was not bound to device 7001 under enforce"; }

# Telemetry from the v5.1.1 agent must be accepted and recorded, more than once,
# so a single packet that later fails HMAC does not count as success.
deadline=$((SECONDS + 30))
reports=0
while [ "$SECONDS" -lt "$deadline" ]; do
    reports="$(grep -c "Dev: 7001 |" "$WORK/server.log" 2>/dev/null || true)"
    [ "${reports:-0}" -ge 3 ] && break
    sleep 0.5
done
[ "${reports:-0}" -ge 3 ] || { dump; fail "v5.1.1 agent telemetry was not accepted (reports=$reports)"; }

if grep -q "HMAC verification FAILED" "$WORK/server.log"; then
    dump; fail "HMAC verification failed for the v5.1.1 agent"
fi
if grep -qE "Protocol v1 .*rejected|Unsupported protocol version" "$WORK/server.log"; then
    dump; fail "v5.1.1 agent packets were rejected as an unsupported protocol"
fi
rows="$(grep -c ",7001," "$WORK/s_log.csv" 2>/dev/null || true)"
[ "${rows:-0}" -ge 1 ] || { dump; fail "no v5.1.1 telemetry row was written to the CSV log"; }

ok "v5.1.1 agent reports to this server: $reports telemetry reports accepted, $rows CSV rows, HMAC verified, device binding enforced"
