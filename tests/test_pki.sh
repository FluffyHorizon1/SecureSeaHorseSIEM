#!/usr/bin/env bash
# Certificate issuance, CRL, and mTLS startup checks for v5.1.2.
# Optional: SEAHORSE_V511_CLIENT=/path/to/v5.1.1 SeaHorseClient
# repeats the upgraded-leaf handshake with that binary.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALLER="$ROOT/installer/install_linux.sh"
SERVER="${1:-}"
CLIENT="${2:-}"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

fingerprint() {
    openssl x509 -in "$1" -noout -fingerprint -sha256
}

ext_has() {
    local cert="$1" ext="$2" needle="$3"
    local text
    text="$(openssl x509 -in "$cert" -noout -ext "$ext" 2>&1)" || true
    printf '%s' "$text" | grep -q "$needle" || fail "$cert $ext missing '$needle' (got: $text)"
}

ext_lacks() {
    local cert="$1" ext="$2" needle="$3"
    local text
    text="$(openssl x509 -in "$cert" -noout -ext "$ext" 2>&1)" || true
    if printf '%s' "$text" | grep -q "$needle"; then
        fail "$cert $ext unexpectedly contains '$needle'"
    fi
}

subject_cn() {
    openssl x509 -in "$1" -noout -subject -nameopt RFC2253 | sed -E 's/.*CN=([^,]*).*/\1/'
}

run_certs() {
    SEAHORSE_PREFIX="$1" bash "$INSTALLER" certs "${@:2}"
}

assert_leaf_extensions() {
    local certs="$1"
    ext_has "$certs/ca.crt" basicConstraints "CA:TRUE"
    ext_has "$certs/ca.crt" keyUsage "Certificate Sign"
    ext_has "$certs/ca.crt" keyUsage "CRL Sign"
    ext_lacks "$certs/ca.crt" basicConstraints "CA:FALSE"

    ext_has "$certs/server.crt" basicConstraints "CA:FALSE"
    ext_lacks "$certs/server.crt" basicConstraints "CA:TRUE"
    ext_has "$certs/server.crt" keyUsage "Digital Signature"
    ext_has "$certs/server.crt" keyUsage "Key Encipherment"
    ext_has "$certs/server.crt" extendedKeyUsage "TLS Web Server Authentication"
    ext_lacks "$certs/server.crt" extendedKeyUsage "TLS Web Client Authentication"
    ext_has "$certs/server.crt" subjectAltName "DNS:localhost"
    ext_has "$certs/server.crt" subjectAltName "DNS:seahorse-server"
    ext_has "$certs/server.crt" subjectAltName "IP Address:127.0.0.1"

    ext_has "$certs/client.crt" basicConstraints "CA:FALSE"
    ext_has "$certs/client.crt" keyUsage "Digital Signature"
    ext_lacks "$certs/client.crt" keyUsage "Key Encipherment"
    ext_has "$certs/client.crt" extendedKeyUsage "TLS Web Client Authentication"
    ext_lacks "$certs/client.crt" extendedKeyUsage "TLS Web Server Authentication"
    ext_has "$certs/client.crt" subjectAltName "DNS:device-7001.agent.seahorse"
    ext_has "$certs/client.crt" subjectAltName "URI:urn:seahorse:device:7001"
    [ "$(subject_cn "$certs/client.crt")" = "device-7001" ] || fail "default client CN is not device-7001"

    openssl verify -CAfile "$certs/ca.crt" -purpose sslserver "$certs/server.crt" >/dev/null
    openssl verify -CAfile "$certs/ca.crt" -purpose sslclient "$certs/client.crt" >/dev/null
    if openssl verify -CAfile "$certs/ca.crt" -purpose sslclient "$certs/server.crt" >/dev/null 2>&1; then
        fail "server certificate verified for client purpose"
    fi
    if openssl verify -CAfile "$certs/ca.crt" -purpose sslserver "$certs/client.crt" >/dev/null 2>&1; then
        fail "client certificate verified for server purpose"
    fi
}

PIDS=()
TMPS=()
cleanup() {
    local pid
    for pid in "${PIDS[@]+"${PIDS[@]}"}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 0.4
    for pid in "${PIDS[@]+"${PIDS[@]}"}"; do
        kill -KILL "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    PIDS=()
}
on_exit() {
    cleanup
    local dir
    for dir in "${TMPS[@]+"${TMPS[@]}"}"; do
        rm -rf "$dir"
    done
}

track() {
    TMPS+=("$1")
}

drop_pid() {
    local pid="$1" p
    local left=()
    for p in "${PIDS[@]+"${PIDS[@]}"}"; do
        if [ "$p" = "$pid" ]; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        else
            left+=("$p")
        fi
    done
    PIDS=("${left[@]+"${left[@]}"}")
}
trap on_exit EXIT

wait_for() {
    local file="$1" pattern="$2" seconds="$3" i
    for ((i = 0; i < seconds * 10; i++)); do
        if grep -q "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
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

write_server_conf() {
    local dir="$1" port="$2" cert_dir="$3" crl="$4" bind="${5:-off}"
    cat > "$dir/server.conf" <<EOF
port = $port
ca_path = $cert_dir/ca.crt
server_crt = $cert_dir/server.crt
server_key = $cert_dir/server.key
log_file = $dir/server.log
csv_output = none
db_enabled = false
alert_enabled = false
classifier_enabled = false
threat_intel_enabled = false
fim_enabled = false
ir_enabled = false
fleet_enabled = false
inspector_enabled = false
correlation_enabled = false
ml_enabled = false
rest_enabled = false
hmac_enabled = true
# Default off so unbound leaves (issue-client names, the legacy
# seahorse-client certificate) can still complete a handshake.
# The device-7001 case passes enforce explicitly.
mtls_device_bind = $bind
crl_path = $crl
EOF
}

write_client_conf() {
    local dir="$1" port="$2" cert_dir="$3" crt="$4" key="$5" crl="$6"
    cat > "$dir/client.conf" <<EOF
server_ip = 127.0.0.1
port = $port
device_id = 7001
ca_path = $cert_dir/ca.crt
client_crt = $crt
client_key = $key
log_file = $dir/client.log
hmac_enabled = true
fim_enabled = false
process_monitor_enabled = false
connection_monitor_enabled = false
session_tracker_enabled = false
auth_log_enabled = false
software_inventory_enabled = false
ocsp_stapling = false
heartbeat_interval_s = 60
crl_path = $crl
EOF
}

# stdbuf preloads libstdbuf ahead of libasan, and ASan aborts with
# "runtime does not come first". Keep line buffering; disable that check.
# Only for use with "&": the program takes the place of the background shell, so
# that $! is the program and cleanup() stops it and not just its shell.
run_logged() {
    if [ -n "${ASAN_OPTIONS:-}" ]; then
        exec env "ASAN_OPTIONS=${ASAN_OPTIONS}:verify_asan_link_order=0" stdbuf -oL -eL "$@"
    else
        exec stdbuf -oL -eL "$@"
    fi
}

# timeout is an external program, so it cannot see a shell function.
run_logged_timeout() {
    local secs="$1"
    shift
    if [ -n "${ASAN_OPTIONS:-}" ]; then
        ASAN_OPTIONS="${ASAN_OPTIONS}:verify_asan_link_order=0" timeout "$secs" stdbuf -oL -eL "$@"
    else
        timeout "$secs" stdbuf -oL -eL "$@"
    fi
}

require_bins() {
    [ -n "$SERVER" ] && [ -x "$SERVER" ] || fail "server binary missing: $SERVER"
    [ -n "$CLIENT" ] && [ -x "$CLIENT" ] || fail "client binary missing: $CLIENT"
}

start_server() {
    local conf="$1" out="$2"
    run_logged "$SERVER" --config "$conf" >"$out" 2>&1 &
    PIDS+=("$!")
    if ! wait_for "$out" "Secure mTLS Server started" 25; then
        echo "----- server output -----" >&2
        cat "$out" >&2 || true
        fail "server did not start"
    fi
}

start_client() {
    local bin="$1" conf="$2" out="$3"
    run_logged "$bin" --config "$conf" >"$out" 2>&1 &
    PIDS+=("$!")
}

# --- fresh CA --------------------------------------------------------------
fresh="$(mktemp -d)"
track "$fresh"
mkdir -p "$fresh/server/certs" "$fresh/client/certs"
run_certs "$fresh"
certs="$fresh/certs"
assert_leaf_extensions "$certs"
cn="$(subject_cn "$certs/client.crt")"
[ -n "$cn" ] || fail "default client has no CN"
[ "$cn" != "seahorse-client" ] || fail "default client still uses the shared CN"
openssl crl -in "$certs/crl.pem" -noout -text | grep -q "No Revoked Certificates"
[ -f "$fresh/server/certs/crl.pem" ] || fail "installer did not copy the CRL to the server cert dir"
[ -f "$fresh/client/certs/ca.crt" ] || fail "installer did not copy ca.crt to the client cert dir"
key_mode="$(stat -c '%a' "$certs/ca.key")"
[ "$key_mode" = "600" ] || fail "ca.key mode is $key_mode, expected 600"

ca_fp="$(fingerprint "$certs/ca.crt")"
srv_fp="$(fingerprint "$certs/server.crt")"
cli_fp="$(fingerprint "$certs/client.crt")"
run_certs "$fresh"
[ "$(fingerprint "$certs/ca.crt")" = "$ca_fp" ] || fail "re-running certs changed the CA"
[ "$(fingerprint "$certs/server.crt")" = "$srv_fp" ] || fail "re-running certs replaced the server leaf"
[ "$(fingerprint "$certs/client.crt")" = "$cli_fp" ] || fail "re-running certs replaced the client leaf"
ok "fresh CA, leaf extensions, stable re-run"

order_parent="$(mktemp -d)"
track "$order_parent"
order="$order_parent/seahorse"
run_certs "$order"
[ "$(stat -c '%a' "$order")" = "755" ] || fail "certs created $order as $(stat -c '%a' "$order"), expected 755"
[ "$(stat -c '%a' "$order/certs")" = "700" ] || fail "certs dir mode is $(stat -c '%a' "$order/certs"), expected 700"
ok "certs before server leaves the prefix traversable"

# --- extra clients, revoke, CRL --------------------------------------------
run_certs "$fresh" issue-client device-a
run_certs "$fresh" issue-client device-b
[ "$(subject_cn "$certs/clients/device-a.crt")" = "device-a" ]
[ "$(subject_cn "$certs/clients/device-b.crt")" = "device-b" ]
mod_a="$(openssl x509 -in "$certs/clients/device-a.crt" -noout -modulus)"
mod_b="$(openssl x509 -in "$certs/clients/device-b.crt" -noout -modulus)"
[ "$mod_a" != "$mod_b" ] || fail "two client certificates share a key"
dev_b_fp="$(fingerprint "$certs/clients/device-b.crt")"
run_certs "$fresh" issue-client device-b
[ "$(fingerprint "$certs/clients/device-b.crt")" = "$dev_b_fp" ] || fail "issue-client replaced an existing leaf"
ext_has "$certs/clients/device-a.crt" extendedKeyUsage "TLS Web Client Authentication"
ext_has "$certs/clients/device-a.crt" basicConstraints "CA:FALSE"

set +e
run_certs "$fresh" init-ca
init_rc=$?
set -e
[ "$init_rc" -ne 0 ] || fail "init-ca replaced a CA without confirmation"
[ "$(fingerprint "$certs/ca.crt")" = "$ca_fp" ] || fail "refused init-ca still changed the CA"

run_certs "$fresh" revoke "$certs/clients/device-a.crt"
serial_a="$(openssl x509 -in "$certs/clients/device-a.crt" -noout -serial | sed 's/^serial=//' | tr '[:lower:]' '[:upper:]')"
openssl crl -in "$certs/crl.pem" -noout -text | tr '[:lower:]' '[:upper:]' | grep -q "$serial_a" \
    || fail "CRL does not list revoked serial $serial_a"
if openssl verify -CAfile "$certs/ca.crt" -CRLfile "$certs/crl.pem" -crl_check "$certs/clients/device-a.crt" >/dev/null 2>&1; then
    fail "revoked certificate still verifies"
fi
openssl verify -CAfile "$certs/ca.crt" -CRLfile "$certs/crl.pem" -crl_check "$certs/clients/device-b.crt" >/dev/null
ok "issue-client, revoke, CRL"

# Legacy leaf signed outside the index can still be revoked.
openssl req -newkey rsa:2048 -nodes \
    -keyout "$certs/legacy.key" -out "$certs/legacy.csr" \
    -subj "/CN=legacy-client/O=SecureSeaHorse/C=US" >/dev/null 2>&1
openssl x509 -req -in "$certs/legacy.csr" \
    -CA "$certs/ca.crt" -CAkey "$certs/ca.key" -CAcreateserial \
    -days 30 -out "$certs/legacy.crt" >/dev/null 2>&1
rm -f "$certs/legacy.csr" "$certs/"*.srl
run_certs "$fresh" revoke "$certs/legacy.crt"
if openssl verify -CAfile "$certs/ca.crt" -CRLfile "$certs/crl.pem" -crl_check "$certs/legacy.crt" >/dev/null 2>&1; then
    fail "legacy certificate was not revoked"
fi
ok "revoke a certificate that was not in the CA index"

foreign="$(mktemp -d)"
track "$foreign"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout "$foreign/other.key" -out "$foreign/other.crt" \
    -subj "/CN=Other-CA/O=NotThisCA/C=US" >/dev/null 2>&1
crl_before="$(openssl crl -in "$certs/crl.pem" -noout -text)"
set +e
run_certs "$fresh" revoke "$foreign/other.crt"
foreign_rc=$?
set -e
[ "$foreign_rc" -ne 0 ] || fail "revoke accepted a certificate from another CA"
[ "$(openssl crl -in "$certs/crl.pem" -noout -text)" = "$crl_before" ] || fail "refused revoke still changed the CRL"
ok "revoke refuses a certificate this CA did not issue"

# Explicit CA replacement changes the fingerprint.
replace="$(mktemp -d)"
track "$replace"
run_certs "$replace"
old_replace="$(fingerprint "$replace/certs/ca.crt")"
SEAHORSE_CERT_CONFIRM=replace-ca SEAHORSE_PREFIX="$replace" bash "$INSTALLER" certs init-ca >/dev/null
[ "$(fingerprint "$replace/certs/ca.crt")" != "$old_replace" ] || fail "init-ca did not create a new CA"
ok "init-ca replaces the CA only with confirmation"

# --- adopt a v5.1.1-style tree ---------------------------------------------
legacy_root="$(mktemp -d)"
track "$legacy_root"
legacy="$legacy_root/certs"
mkdir -p "$legacy"
openssl req -x509 -newkey rsa:2048 -days 365 -nodes \
    -keyout "$legacy/ca.key" -out "$legacy/ca.crt" \
    -subj "/CN=SeaHorse-CA/O=SecureSeaHorse/C=US" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
    -keyout "$legacy/server.key" -out "$legacy/server.csr" \
    -subj "/CN=seahorse-server/O=SecureSeaHorse/C=US" >/dev/null 2>&1
openssl x509 -req -in "$legacy/server.csr" \
    -CA "$legacy/ca.crt" -CAkey "$legacy/ca.key" -CAcreateserial \
    -days 365 -out "$legacy/server.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
    -keyout "$legacy/client.key" -out "$legacy/client.csr" \
    -subj "/CN=seahorse-client/O=SecureSeaHorse/C=US" >/dev/null 2>&1
openssl x509 -req -in "$legacy/client.csr" \
    -CA "$legacy/ca.crt" -CAkey "$legacy/ca.key" -CAcreateserial \
    -days 365 -out "$legacy/client.crt" >/dev/null 2>&1
rm -f "$legacy/"*.csr "$legacy/"*.srl
legacy_ca="$(fingerprint "$legacy/ca.crt")"
legacy_srv="$(fingerprint "$legacy/server.crt")"
run_certs "$legacy_root"
[ "$(fingerprint "$legacy/ca.crt")" = "$legacy_ca" ] || fail "adopting an existing tree replaced the CA"
[ "$(fingerprint "$legacy/server.crt")" = "$legacy_srv" ] || fail "adopting an existing tree replaced the server leaf"
[ -f "$legacy/crl.pem" ] || fail "adopting an existing tree did not write an initial CRL"
cp "$legacy/server.crt" "$legacy/server.crt.v511"
cp "$legacy/server.key" "$legacy/server.key.v511"
SEAHORSE_SERVER_SANS="DNS:siem.example,DNS:a.b.c.d.e.example,IP:10.9.8.7" SEAHORSE_PREFIX="$legacy_root" \
    bash "$INSTALLER" certs reissue-server >/dev/null
[ "$(fingerprint "$legacy/ca.crt")" = "$legacy_ca" ] || fail "reissue-server changed the CA"
[ "$(fingerprint "$legacy/server.crt")" != "$legacy_srv" ] || fail "reissue-server kept the old server leaf"
ext_has "$legacy/server.crt" subjectAltName "DNS:siem.example"
ext_has "$legacy/server.crt" subjectAltName "DNS:a.b.c.d.e.example"
ext_has "$legacy/server.crt" subjectAltName "IP Address:10.9.8.7"
ext_has "$legacy/server.crt" subjectAltName "IP Address:127.0.0.1"
[ "$(subject_cn "$legacy/client.crt")" = "seahorse-client" ] || fail "existing client CN was rewritten"
ok "existing CA kept; server leaf re-issued with subjectAltName"

# --- process behaviour ------------------------------------------------------
if [ -z "$SERVER" ] || [ -z "$CLIENT" ]; then
    ok "openssl checks passed; no server/client binary supplied, skipping process checks"
    exit 0
fi
require_bins

rt="$(mktemp -d)"
track "$rt"
# Empty crl_path: server starts. Missing and corrupt CRL: process exits.
write_server_conf "$rt" "$(free_port)" "$certs" ""
start_server "$rt/server.conf" "$rt/empty.out"
cleanup
ok "empty crl_path still starts the server"

write_server_conf "$rt" "$(free_port)" "$certs" "$rt/missing.pem"
set +e
run_logged_timeout 25 "$SERVER" --config "$rt/server.conf" >"$rt/missing.out" 2>&1
miss_rc=$?
set -e
[ "$miss_rc" -ne 0 ] && [ "$miss_rc" -ne 124 ] || fail "missing CRL exited $miss_rc"
grep -q "Refusing to start" "$rt/missing.out" || { cat "$rt/missing.out" >&2; fail "missing CRL did not refuse to start"; }
ok "missing CRL fails closed"

echo "not a crl" > "$rt/bad.pem"
write_server_conf "$rt" "$(free_port)" "$certs" "$rt/bad.pem"
set +e
run_logged_timeout 25 "$SERVER" --config "$rt/server.conf" >"$rt/bad.out" 2>&1
bad_rc=$?
set -e
[ "$bad_rc" -ne 0 ] && [ "$bad_rc" -ne 124 ] || fail "corrupt CRL exited $bad_rc"
grep -q "Refusing to start" "$rt/bad.out" || fail "corrupt CRL did not refuse to start"
ok "unreadable CRL fails closed"

write_client_conf "$rt" 1 "$certs" "$certs/client.crt" "$certs/client.key" "$rt/missing.pem"
set +e
run_logged_timeout 25 "$CLIENT" --config "$rt/client.conf" >"$rt/client-missing.out" 2>&1
cmiss_rc=$?
set -e
[ "$cmiss_rc" -ne 0 ] && [ "$cmiss_rc" -ne 124 ] || fail "client missing CRL exited $cmiss_rc"
grep -q "Refusing to connect" "$rt/client-missing.out" || fail "client did not refuse a missing CRL"
ok "client fails closed when crl_path is set and unloadable"

# New leaves, CRL with no matching revocation: agent connects.
# Then the same client certificate is revoked and the handshake stops.
port="$(free_port)"
write_server_conf "$rt" "$port" "$certs" "$certs/crl.pem"
write_client_conf "$rt" "$port" "$certs" "$certs/client.crt" "$certs/client.key" "$certs/crl.pem"
start_server "$rt/server.conf" "$rt/srv-ok.out"
start_client "$CLIENT" "$rt/client.conf" "$rt/cli-ok.out"
if ! wait_for "$rt/cli-ok.out" "TLS Established" 20; then
    echo "----- client -----" >&2
    cat "$rt/cli-ok.out" >&2 || true
    echo "----- server -----" >&2
    cat "$rt/srv-ok.out" >&2 || true
    fail "agent did not establish TLS with an unrevoked certificate"
fi
if ! wait_for "$rt/srv-ok.out" "TLS session established" 10; then
    cat "$rt/srv-ok.out" >&2 || true
    fail "server did not accept the unrevoked agent"
fi
grep -q "HMAC-SHA256: session key derived" "$rt/cli-ok.out" || fail "HMAC session key was not derived"
cleanup
ok "unrevoked agent connects when a CRL is configured"

# Default device-7001 leaf, binding on. The session stays up.
port="$(free_port)"
write_server_conf "$rt" "$port" "$certs" "" enforce
write_client_conf "$rt" "$port" "$certs" "$certs/client.crt" "$certs/client.key" ""
start_server "$rt/server.conf" "$rt/srv-enf.out"
start_client "$CLIENT" "$rt/client.conf" "$rt/cli-enf.out"
if ! wait_for "$rt/srv-enf.out" "device_id=7001" 20; then
    cat "$rt/cli-enf.out" >&2 || true
    cat "$rt/srv-enf.out" >&2 || true
    fail "enforce did not bind device-7001"
fi
grep -q "status=bound" "$rt/srv-enf.out" || fail "enforce peer was not bound"
if grep -q "closing session" "$rt/srv-enf.out"; then
    fail "enforce closed the device-7001 session"
fi
cleanup
ok "default device-7001 certificate connects with mtls_device_bind=enforce"

# Replace the CRL file while the server is still running.
run_certs "$fresh" issue-client device-c
cp "$certs/crl.pem" "$rt/watch.pem"
port="$(free_port)"
write_server_conf "$rt" "$port" "$certs" "$rt/watch.pem"
write_client_conf "$rt" "$port" "$certs" "$certs/clients/device-c.crt" "$certs/clients/device-c.key" ""
start_server "$rt/server.conf" "$rt/srv-reload.out"
server_pid="${PIDS[-1]}"
start_client "$CLIENT" "$rt/client.conf" "$rt/cli-reload-ok.out"
if ! wait_for "$rt/srv-reload.out" "TLS session established" 20; then
    cat "$rt/cli-reload-ok.out" >&2 || true
    cat "$rt/srv-reload.out" >&2 || true
    fail "agent did not connect before the CRL was replaced"
fi
client_pid="${PIDS[-1]}"
drop_pid "$client_pid"
run_certs "$fresh" revoke "$certs/clients/device-c.crt"
cp "$certs/crl.pem" "$rt/watch.pem"
start_client "$CLIENT" "$rt/client.conf" "$rt/cli-reload-bad.out"
if ! wait_for "$rt/srv-reload.out" "TLS handshake failed" 20; then
    cat "$rt/cli-reload-bad.out" >&2 || true
    cat "$rt/srv-reload.out" >&2 || true
    fail "server did not pick up the replaced CRL without a restart"
fi
kill -0 "$server_pid" || fail "server exited while reloading the CRL"
cleanup
ok "replaced CRL is used on the next handshake without a restart"

run_certs "$fresh" revoke "$certs/client.crt"
port="$(free_port)"
write_server_conf "$rt" "$port" "$certs" "$certs/crl.pem"
write_client_conf "$rt" "$port" "$certs" "$certs/client.crt" "$certs/client.key" ""
start_server "$rt/server.conf" "$rt/srv-rev.out"
start_client "$CLIENT" "$rt/client.conf" "$rt/cli-rev.out"
if ! wait_for "$rt/srv-rev.out" "TLS handshake failed" 20; then
    echo "----- client -----" >&2
    cat "$rt/cli-rev.out" >&2 || true
    echo "----- server -----" >&2
    cat "$rt/srv-rev.out" >&2 || true
    fail "server accepted a revoked agent"
fi
if grep -q "TLS session established" "$rt/srv-rev.out"; then
    fail "server kept a session with a revoked agent"
fi
cleanup
ok "revoked agent does not connect"

port="$(free_port)"
write_server_conf "$rt" "$port" "$certs" "$certs/crl.pem"
write_client_conf "$rt" "$port" "$certs" "$certs/clients/device-b.crt" "$certs/clients/device-b.key" ""
start_server "$rt/server.conf" "$rt/srv-b.out"
start_client "$CLIENT" "$rt/client.conf" "$rt/cli-b.out"
if ! wait_for "$rt/srv-b.out" "TLS session established" 20; then
    cat "$rt/cli-b.out" >&2 || true
    cat "$rt/srv-b.out" >&2 || true
    fail "a different unrevoked client did not connect"
fi
cleanup
ok "a newly issued client connects after another certificate was revoked"

# v5.1.1-style client certificate, server leaf re-issued from that CA, no CRL.
port="$(free_port)"
write_server_conf "$rt" "$port" "$legacy" ""
write_client_conf "$rt" "$port" "$legacy" "$legacy/client.crt" "$legacy/client.key" ""
start_server "$rt/server.conf" "$rt/srv-legacy.out"
start_client "$CLIENT" "$rt/client.conf" "$rt/cli-legacy.out"
if ! wait_for "$rt/srv-legacy.out" "TLS session established" 20; then
    echo "----- client -----" >&2
    cat "$rt/cli-legacy.out" >&2 || true
    echo "----- server -----" >&2
    cat "$rt/srv-legacy.out" >&2 || true
    fail "existing client certificate did not connect to a re-issued server leaf"
fi
cleanup
ok "existing client certificate connects when crl_path is empty"

# The previous server leaf has no subjectAltName. The agent checks server_ip,
# so that leaf does not complete the handshake. The server still starts.
cp "$legacy/server.crt.v511" "$legacy/server.crt.nosan"
# Point the server at the CN-only leaf without disturbing the re-issued file.
nosan="$rt/nosan"
mkdir -p "$nosan"
cp "$legacy/ca.crt" "$legacy/server.crt.v511" "$legacy/server.key.v511" "$nosan/"
mv "$nosan/server.crt.v511" "$nosan/server.crt"
mv "$nosan/server.key.v511" "$nosan/server.key"
port="$(free_port)"
write_server_conf "$rt" "$port" "$nosan" ""
write_client_conf "$rt" "$port" "$legacy" "$legacy/client.crt" "$legacy/client.key" ""
# write_server_conf uses cert_dir/server.key; the old key matches the old cert.
start_server "$rt/server.conf" "$rt/srv-nosan.out"
start_client "$CLIENT" "$rt/client.conf" "$rt/cli-nosan.out"
if ! wait_for "$rt/cli-nosan.out" "TLS Handshake failed" 20; then
    cat "$rt/cli-nosan.out" >&2 || true
    fail "CN-only server certificate was accepted for server_ip 127.0.0.1"
fi
if grep -q "TLS Established" "$rt/cli-nosan.out"; then
    fail "CN-only server certificate established TLS"
fi
cleanup
ok "CN-only server certificate does not pass the agent IP check; server still started"

if [ -n "${SEAHORSE_V511_CLIENT:-}" ]; then
    [ -x "$SEAHORSE_V511_CLIENT" ] || fail "SEAHORSE_V511_CLIENT is not executable"
    port="$(free_port)"
    write_server_conf "$rt" "$port" "$legacy" ""
    write_client_conf "$rt" "$port" "$legacy" "$legacy/client.crt" "$legacy/client.key" ""
    start_server "$rt/server.conf" "$rt/srv-v511.out"
    start_client "$SEAHORSE_V511_CLIENT" "$rt/client.conf" "$rt/cli-v511.out"
    if ! wait_for "$rt/srv-v511.out" "TLS session established" 20; then
        echo "----- v5.1.1 client -----" >&2
        cat "$rt/cli-v511.out" >&2 || true
        echo "----- server -----" >&2
        cat "$rt/srv-v511.out" >&2 || true
        fail "v5.1.1 agent did not connect to v5.1.2 with the existing client certificate"
    fi
    grep -q "HMAC-SHA256: session key derived" "$rt/cli-v511.out" \
        || fail "v5.1.1 agent did not derive the HMAC key"
    cleanup
    ok "v5.1.1 agent connects to v5.1.2 with the existing client certificate and no CRL"
fi

ok "all PKI checks passed"
