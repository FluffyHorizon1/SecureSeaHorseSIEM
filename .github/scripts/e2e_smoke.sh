#!/usr/bin/env bash
# CI-only smoke: throwaway CA, admin password, and PostgreSQL.
# Expects SeaHorseServer and SeaHorseClient already built, and a PostgreSQL
# reachable at 127.0.0.1:5432 as user/db "seahorse" with no password
# (the job's service container accepts connections only from that job).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${SMOKE_WORK:-$ROOT/build-e2e/run}"
SERVER_BIN="${SERVER_BIN:-$ROOT/build-e2e/server/SeaHorseServer}"
CLIENT_BIN="${CLIENT_BIN:-$ROOT/build-e2e/client/SeaHorseClient}"
PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-seahorse}"
PGDATABASE="${PGDATABASE:-seahorse}"
DEVICE_ID=7001
ADMIN_EMAIL="smoke@localhost"

SERVER_PID=""
CLIENT_PID=""

dump_logs() {
    echo "----- server.log (tail) -----"
    tail -n 120 "$WORK/server.log" 2>/dev/null || true
    echo "----- client.log (tail) -----"
    tail -n 80 "$WORK/client.log" 2>/dev/null || true
}

cleanup() {
    local rc=$?
    if [[ -n "$CLIENT_PID" ]]; then
        kill "$CLIENT_PID" 2>/dev/null || true
        wait "$CLIENT_PID" 2>/dev/null || true
    fi
    if [[ -n "$SERVER_PID" ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [[ "$rc" -ne 0 ]]; then
        dump_logs
    fi
}
trap cleanup EXIT

if [[ ! -x "$SERVER_BIN" || ! -x "$CLIENT_BIN" ]]; then
    echo "missing server or client binary (SERVER_BIN=$SERVER_BIN CLIENT_BIN=$CLIENT_BIN)"
    exit 1
fi

rm -rf "$WORK"
mkdir -p "$WORK/certs" "$WORK/rbac"
cp "$ROOT/server/config/rules.conf" "$WORK/rules.conf"

echo "waiting for PostgreSQL at ${PGHOST}:${PGPORT}"
ready=0
for _ in $(seq 1 60); do
    if pg_isready -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done
if [[ "$ready" -ne 1 ]]; then
    echo "PostgreSQL did not become ready"
    exit 1
fi

# Throwaway material for this run only. Nothing here is reused.
openssl rand -hex 32 > "$WORK/jwt.secret"
openssl rand -base64 24 | tr -d '\n' > "$WORK/admin.password"
chmod 600 "$WORK/jwt.secret" "$WORK/admin.password"

openssl req -x509 -newkey rsa:2048 -days 2 -nodes \
    -keyout "$WORK/certs/ca.key" -out "$WORK/certs/ca.crt" \
    -subj "/CN=SeaHorse-CI-CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    >/dev/null 2>&1

cat > "$WORK/certs/server.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = 127.0.0.1
[v3_server]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1,DNS:localhost
EOF
openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK/certs/server.key" -out "$WORK/certs/server.csr" \
    -config "$WORK/certs/server.cnf" >/dev/null 2>&1
openssl x509 -req -in "$WORK/certs/server.csr" \
    -CA "$WORK/certs/ca.crt" -CAkey "$WORK/certs/ca.key" -CAcreateserial \
    -days 2 -out "$WORK/certs/server.crt" \
    -extfile "$WORK/certs/server.cnf" -extensions v3_server >/dev/null 2>&1

cat > "$WORK/certs/client.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = device-${DEVICE_ID}
[v3_agent]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = DNS:device-${DEVICE_ID}.agent.seahorse,URI:urn:seahorse:device:${DEVICE_ID}
EOF
openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK/certs/client.key" -out "$WORK/certs/client.csr" \
    -config "$WORK/certs/client.cnf" >/dev/null 2>&1
openssl x509 -req -in "$WORK/certs/client.csr" \
    -CA "$WORK/certs/ca.crt" -CAkey "$WORK/certs/ca.key" -CAcreateserial \
    -days 2 -out "$WORK/certs/client.crt" \
    -extfile "$WORK/certs/client.cnf" -extensions v3_agent >/dev/null 2>&1
chmod 600 "$WORK/certs/"*.key
rm -f "$WORK/certs/"*.csr "$WORK/certs/"*.srl "$WORK/certs/"*.cnf

JWT_SECRET="$(cat "$WORK/jwt.secret")"
cat > "$WORK/server.conf" <<EOF
port = 65432
ca_path = certs/ca.crt
server_crt = certs/server.crt
server_key = certs/server.key
log_file = server.log
csv_output = none
hmac_enabled = true
allow_protocol_v1 = false
mtls_device_bind = enforce
rules_file = rules.conf
db_enabled = true
db_host = ${PGHOST}
db_port = ${PGPORT}
db_name = ${PGDATABASE}
db_user = ${PGUSER}
db_pass =
rest_enabled = true
rest_bind = 127.0.0.1
rest_port = 8080
rest_api_token =
rbac_enabled = true
rbac_jwt_secret = ${JWT_SECRET}
rbac_users_db = rbac/users.db
rbac_tenants_db = rbac/tenants.db
rbac_audit_log = rbac/audit.log
rbac_default_tenant = default
sigma_enabled = false
chimera_ingest_enabled = false
EOF
chmod 600 "$WORK/server.conf"
unset JWT_SECRET

cat > "$WORK/client.conf" <<EOF
server_ip = 127.0.0.1
port = 65432
device_id = ${DEVICE_ID}
ca_path = certs/ca.crt
client_crt = certs/client.crt
client_key = certs/client.key
log_file = client.log
hmac_enabled = true
ocsp_stapling = false
ocsp_must_staple = false
cert_pin_sha256 =
fim_enabled = false
process_monitor_enabled = false
connection_monitor_enabled = false
session_tracker_enabled = false
software_inventory_enabled = false
auth_log_enabled = false
heartbeat_interval_s = 30
heartbeat_timeout_s = 90
EOF

cd "$WORK"
echo "creating throwaway admin"
"$SERVER_BIN" --config server.conf --create-admin "$ADMIN_EMAIL" \
    --admin-password "$(cat "$WORK/admin.password")"

echo "starting server"
"$SERVER_BIN" --config server.conf > server.console 2>&1 &
SERVER_PID=$!

server_ready=0
for _ in $(seq 1 60); do
    if grep -q "PostgreSQL: connection failed" server.log 2>/dev/null; then
        echo "server could not connect to PostgreSQL"
        exit 1
    fi
    if grep -q "REST API: ENABLED" server.log 2>/dev/null \
        && grep -q "Secure mTLS Server started" server.log 2>/dev/null \
        && grep -q "PostgreSQL: connected" server.log 2>/dev/null; then
        server_ready=1
        break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "server exited before it was ready"
        exit 1
    fi
    sleep 0.5
done
if [[ "$server_ready" -ne 1 ]]; then
    echo "server did not become ready"
    exit 1
fi

echo "starting agent"
"$CLIENT_BIN" --config client.conf > client.console 2>&1 &
CLIENT_PID=$!

echo "waiting for telemetry row device_id=${DEVICE_ID}"
rows=0
for _ in $(seq 1 40); do
    if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
        echo "agent exited before sending telemetry"
        exit 1
    fi
    rows="$(psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" -tAc \
        "SELECT COUNT(*) FROM telemetry WHERE device_id = ${DEVICE_ID}" 2>/dev/null || echo 0)"
    rows="$(echo "$rows" | tr -d '[:space:]')"
    if [[ "$rows" =~ ^[0-9]+$ && "$rows" -ge 1 ]]; then
        break
    fi
    sleep 1
done
if [[ ! "$rows" =~ ^[0-9]+$ || "$rows" -lt 1 ]]; then
    echo "no telemetry row for device ${DEVICE_ID} (count=${rows})"
    exit 1
fi
echo "telemetry rows for device ${DEVICE_ID}: ${rows}"

psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" -tAc \
    "SELECT device_id || ' ' || machine_name FROM telemetry WHERE device_id = ${DEVICE_ID} ORDER BY timestamp_ms DESC LIMIT 1"

echo "checking dashboard and REST API on 127.0.0.1:8080"
dash_code="$(curl -sS -o "$WORK/dashboard.html" -w '%{http_code}' http://127.0.0.1:8080/)"
if [[ "$dash_code" != "200" ]] || ! grep -q "SecureSeaHorse SIEM - Dashboard" "$WORK/dashboard.html"; then
    echo "dashboard GET / returned HTTP ${dash_code}"
    exit 1
fi

python3 - "$WORK/login.json" "$ADMIN_EMAIL" "$WORK/admin.password" <<'PY'
import json, pathlib, sys
out, email, pw_path = sys.argv[1:]
pathlib.Path(out).write_text(json.dumps({
    "username": email,
    "password": pathlib.Path(pw_path).read_text(),
}))
PY
login_code="$(curl -sS -o "$WORK/login-out.json" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    --data @"$WORK/login.json" \
    http://127.0.0.1:8080/api/auth/login)"
rm -f "$WORK/login.json"
if [[ "$login_code" != "200" ]]; then
    echo "login HTTP ${login_code}"
    python3 -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text()[:200])' "$WORK/login-out.json" || true
    exit 1
fi
TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$WORK/login-out.json")"
rm -f "$WORK/login-out.json"

stats_code="$(curl -sS -o "$WORK/stats.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${TOKEN}" \
    http://127.0.0.1:8080/api/stats)"
devices_code="$(curl -sS -o "$WORK/devices.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${TOKEN}" \
    "http://127.0.0.1:8080/api/devices?device_id=${DEVICE_ID}")"
unset TOKEN
if [[ "$stats_code" != "200" || "$devices_code" != "200" ]]; then
    echo "REST HTTP stats=${stats_code} devices=${devices_code}"
    exit 1
fi

python3 - "$WORK/stats.json" "$WORK/devices.json" "$DEVICE_ID" <<'PY'
import json, sys
stats_path, devices_path, device_id = sys.argv[1:]
device_id = int(device_id)
stats = json.load(open(stats_path))
online = int(stats.get("devices_online", 0))
if online < 1:
    raise SystemExit(f"devices_online={online}; expected the telemetry row to count")
devices = json.load(open(devices_path))
if not isinstance(devices, list) or not any(int(d.get("device_id", -1)) == device_id for d in devices):
    raise SystemExit(f"REST /api/devices did not return device {device_id}")
print(f"REST devices_online={online} and /api/devices includes device_id={device_id}")
PY

echo "smoke ok: telemetry is in PostgreSQL and on the loopback dashboard API"
