#!/usr/bin/env bash
# Installs the sensor as a service, makes some traffic on the loopback interface
# and checks what the sensor says about it. For a computer that is only there
# for tests: it replaces /etc/seahorse-sensor. Run it as root after
# `cargo build --release`.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  echo "FAILED: $1" >&2
  journalctl -u seahorse-sensor --no-pager -n 30 >&2 || true
  exit 1
}

install -m 0755 target/release/seahorse-sensor /usr/local/bin/
install -d /etc/seahorse-sensor
cp -r config/. /etc/seahorse-sensor/
sed -i -e 's/^interface = .*/interface = lo/' \
  -e 's/^home_net = .*/home_net = [127.0.0.0\/8,::1]/' /etc/seahorse-sensor/sensor.conf
install -m 0644 packaging/seahorse-sensor.service /etc/systemd/system/
seahorse-sensor --check
systemd-analyze verify --recursive-errors=no /etc/systemd/system/seahorse-sensor.service
systemctl daemon-reload

python3 - <<'PY' || fail "there was no traffic"
import http.server, socket, subprocess, threading, time, urllib.error, urllib.request

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.server_port}"
# The sensor does not see how this connection starts. Checksums are never filled
# in on this interface, and only the system can tell it that this is no damage.
early = socket.create_connection(server.server_address)
subprocess.run(["systemctl", "restart", "seahorse-sensor"], check=True)
time.sleep(1)
early.sendall(b"GET /etc/passwd HTTP/1.0\r\nHost: early.example\r\n\r\n")
early.recv(100)
early.close()
for path, agent in (("/", "x"), ("/a/..%2f/etc/passwd", "x"), ("/", "() { :; }; echo")):
    headers = {"User-Agent": agent, "Host": "late.example"}
    try:
        urllib.request.urlopen(urllib.request.Request(base + path, headers=headers))
    except urllib.error.HTTPError:
        pass
query = b"\x00\x07\x01\x00\x00\x01" + bytes(6) + b"\x0bsensor-test\x07example\x00\x00\x01\x00\x01"
for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.sendto(query, (address, 53))
PY
sleep 1

pid="$(systemctl show -p MainPID --value seahorse-sensor)"
[ "${pid}" != 0 ] || fail "the service does not run"
# It has given up every special right.
for expected in 'CapEff:0000000000000000' 'CapPrm:0000000000000000' 'CapAmb:0000000000000000' \
  'NoNewPrivs:1' 'Seccomp:2'; do
  tr -d ' \t' < "/proc/${pid}/status" | grep -qx "${expected}" || fail "not ${expected}"
done
[ "$(stat -c %u "/proc/${pid}")" != 0 ] || fail "it runs as root"

systemctl stop seahorse-sensor
[ "$(systemctl show -p Result --value seahorse-sensor)" = success ] || fail "it did not stop cleanly"

python3 - /var/log/seahorse-sensor/eve.json <<'PY' || fail "the events are not as expected"
import collections, json, sys

with open(sys.argv[1], encoding="utf-8") as f:
    events = [json.loads(line) for line in f]
alerts = collections.Counter(
    (e["alert"]["signature_id"], e["dest_ip"]) for e in events if e["event_type"] == "alert"
)
stats = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
print(alerts, stats, sep="\n")
for wanted, count in (((1000001, "127.0.0.1"), 1), ((1000001, "::1"), 1),
                      ((1000020, "127.0.0.1"), 2), ((1000022, "127.0.0.1"), 1)):
    assert alerts[wanted] == count, wanted
assert stats["capture"]["kernel_packets"] > 0 and stats["decoder"]["failures"] == 0
assert stats["tcp"]["not_accepted"] == 0
flows = {(e["http"]["hostname"], e["flow"]["handshake"]) for e in events
         if e["event_type"] == "flow" and "http" in e}
assert {f for f in flows if f[0].endswith(".example")} == {
    ("early.example", False), ("late.example", True)}, flows
assert not [e for e in events if e["event_type"] == "anomaly"]
PY

# When the interface goes away, the program ends with an error so that the
# service manager starts it again.
ip link add seahorse0 type veth peer name seahorse1
ip link set seahorse0 up
sed -e 's/^interface = .*/interface = seahorse0/' -e 's/^eve_file = .*/eve_file = -/' \
  /etc/seahorse-sensor/sensor.conf > /etc/seahorse-sensor/veth.conf
seahorse-sensor --config /etc/seahorse-sensor/veth.conf > /dev/null &
sensor=$!
sleep 1
kill -0 "${sensor}" || fail "it does not listen on a virtual interface"
ip link delete seahorse0
if timeout 5 tail --pid="${sensor}" -f /dev/null && ! wait "${sensor}"; then
  echo "ok"
else
  fail "it did not notice that the interface is gone"
fi
