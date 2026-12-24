# Network sensor

`seahorse-sensor` listens on a network interface, compares the traffic with
Suricata-style rules, and writes alerts and a record of every connection as
lines of JSON. It only watches. It cannot block, change or send anything: it
opens one socket and only ever receives on it.

It is a separate program in `sensor/`. **Nothing reads its events yet.** The
agent and the server learn to take them in in a later change; until then they
are in a file on the sensor, in the format that Suricata uses (EVE), so tools
that know Suricata can read it.

## Where to put it

The sensor sees what its interface receives:

- **A mirror port on a switch, or a network tap.** The switch copies all
  traffic to the port that the sensor listens on. That interface needs no IP
  address. Manage the machine over a second interface.
- **The router or gateway itself**, if it runs Linux. Listen on the inside
  interface, where the addresses are still those of your own devices.
- **A single server**, to watch only the traffic of that server.

Mirrored traffic of a cloud network usually arrives inside a tunnel (VXLAN),
which the sensor does not open yet.

Listening needs Linux on x86-64 or arm64. Reading a capture file with `--read`
works on every system.

## Install

Building needs Rust, which [rustup](https://rustup.rs) installs, and a C linker.
The version is in `sensor/rust-toolchain.toml`. No other libraries are needed.

```bash
cd sensor
cargo build --release --locked
sudo install -m 0755 target/release/seahorse-sensor /usr/local/bin/
sudo install -d /etc/seahorse-sensor
sudo cp -r config/. /etc/seahorse-sensor/
sudo install -m 0644 packaging/seahorse-sensor.service /etc/systemd/system/
```

Set `interface` and `home_net` in `/etc/seahorse-sensor/sensor.conf`. Then:

```bash
seahorse-sensor --check
echo net.core.rmem_max=33554432 | sudo tee /etc/sysctl.d/90-seahorse-sensor.conf
sudo sysctl --system
sudo systemctl daemon-reload
sudo systemctl enable --now seahorse-sensor
```

`--check` lists every rule that was left out and why. The `sysctl` line lets the
sensor keep 32 MiB of packets waiting while it is busy; the usual limit is only
0.2 MiB, which a short burst can fill.

To see that it works, look up a name for which there is a test rule, from a
computer whose traffic the sensor sees:

```bash
nslookup sensor-test.example
grep '"signature_id":1000001' /var/log/seahorse-sensor/eve.json
```

`sudo systemctl restart seahorse-sensor` applies new rules and settings.

## What it writes

One JSON object a line, in `/var/log/seahorse-sensor/eve.json`. A full file is
renamed to `eve.json.1`, and so on.

| `event_type` | When | What is in it |
|---|---|---|
| `alert` | A rule matches | The rule, both ends, the direction, the connection so far, and the name of the server if the sensor knows it (`tls.sni`, `http.hostname`, `dns.query`) |
| `flow` | A connection ends, and every 60 seconds while it lasts | Both ends, packets and bytes each way, start, end, how it ended, whether there was an alert, and what was asked of DNS |
| `stats` | Every 60 seconds | Whether the sensor keeps up, see below |

Neither the content of packets nor the path of a web request is ever written, so
that passwords and personal data stay out of the log. Names of servers are.

`action` is always `allowed`, because the sensor lets everything pass. If the
rule says `drop` or `reject`, that is in `requested_action`.

Watch these numbers in `stats`:

- `capture.kernel_drops`: packets that arrived faster than the sensor could take
  them. Alerts may be missing.
- `tcp.reassembly_gap` and `tcp.not_reassembled`: parts of connections that the
  sensor did not see, or had no memory for.
- `detect.alerts_held_back` and `output.flow_records_held_back`: events above the
  limits per second.
- `detect.checks_given_up` and `detect.candidates_dropped`: a rule was too much
  work for a packet or connection.
- `decoder.failures`: errors in the sensor itself. Please report them.
- `output.write_errors`: events that could not be written, for example because
  the disk is full.

## Rules

`config/rules/local.rules` has a few rules to start with. Numbers from 1000000
to 1999999 are free for your own.

The sensor understands a part of the language of
[Suricata](https://docs.suricata.io/en/suricata-7.0.10/rules/index.html). A rule
that needs anything else is left out as a whole, never used in part.

| Part | What can be used |
|---|---|
| Action | `alert`; also `drop` and `reject`, which only alert |
| Protocol | `ip`, `tcp`, `udp`, `icmp`, `http`, `tls`, `dns` |
| Addresses, ports | One, a range, a list in `[...]`, `!` for "not", `$NAMES` from the settings, `->` and `<>` |
| About the rule | `msg`, `sid`, `gid`, `rev`, `classtype`, `priority`; `reference`, `metadata` and `target` are skipped |
| Packets | `flow`, `flags`, `dsize`, `itype`, `icode` |
| Content | `content` with `nocase`, `offset`, `depth`, `distance`, `within`, `startswith`, `endswith`, `fast_pattern`; `isdataat`, `bsize`, `dotprefix`, `to_lowercase` |
| Where to look | `pkt_data`, `http.method`, `http.uri`, `http.host`, `http.user_agent`, `tls.sni`, `dns.query` |
| How often | `threshold` and `detection_filter`, by source, destination, both or rule |

Not understood, among others: `pcre`, `flowbits`, `byte_test`, `byte_jump`,
files, and fields of answers. Many of the public rule sets use them, so
expect a good part of such a set to be left out.

A rule without a `threshold` alerts at most once a minute for each connection
and direction. In Suricata it would alert for every packet that matches.

## Settings

| Key | Usual value | Meaning |
|---|---|---|
| `interface` | | Where to listen. Required |
| `sensor_name` | | `host` in every event |
| `home_net` | private addresses | `$HOME_NET`; `$EXTERNAL_NET` is everything else |
| `var.NAME`, `port.NAME` | | More names for rules |
| `rule_files` | | Separated by commas |
| `classification_file` | | A `classification.config` of Suricata: the text and priority for each `classtype` |
| `eve_file` | | Where the events go; `-` for standard output |
| `eve_max_bytes`, `eve_max_files` | 64 MiB, 5 | Size of a file and number of old ones kept |
| `flow_update_s` | 60 | Seconds between records of a lasting connection; 0 writes only the last one |
| `stats_interval_s` | 60 | Seconds between `stats` |
| `max_flows` | 65536 | Connections followed at the same time. With more, the ones closest to their timeout are given up, and half-open ones have the shortest |
| `stream_memcap_mb` | 128 | Memory for putting TCP data in order. Above it, new connections are inspected packet by packet |
| `alerts_per_second` | 100 | More are counted, not written. One rule can use a quarter of it |
| `events_per_second` | 500 | The same for flow records |

An unknown key or a value that makes no sense is an error, and the sensor does
not start.

## What it does not see

- **Encrypted content.** Of TLS it knows the name of the server, sizes and times.
- **IP fragments.** They are counted (`decoder.fragments`), not put together. An
  attacker can hide in them.
- **Tunnels** such as VXLAN, GRE or a VPN, and TLS that starts in the middle of
  a connection (`STARTTLS`, or through a web proxy).
- **What differs between it and the receiver.** If the same part of a TCP stream
  arrives twice with different content, the sensor believes the first. It does
  not verify checksums, so a packet that the receiver throws away can mislead it.
- **DNS other than over UDP to port 53, 5353 or 5355.**
- **More than the first 8 KiB of the headers of a web request**, and HTTP/2 and
  HTTP/3.
- **What was said before it started.** Connections that it finds in the middle
  count as established, with `"handshake": false`.

Records also leave out VLAN numbers and TLS fingerprints for now.

## Safety of the sensor itself

A sensor reads what attackers send, so it is a target too.

- It is written in Rust without any libraries from others. Every access to a
  packet is checked. `src/linux.rs` holds the only unsafe code: the system calls.
- The service has a user of its own that exists only while it runs. It may open
  the network interface, gives up that right as soon as it listens, and cannot
  gain others. It cannot open network connections, sees no home folders and no
  other processes, and can write only its log and temporary files of its own.
- Memory, work for each packet, connections, alerts and log files all have an
  upper limit.
- If a packet triggers an error in the sensor anyway, it loses track of the
  connections it was following, counts the error and goes on.

`docs/THREAT_MODEL.md` has the same as part of the whole system.

## How fast it is

It uses one processor core. On a desktop PC, with packets from memory:

| Traffic | 16 rules | 5,016 rules |
|---|---|---|
| Download, not encrypted | 1.7 Gbit/s | 1.2 to 1.4 Gbit/s |
| Download, encrypted | 10.8 Gbit/s | 8.4 Gbit/s |
| Short web requests | 480,000 packets/s | 375,000 packets/s |
| DNS queries | 250,000 packets/s | 220,000 packets/s |
| Connection attempts from forged addresses | 360,000 packets/s | 360,000 packets/s |

Taking packets from a real interface costs extra, so expect less. It should do
for a home or office network of up to 1 Gbit/s. `capture.kernel_drops` tells.
40,000 rules take a second to load and about 100 MiB of memory.

## How it is tested

- `cargo test` checks each part and whole conversations, and feeds it 150,000
  damaged packets as well as damaged rules, settings and capture files.
- `tests/compare_with_suricata.py` makes 1,200 conversations and 227 rules, and
  compares the alerts with those of Suricata. With version 7.0.10 there was no
  alert that only Suricata had. The script says where the two differ on purpose.
- `tests/service.sh` installs the service, watches the loopback interface, and
  checks the alerts and that the service has given up its rights. GitHub runs
  it for every pull request.
