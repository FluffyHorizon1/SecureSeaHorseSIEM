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

Set `interface` and `home_net` in `/etc/seahorse-sensor/sensor.conf`. If your
devices have public IPv6 addresses, as is usual at home, add their prefix to
`home_net`. Otherwise the sensor takes them for somebody else's. Then:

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

If the network card has several receive queues, let it use one, so that packets
are captured in the order in which they came: `sudo ethtool -L eth1 combined 1`,
with the name of your interface. The sensor uses one processor core anyway.

To see that it works, look up a name for which there is a test rule, from a
computer whose traffic the sensor sees:

```bash
nslookup sensor-test.example
sudo grep '"signature_id":1000001' /var/log/seahorse-sensor/eve.json
```

`sudo systemctl restart seahorse-sensor` applies new rules and settings.

## What it writes

One JSON object a line, in `/var/log/seahorse-sensor/eve.json`. A full file is
renamed to `eve.json.1`, and so on.

| `event_type` | When | What is in it |
|---|---|---|
| `alert` | A rule matches | The rule, both ends, the direction, the connection so far, and the name of the server if the sensor knows it (`tls.sni`, `http.hostname`, `dns.query`) |
| `flow` | A connection ends, and every 60 seconds while it lasts | Both ends, packets and bytes each way, start, end, how it ended, whether there was an alert, and what was asked of DNS |
| `anomaly` | Somebody sends what no honest sender does, once for each connection and direction | Both ends, and which of the two it was in `anomaly.event`: `stream.reassembly_overlap_different_data` for two versions of the same bytes, `decoder.tcp.fragment` for TCP in IP fragments |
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
- `tcp.not_accepted`: packets that the receiver most likely throws away, because
  their checksum, time stamp, numbers or remaining hops are wrong. A few are
  normal. Their content counts once the receiver confirms it.
- `detect.alerts_held_back` and `output.flow_records_held_back`: events above the
  limits per second. Anomalies are among the second.
- `detect.checks_given_up` and `detect.candidates_dropped`: a rule was too much
  work for a packet or connection.
- `detect.threshold_table_full`: more senders at a time than rules with a
  threshold can keep apart. For some, the count started again.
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

A rule that looks at content needs at least one `content` without `!`. In a rule
for `http`, `tls` or `dns`, every `content` needs one of the fields of that
protocol in front.

In a TCP connection, `offset` and `depth` count from the start of a packet, of
the connection, and of what one side says after the other has answered.

A rule without a `threshold` alerts at most once a minute for each connection
and direction. In Suricata it would alert for every packet that matches.

## Settings

| Key | Usual value | Meaning |
|---|---|---|
| `interface` | | Where to listen. Required |
| `sensor_name` | | `host` in every event |
| `home_net` | private addresses | `$HOME_NET`; `$EXTERNAL_NET` is everything else. Public addresses of your own have to be added |
| `var.NAME`, `port.NAME` | | More names for rules |
| `rule_files` | | Separated by commas |
| `classification_file` | | A `classification.config` of Suricata: the text and priority for each `classtype` |
| `eve_file` | | Where the events go; `-` for standard output |
| `eve_max_bytes`, `eve_max_files` | 64 MiB, 5 | Size of a file and number of old ones kept |
| `flow_update_s` | 60 | Seconds between records of a lasting connection; 0 writes only the last one |
| `stats_interval_s` | 60 | Seconds between `stats` |
| `max_flows` | 65536 | Connections followed at the same time, with about 0.8 KiB for each. With more, the ones closest to their timeout are given up, and half-open ones have the shortest |
| `stream_memcap_mb` | 128 | Memory for putting TCP data in order. Above it, the connections that have been quiet for longest lose what is held for them, those without a handshake first. They go on with their next packet |
| `alerts_per_second` | 100 | More are counted, not written. One rule can use a quarter of it |
| `events_per_second` | 500 | The same for flow records. Anomalies get another quarter of it |

An unknown key or a value that makes no sense is an error, and the sensor does
not start.

## What it does not see

- **Encrypted content.** Of TLS it knows the name of the server, sizes and times.
- **IP fragments.** They are counted (`decoder.fragments`), not put together. An
  attacker can hide in them. TCP does not need them, so there is an `anomaly`
  event if it comes in fragments.
- **Tunnels** such as VXLAN, GRE or a VPN, and TLS that starts in the middle of
  a connection (`STARTTLS`, or through a web proxy).
- **Which of two versions has arrived.** Attackers send extra packets that the
  sensor sees and the receiver does not, or throws away. So the sensor goes by
  what the receiver confirms, and prefers packets that look as if they arrive. If
  two versions of the same bytes look equally good, it can only guess. It then
  takes the first and writes an `anomaly` event. It does the same if there were
  more than ten attempts to open a connection and the bytes came with one of the
  first packets.
- **Who really sent a packet.** Somebody who can send packets with the address of
  your server past the sensor can confirm bytes that the server never got. So let
  the router drop packets from outside that claim to come from inside.
- **A lost packet that comes again after more than 1 MiB of others.** The sensor
  has gone on without it by then, and checks it only by itself.
- **Packets that swapped places, if their answer is captured too early.** If two
  packets arrive in the wrong order and the sensor sees the answer to both of
  them before the second, it takes that one for lost and checks it only by
  itself. An attack that is spread over the two can then go unseen.
  `tcp.reassembly_gap` counts it. A single receive queue makes it rare, see
  above.
- **One half of a connection alone, as well as both.** If a mirror port shows
  only one direction, nobody confirms anything, and the sensor has to believe
  what it sees.
- **The start of a message, if a client does not wait for the answer to the one
  before.** It can cut the second message so that a rule with `offset` or `depth`
  does not find it. Rules without them, or on fields such as `http.uri`, do.
- **DNS other than over UDP to port 53, 5353 or 5355.**
- **HTTP/2 and HTTP/3**, and what comes after 64 KiB in a line of a web request.
- **What was said before it started.** Connections that it finds in the middle
  count as established, with `"handshake": false`. So do those that go on after
  ten minutes without a packet. The sensor may need an answer from the server
  before it knows where the next web request starts.
- **That many senders are one.** Rules that count by source count each address.
  Whoever has an IPv6 network can use a new address for every attempt.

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

## How fast it is, and how much memory it takes

It uses one processor core. On a desktop PC, with packets from memory:

| Traffic | Speed |
|---|---|
| Download, not encrypted | 1.4 Gbit/s |
| Download, encrypted | 7 Gbit/s |
| Short web requests | 440,000 packets/s |
| DNS queries | 280,000 packets/s |
| Connection attempts from forged addresses | 260,000 packets/s |

5,000 more rules make little difference. Taking packets from a real interface
costs extra, so expect less. It should do for a home or office network of up to
1 Gbit/s. `capture.kernel_drops` tells.

With the usual settings, about 200 MiB of memory is the most it takes: 128 MiB
for TCP data, 50 MiB for 65,536 connections or up to 75 if somebody tries to use
up the memory, and the rest mostly for rules with a threshold. 40,000 rules take
a second to load and 100 MiB more.

## How it is tested

- `cargo test` checks each part and whole conversations. `tests/evasion.rs` tries
  to hide an attack from the sensor in more than 40 ways, `tests/limits.rs` tries
  to use up its memory, and `tests/damaged.rs` feeds it 150,000 damaged packets as
  well as damaged rules, settings and capture files. `tests/honest.rs` does the
  opposite: 3,000 random conversations that only look odd, for example because
  packets are late, come twice or take different ways. The sensor has to find the
  same in them as in ordinary ones, and must not report an anomaly.
- `tests/compare_with_suricata.py` makes 1,200 conversations and 227 rules, and
  compares the alerts with those of Suricata. Some packets come twice or in the
  wrong order. With version 7.0.10 and nine different random seeds, the sensor
  missed no alert that Suricata had, except for two kinds that the script
  explains. It also says where else the two differ on purpose.
- `tests/service.sh` installs the service, watches the loopback interface, and
  checks the alerts and that the service has given up its rights. GitHub runs
  it for every pull request.
