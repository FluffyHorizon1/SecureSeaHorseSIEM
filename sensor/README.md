# Network sensor

Listens on a network interface, compares the traffic with Suricata-style rules
and writes alerts and connection records. It only watches; it blocks nothing.

`docs/NETWORK_SENSOR.md` says how to install it, what a rule can contain and
what the sensor does not see.

```bash
cargo build --release --locked
cargo test
./target/release/seahorse-sensor --config config/sensor.conf --read traffic.pcap
```

| File in `src/` | What it does |
|---|---|
| `main.rs` | Command line, the loop that listens |
| `linux.rs` | The system calls; the only `unsafe` code |
| `config.rs`, `rules.rs` | Read the settings and the rules |
| `reader.rs`, `decode.rs`, `pcap.rs` | From bytes to a packet |
| `flow.rs`, `tcp.rs` | Follow connections, and decide which packets the other end takes |
| `stream.rs` | Puts TCP data in order |
| `app.rs` | DNS queries, the start of TLS, web requests |
| `matcher.rs`, `inspect.rs` | Find which rules may match, then check them |
| `engine.rs` | Puts the parts together for each packet |
| `limiter.rs` | Thresholds, alerts per second |
| `eve.rs`, `output.rs` | Write the events |
