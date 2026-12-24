# Chimera ingest mapping

`chimera_ingest_enabled` defaults to false. Message `0x0D` is a `CHIMERA-DECEPTION/1` batch of `chimera.event/1` records. With the flag off, the server logs the message type as unknown and does not build a pipeline.

## Per-record order

1. Strict JSON parse.
2. `device_id` derived from `sensor.sensor_id` must equal the batch header.
3. Schema check.
4. Ed25519 verification of the received object, before stripping.

A schema reject is not verified and is dropped as `rejected`. A verification failure (`unsigned`, `unknown_key`, `retired_key`, or a bad signature) is quarantined. Fields outside supported revs are rejected and are not partially parsed.

## Duplicates and replay

A record is identified by tenant and `event_id`. One that was handled before is a `duplicate` and has no other effect. The server remembers, in memory, the last 50,000 records of each sensor by arrival. Of all earlier ones it keeps only the stretches of signed time they fell into, at most 32 per sensor. A record it does not know is rejected as `replay_window` when its signed `ts` lies within such a stretch, because the server can no longer tell whether it has seen it; that does not count as a sign of life. Everything else is new.

So a sensor that was offline can deliver its backlog in any order, and it does not matter whose clock was wrong. What can be refused is a record that arrives after 50,000 later ones, and new records while a sensor's clock runs through a time it has already been through, for as long as that lasts.

## Time

`timestamp_ms` uses `ts`. The clamp is future-only: a `ts` more than `receive + 300000` ms ahead is replaced with the receive time. A `ts` up to 300000 ms ahead is kept. Past timestamps are not changed.

## Categories

| Kind | Category | Severity |
|---|---|---|
| `session.start` | `deception.session.start` | low |
| `session.rejected` | `deception.session.rejected` | low |
| `auth.attempt` (`ssh_password`, `ssh_keyboard_interactive`) | `deception.auth.attempt` | medium |
| `auth.attempt` (any other method, password length 0) | `deception.auth.attempt` | medium |
| `auth.attempt` (any other method, password length > 0) | `deception.auth.credential` | medium |
| `session.end` | `deception.session.end` | low |
| `http.request` | `deception.http.request` | low |
| `sensor.health` | health view only | low |
| `sensor.heartbeat` | health view only; not a `CorrEvent` | — |
| `command.attempt` | `deception.command.attempt` | medium |
| `ssh.handshake` | `deception.ssh.handshake` | low |

A single mapped event is `low` or `medium`. An unmapped kind is rejected and counted. It does not receive a default severity.

`command.attempt` rev 1 accepts `context` `telnet_login` only. `truncated` and `urls_truncated` are `true` or omitted. `line` is at most 1024 bytes of unescaped UTF-8. URL schemes are lowercase `http`, `https`, `ftp`, or `tftp`, and absolute. The ingest path re-strips userinfo, query, and fragment on `urls` and on URLs inside `line`. `line` and `urls` are not copied into `CorrEvent.detail`. HIGH-A and HIGH-B stay `TODO(v5.2 item 3)` and are kept out of `critical`.

`ssh.handshake` rev 1 truncation flags are `true` or omitted. `client_version` is sanitised (lossy UTF-8; C0, DEL, C1, and bidi characters become U+FFFD) and is not copied into `CorrEvent.detail`. One handshake is counted per session. The same `hassh` from at least 10 distinct source prefixes (IPv4 `/32`, IPv6 `/64`; an IPv4-mapped address such as `::ffff:203.0.113.7` counts as IPv4) within 24 h raises one `deception.ssh.hassh` notice at `medium`, once per (`tenant`, `hassh`) per 24 h. The 24 h end at the newest handshake with that `hassh`, whatever the order of arrival; older ones are left out. The store holds at most 4,096 `hassh` values per tenant. When it is full, those not seen in the last 24 h make room, and otherwise the ones whose sources have the most values in the store, so that a client with ever new ones pushes out its own. Values with a notice in the last 24 h stay; if the store is full of those, new ones are left out until the oldest of these notices is a day old. The notice is not fed to correlation and is not `critical`.

`session.end` `data.reason` is a closed set. Accepted values are `client_closed`, `idle_timeout`, `session_timeout`, `max_attempts`, `byte_limit`, `sensor_shutdown`, `io_error`, `protocol_error`, `max_requests`, and `rate_limited`. `rate_limited` means the decoy ended the session because a per-source or per-prefix SSH key-exchange start rate limit was hit. `max_attempts` remains the per-session authentication attempt cap. Any other string, including `session.rejected`'s `rate_limit`, is rejected. The mapped `deception.session.end` detail copies the accepted reason unchanged.

`session.end` `ssh`, with no revision on the wire, accepts only:

- `kexinit_bytes`: JSON integer 1..2^32−1. Absent means 0. An explicit 0 fails parse.
- `publickey_offers`: JSON integer 1..2^32−1. Absent means 0.
- `publickey_sha256`: optional, at most 8 distinct sorted values of 64 lowercase hex, only beside `publickey_offers`.
- `publickey_sha256_truncated`: `true` or omitted, only beside 8 values.

Anything else in that object is a field outside supported revs. For `sensor.decoy` `ssh`, `raw_input` is empty.

## Health

`sensor.health` counters are integers 1..2^32−1. A value of exactly 2^32−1 is saturated and shown as `>=4294967295`.

`sensor.heartbeat` `data` has exactly one member, `interval_secs`, from 300 to 86400. It must verify. Unsigned or bad signatures are quarantined. It updates the health view only and never becomes a `CorrEvent`. At most one heartbeat per sensor per 60 s is stored; further ones are `health_suppressed`.

A sensor is known once its first verified heartbeat arrives. `deception.sensor.silent` is `low`. It fires when no verified event of any kind arrives within `chimera_heartbeat_missed_periods` × the last `interval_secs` + 300 s. Any verified event that is new resets the timer. A duplicate does not, so a forwarder that keeps resending records it has already delivered does not hide a stopped sensor. It fires once per silence and clears on the next verified event. It is not fed to correlation and is not `critical`. `chimera_heartbeat_missed_periods` is 2..24, default 2, with an optional per-tenant override. `chimera_retired_sensors` stops notices for the listed sensors. A sensor that has never sent a heartbeat does not raise this notice.
