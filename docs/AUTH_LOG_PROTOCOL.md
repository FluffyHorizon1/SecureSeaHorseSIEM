# Auth-log collection protocol (MSG_LOG_BATCH)

**Branch:** `fix/auth-log-inputs` (off `v5.1.1-prep`). Live only once this
branch is merged. The 512-byte `RawTelemetry.raw_log_chunk` layout is
**unchanged**.

## Decision: backward-compatible extension, not a breaking bump

A single 512-byte telemetry field cannot hold more than a sliver of one
Windows Event XML document, and the previous agent re-sent the same syslog
tail every cycle. Expanding `raw_log_chunk` would break every v1/v2 peer
that sizes the telemetry struct at 512 bytes.

So this branch:

1. Still fills `raw_log_chunk` with a **truncated preview** (the tail of the
   newest record) so existing regex rules keep working on old and new
   servers.
2. Adds **`MSG_LOG_BATCH = 0x0C`**, a variable-length HMAC v2 message.
   One message holds at most 256 KiB of text and
   `auth_log_max_events_per_cycle` records (default and maximum 32); a cycle
   sends as many messages as it needs. The format is documented
   in `server/src/log_batch.h` (`SSH-LOGBATCH/1`, length-prefixed records,
   each tagged `windows-security`, `linux-auth`, or `linux-syslog`).
3. Servers that do not know `0x0C` already read the payload and hit the
   existing “Unknown v2 msg_type” default — the stream stays in sync. Old
   agents never send `0x0C`. HMAC-off / v1 agents send only the 512-byte
   preview (no batch). A default server rejects that v1 session
   (`allow_protocol_v1` is false), so the preview is not ingested unless an
   operator opts in.

## What is collected

| Platform | Source | Cursor | Notes |
|---|---|---|---|
| Windows | Security channel, XPath `Event/System[EventID=4624 or 4625 or 4634 or 4648 or 4672 or 4740]` | Evt bookmark in `auth_log_state_dir/evt_security.bookmark` | **Not** `Level<=3`. Audit Success / Information logons are included. First run baselines at the newest event (no historical flood). Bookmark is saved once the server has confirmed the events (see below), except the first-run anchor. |
| Linux | `/var/log/auth.log` or `/var/log/secure` (all that exist), **and** `/var/log/syslog` or `/var/log/messages` (first that exists) | inode + offset in `auth_log_state_dir/log_tail.state` | Rotation: inode change or shrink, leftover drain from `path.1` when the inode matches. First sight of a path baselines at EOF. |

## How much is collected per cycle

The agent collects about every two seconds.

- **Linux:** up to `auth_log_max_bytes_per_cycle` (default 256 KiB) of new text
  from each file. Every line that was read is sent, in several messages when
  there are more than `auth_log_max_events_per_cycle`; that key limits one
  message, not the cycle. Each file has its own share, so a flood in one does
  not hold back the other. More than that waits in the file for the next
  cycle.
- **Windows:** up to `auth_log_max_events_per_cycle` events and
  `auth_log_max_bytes_per_cycle` of text. The bookmark covers only the events
  that were fetched; the rest follows in the next cycles.
- A read ends at a newline, so a line that is still being written is sent when
  it is complete. Only a line longer than the whole read is sent in pieces.

After an outage the agent sends what the logs have gathered in the meantime at
once. The server receives old lines late and can raise brute-force alerts for
them then.

## Delivery: at least once

A completed write only means that the bytes are in the agent's own socket
buffer. The server handles the messages of a session in order and answers each
heartbeat PING with a PONG that carries the same sequence number. The agent
therefore sends a PING right after the records of a cycle, notes how far it had
read each log, and saves those positions (offset or bookmark) when the matching
PONG arrives. There is no new message and no new field.

- The agent collects again only when the last cycle is confirmed. A server that
  is slower than the logs grow is not buried; the lines wait in the file. The
  telemetry reports sent meanwhile have an empty `raw_log_chunk`.
- A cycle of more than 32 messages has further PINGs in between, so the
  heartbeat does not time out while the server works through it.
- When a connection is lost, the agent goes back to the last confirmed
  position and sends everything after it again.
- **Records can arrive twice.** After a lost connection these are the records
  of the one cycle that was not confirmed yet, as far as the server had
  received it. The same happens when the agent is killed or crashes. Failed
  logins that arrive twice count twice towards the brute-force alerts and
  rules.
- On a normal stop the agent sends a last PING when something is unconfirmed
  and waits at most two seconds for the answer, so a normal restart does not
  repeat records.
- Without heartbeats (`heartbeat_interval_s = 0`) nothing confirms delivery.
  The position is saved as soon as the records are written, and records written
  into a dead link are lost. The same goes for the preview that a protocol v1
  agent sends (`hmac_enabled = false`).

The server parses each record with `SessionScanner` using the **source tag**,
not the server OS, so a Linux server can parse Windows Event XML. Parsed
`AuthEvent`s are fed to `AlertEngine` (auth_failure / brute_force /
privilege_escalation / account_lockout) and `CorrelationEngine` (including
the new `auth_brute_force` rule: 3 `session/login_failed` events in 60s).

UTF-16 Event XML is converted with `WideCharToMultiByte(CP_UTF8)` (the old
narrowing `string(ws.begin(), ws.end())` path is gone for this collector).
