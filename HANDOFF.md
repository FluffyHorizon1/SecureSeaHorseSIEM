# Handoff: fix/ingest-robustness
Phase: Unreleased — fixes after v5.1.2   Base: main @ 1587137   Built: 2026-12-03, rebased onto current main, reviewed and verified 2026-12-23

## What changed
- ingest: `telemetry_text()` in `server_protocol.h` copies `machine_name`, `machine_ip` and `os_user` once, bounded by their arrays, with control bytes replaced by `?`; `process_report()` uses only those copies. `tests/test_telemetry_text.cpp`.
- ingest: every `MSG_LOG_BATCH` gets a `SessionScanner` of its own (`ingest_log_batch(batch, ip, hooks)` in `auth_log_ingest.h`); the global, lazily created scanner is gone. `tests/test_log_batch_concurrent.cpp`.
- ingest: the process, connection, session and software report parsers skip empty and short rows and reject a report with more rows than an agent can produce; `FimReport::deserialize` stops at 50,000 entries. The limits are named constants next to each parser, and the agent's scanner configs use the same constants. `tests/test_report_limits.cpp`.
- server: `DynamicThreadPool` joins workers that leave on the idle timeout, and a failed thread start is logged and retried on the next tick instead of ending the process. `tests/test_thread_pool.cpp`.
- agent: a serialized FIM, process, connection, session or software report larger than the server's frame cap is not sent; the agent logs an error that names the setting to change and carries on (`client/src/report_frame.h`). `seahorse::wire::kMaxPayloadBytes` in `wire_parse.h` is now the one definition of the cap and `server.cpp` uses it. `tests/test_report_frame.cpp`.
- This file (remove before merge).

## Why
Five defects on the agent ingest path. The first three need nothing more than an agent with a valid session; the last two need no attacker at all.

1. Telemetry text fields. `machine_name[64]`, `machine_ip[32]` and `os_user[32]` arrive as fixed arrays and were used as C strings. A frame with no NUL in `machine_ip` was read on through the rest of the frame and past the end of the 854-byte receive buffer, and whatever was read went, control characters included, into `server.log`, `alerts.log`, the fleet view and the database, so an agent could also start lines of its own in the logs.
2. One `SessionScanner` for every connection. The scanner collects parsed auth events in a list and each batch then drains the whole list. Two agents' batches processed at the same time received each other's events: failed logons on host A raised, or counted towards, brute-force alerts and correlation incidents for host B, under B's device id and peer address. The scanner was also created lazily without a lock.
3. Rows for empty lines. The line-oriented parsers built a row object for every line, empty ones included, and took the row count from the peer. One 1 MiB frame holding a header and newlines became about a million rows; a few sessions doing that could run the server out of memory.
4. Thread pool. A worker that left on the idle timeout was never joined, so every time the pool shrank it kept one thread stack mapping per departed worker for the life of the process. When a thread could finally not be started, the exception was thrown in the pool's monitor thread, uncaught, and the server terminated.
5. Reports too big for a frame. The agent sent every report in one frame whatever its size; the server closes the session on a frame over 1 MiB. The next session sent the same report first again. A host with more than about 8,000 watched files (the shipped `fim_max_files` is 50,000) reconnected for ever and delivered no FIM, process, connection, session or software reports.

## Invariants touched
- The server survives any frame the wire allows — strengthened for telemetry (1) and for the four line-oriented reports (3).
- An event is attributed to the device and peer that sent it — restored for `MSG_LOG_BATCH` (2).
- Wire protocol: unchanged. No message type, field, framing or HMAC change. The server's 1 MiB cap is unchanged; the agent now respects it.
- Report formats — unchanged. Every row the agent's serializers write is accepted: the minimum field counts are taken from those serializers, and the older agent kept under `old/` writes the same rows.
- Row limits — equal to the agent's own fixed scanner caps (5,000 processes, 10,000 packages, 500 auth events; none of them is a client.conf key) or to what fits in one frame (connections, sessions). The FIM limit is the shipped `fim_max_files`; a snapshot that large does not fit in a frame anyway. A report over a limit is rejected whole, the way a malformed report already was (device id 0, which every handler skips).
- Byte-identical twins — `connection_inventory.h`, `fim_common.h`, `process_monitor.h`, `session_tracker.h`, `software_inventory.h` and `wire_parse.h` changed identically in `server/src` and `client/src` (`cmp` clean).
- Config keys — none added or removed. `client.conf` gained a comment next to `fim_max_files`.
- Logs — telemetry text is written with control bytes replaced by `?`; nothing else about the log lines changed.

## How I verified
- gcc Release -Werror: 31/31 ctest, 0 warnings — main baseline: 26/26
- clang Release -Werror: 31/31, 0 warnings
- ASan+UBSan Debug: 31/31, no sanitizer report
- fuzz_ingest 60 s, run as CI runs it: 887,035 runs, no ASan or UBSan finding. It ran before the last test-only change (the source check in `test_telemetry_text`); no parser changed after it.
- `.github/scripts/e2e_smoke.sh` against this branch's gcc build and a local PostgreSQL 16: `smoke ok`.
- each fix against main @ 1587137:
  - telemetry: the test needs the new helper, so it does not build on main. A harness that does what main's `process_report()` does with a frame that holds no NUL: `AddressSanitizer: heap-buffer-overflow`, `READ of size 777`, `0 bytes after 854-byte region`. On the branch `test_telemetry_text` passes under ASan, and its last block fails if `server.cpp` reads `current.machine_name`, `current.machine_ip` or `current.os_user` directly again.
  - scanner: the test needs the new overload. The same two-thread, two-device race through main's shared scanner: `device 7001: 2450 events returned, 133 of them parsed from device 7002's records` (3 runs of 3 misattributed). On the branch `test_log_batch_concurrent` passes in all three configurations.
  - report limits: `test_report_limits` built against main's headers: 30 failed checks (rows built for empty lines, over-limit reports accepted). Branch: all pass.
  - thread pool: `test_thread_pool` built against main's header: `VmSize 669976 -> 817616 kB over 3 bursts`, 1 failed check. Branch: `653592 -> 653704 kB`, pass.
  - oversize reports: `test_report_frame` needs the new header. It checks the send-or-skip decision with real serialized FIM reports on both sides of the cap. The reconnect loop on main was observed during the review with an agent on loopback and was not run again here.
- Commands: `cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSIEM_WERROR=ON && cmake --build build -j2 && ctest --test-dir build --output-on-failure`; clang adds `-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++`; the sanitizer and fuzz runs use the flags of the `linux-sanitizers` and `linux-fuzz` jobs in `.github/workflows/ci.yml`.
- could not run: Windows MSVC build (no Windows host here); an agent with more than 8,000 watched files against this branch end to end.

## Not done / watch out
- FIM on a large host is still not delivered. The agent now skips a snapshot that does not fit, logs an error on every scan, and the other reports get through; about 8,000 files with typical paths fit in a frame. Delivering more needs the snapshot split over several frames or a larger cap for that message type, which is a protocol decision and was not made here.
- Paths in FIM and process reports are still sent unescaped. A file or program name that contains `|` or a newline still splits its row. Rows that come out short are now skipped instead of being parsed into garbage, but a crafted name can still hide a file from FIM or add an entry for another path. That needs a decision about the payload format.
- Merging with the other fix branches. This branch replaces every `current.machine_ip`, `current.machine_name` and `current.os_user` in `process_report()` with the bounded copies. `fix/correlation-categories` adds two calls there that pass `current.machine_ip`. Whichever of the two merges second has to use the bounded copy (`machine_ip`) in those calls; `test_telemetry_text` fails until it does. `fix/traffic-classifier-false-positives` changes neighbouring lines in the ML feature block.
- `pool_max` is still a hard cap on connected agents (one worker per session for its whole life): with the shipped 32, a 33rd agent is not served. Not changed here.
- `test_thread_pool` waits for real idle timeouts (about 12 s) and counts threads through `/proc/self/task`, so its leak check runs on Linux only.
- Bytes of 0x80 and above in the telemetry text fields pass through unchanged, so UTF-8 host names stay readable.
- A report rejected for its row count is dropped without a reply to the agent, as malformed reports already were; the server logs the parse failure.

## Suggested pusher actions
- CHANGELOG.md [Unreleased]:
  - Security: "**Telemetry text fields are read inside their arrays.** `machine_name`, `machine_ip` and `os_user` were used as C strings; a frame without a terminator was read past the field and past the receive buffer, and its bytes were written to the logs unfiltered. They are now copied once, bounded, with control bytes replaced."
  - Security: "**Auth events from `MSG_LOG_BATCH` are attributed to the agent that sent them.** One scanner was shared by all connections, so batches processed at the same time received each other's events. Each batch now has its own."
  - Security: "**Report parsers bound their rows.** An empty line no longer becomes a row, and a process, connection, session, software or FIM report with more rows than an agent can produce is rejected. One 1 MiB frame used to become about a million rows."
  - Fixed: "**The ingest thread pool joins idle workers.** Every scale-down leaked a thread stack, and a failed thread start terminated the server; it is now logged and retried."
  - Fixed: "**The agent no longer loses its session over a report that is too big.** A report over the server's 1 MiB frame cap is skipped with an error naming the setting to lower, instead of being sent, refused and sent again on every reconnect."
- version bump: PATCH on its own terms (defensive fixes; no wire protocol, schema or REST change, no new feature); main is at 5.1.2. release: no; redeploy: no
