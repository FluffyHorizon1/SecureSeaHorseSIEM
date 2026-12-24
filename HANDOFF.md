# Handoff: integration/fix-branches-combined-2
Phase: Unreleased — fixes after v5.1.2   Base: main @ ec73bdf (with Phase 36)   Built: 2026-12-24

This replaces `integration/fix-branches-combined` and the six `fix/...` branches from 23 December. Those were made for main @ 1587137 and no longer merge cleanly.

## What changed
One commit per area, in the order they have to go in. Each builds and passes its tests on its own.

First round, as on the older branches, moved to today's main:
1. `ingest: fix two remote crashes in auth-log and FIM parsing`
2. `rest/rbac: close the REST bind, login throttle and user-store holes`
3. `ingest: five robustness fixes on the agent ingest path`
4. `classifier: stop four sources of false detections`
5. `rules/threat-intel: load what was written, report what was rejected`
6. `correlation/ir: make the default rules and playbooks reachable` — adapted to Phase 36, see below

New:

7. `correlation/chimera: survive floods and run in bounded memory`
8. `installer/docs/release: make an installed SIEM start, load and upgrade`
9. `syslog/rules: keep collectors connected, say when a rule cannot work`
10. `db/rest/dashboard: keep rows with odd text, show an outage as one`
11. `agent: survive hostile input and dead links, deliver every log line`

After them comes one commit that makes the tests build and pass on Windows. This file is the last commit. main still has the Phase 36 HANDOFF.md, which this one overwrites. Remove the file before the merge.

## Why
The commit messages say what was wrong in each area. The ones that hit every installation:
- An agent installed on Linux as the manual says never started, and an installed server ignored its rules, feeds and Sigma rules (8).
- One log record, FIM path, slow REST connection or process name from outside could end the server or the agent (1, 10, 11).
- Of every read of the logs an agent sent the first 32 lines and dropped the rest (11).
- A database row was lost for one odd byte, and the dashboard showed an outage as "nothing found" (10).
- Three playbooks and five correlation rules could never run (6).

## Together with Phase 36
- Phase 36 decides on targets. The address check of the older branch is gone; `ir_guardrails.h` does that better. A block still acts only on the remote address of a detection.
- `brute_force_block`, `c2_containment` and `exfil_throttle` match what the classifier emits now, which the Phase 36 handoff lists as open. The classifier names no remote address, so the block in the first two is refused; quarantine and rate limit act on the reporting device.
- Rate limits go through the guardrails too: an address that cannot be used, or is protected, is refused.
- Webhook and script actions are recorded as failed ("not implemented"). They used to be recorded as done.
- With `ir_dry_run = true`, the default, all of this only shows up in the audit trail.

## Invariants touched
- Wire protocol and database schema: no message and no column changes. One new index, `telemetry(received_at)`. The agent now reads the sequence number a PONG already carried; a connection's protocol can be `udp6`, a FIM entry can have an empty hash.
- REST, changed on purpose: endpoints that read the database answer 503 while it is unavailable (before: 200 with an empty list). Hunts that cannot work are answered 400; the hunt sources `correlations` and `audit`, which never returned anything, are gone. `/api/stats` gains `db_connected` and `db_rows_lost`.
- Configuration: `cls_c2_jitter_max` is not read any more. Nothing was added.
- Log delivery from the agent is at least once instead of at most once.
- Detection does not wait for the database: at most 5 s for an insert, then the row is counted as lost.
- Every syslog message comes from a peer with a verified certificate, and that is checked against `crl_path` now.
- A published certificate or key is only replaced by an explicit command.
- Correlation results of the faster engine are identical to those of the previous one in 12,000 random streams.
- The eight headers that exist in `server/src` and `client/src` are byte-identical.

## How I verified
- gcc Release -Werror, clang Release -Werror, ASan+UBSan Debug: 57/57 ctest each, 0 warnings — main @ ec73bdf has 27
- every commit on its own, gcc -Werror: 29, 30, 35, 38, 40, 42, 42, 45, 47, 50 and 57 tests, all pass
- `fuzz_ingest` for 60 s as CI runs it: 688,534 runs, no finding
- `.github/scripts/e2e_smoke.sh` against PostgreSQL 16: `smoke ok`
- the fixes come with tests that fail without them. Tried by hand instead: a thread start that fails in the REST server, that the agent reads on only after the server has confirmed the last lines, the order of batch numbers in the Chimera ingest, and the start-up warning for `ir_webhook_url`
- correlation: 1.9 million events a second with a full window, 393 before with 20,000 stored; 590,476 incidents in 12,000 random streams, all identical to the previous engine
- real server and agent, before and after: 800 log lines in 20 s (344 arrived, now 800); 100 lines over a link that is cut silently (58, now 100); a scan of 700 files of 100 MB (3 sessions and 2 telemetry reports in 200 s, now 1 and 99); a locked telemetry table (agents waited 19 s, now 2 s); 2,400 slow connections (the server was gone within 5 s, now 72 threads and agents are answered)
- fresh installation, upgrade while running, and an upgrade from real 5.1.1 programs and certificates under systemd 255
- Windows: server, agent and all 52 test programs cross-compiled with MinGW-w64, the tests run under Wine 9 and pass, also from a tree with Windows line endings (main: 25 of 25). With -Wshadow -Wconversion -Wsign-conversion there is no warning on an added line.
- not run: MSVC, which CI starts only for a pull request since #51, and a real Windows host. The Windows job is the one to watch.

## Not done / watch out

What an operator will notice after the upgrade:
- Rules, feeds and Sigma rules of an installed server take effect for the first time. So do three playbooks and five correlation rules. Expect new alerts.
- More log records arrive from the agents, after an outage in one burst, and some twice after a lost connection. Failed logins then count twice towards brute-force rules.
- Scripts that read the API have to handle 503. The dashboard turns red when the database is away.
- The first start builds the new index. On a large telemetry table that takes a while, and agents are not accepted until it is done. The server uses two database connections.
- `sslmode` appended to `db_pass` or `db_name` is not read any more; the server logs an error when it sees that. Use `PGSSLMODE` in the environment of the service.
- Files in directories with a leading dot, and files above `fim_max_file_size`, appear once as added if the server keeps running while agents are upgraded.
- Patching two or more hosts within five minutes can raise `multi_device_campaign`.
- With the syslog listener on: alerts for collectors, and an expired CRL refuses all of them, as it already refuses agents. With Sigma on: an installed `linux_persistence_cron.yml` from before is skipped until its asterisks are escaped.
- The agent's log and positions move from `/` to `/opt/seahorse/client` on hosts where someone had worked around the missing working directory.
- Coming from 5.1.1 or older: read "Upgrading to 5.1.2" in the manual (section 3) first. Without it a fleet that works today is cut off.

Decisions left open:
- Rows that cannot be stored during a database outage are counted and lost. Keeping them needs a bounded queue with one writer thread; that would also cover a PostgreSQL that hangs while its connection stays open, the one case that still blocks agent reports.
- Baseline z-scores (4): the score is taken after the sample is folded into the baseline, so a threshold of 3.0 fires at 4.24 standard deviations at the shipped alpha. Document the real sensitivity, or score first and raise the thresholds.
- Whether FIM changes should count towards `multi_device_campaign`, and whether syslog hits should raise incidents. For the second the host has to be mapped to a device first, or the collector itself is quarantined.
- A Windows service entry point. Until then the Windows programs run in a console or under a wrapper.
- Whether the sample feeds should be live on a default install. The six entries that match harmless things are gone, the other 37 are still examples.
- Pre-release tags: `v5.2.0-rc1` is accepted when VERSION is 5.2.0 and published as a pre-release, but the programs report 5.2.0.
- A FIM scan holds about 8,000 files (1 MiB). More would need reports in several messages, a wire change. Paths with `|` or a line break still split their row.
- `kexinit_bytes` may be left out in a Chimera `session.end`, as docs/CHIMERA_INGEST.md says. If the sensor's own schema makes it mandatory, correct the document instead.

Known weak spots, all from before:
- The agent's receiver thread reads from the TLS object while the main thread writes to it. OpenSSL does not allow that. ThreadSanitizer shows it when a link breaks; no failure was seen. It needs a different read/write structure, and Phase 37 will put more traffic on that connection.
- An accepted syslog collector that sends one record byte by byte holds up the shutdown of the server.
- 64 slow connections can make the REST API unavailable for as long as somebody keeps them up; the agents are not affected.
- The Windows branches of the agent, of the syslog listener and of the REST server have never run on a real Windows host.

Open pull requests (both also delete this file): #59 merges with this branch without a conflict. #60 has three, all "keep both sides": the includes and the start of the session loop in `client/src/client.cpp`, and the test list in `tests/CMakeLists.txt`. In the loop keep `last_blocklist` in front of `guarded_send`, and `for (;;)` with its first `if` instead of the `while`.

## Suggested pusher actions
- CHANGELOG.md [Unreleased], in addition to what is there:

  ```markdown
  ### Security
  - **One record can no longer crash the server.** The auth-log parsers and the FIM severity check ran `std::regex` over agent text; a long user name, sudo command or path overflowed the stack. They are plain string scans now.
  - **A client that holds slow connections to the REST port can no longer end the server process** (64 connections at a time, 10 s per request).
  - **`rest_bind` must be an IPv4 address or `localhost`.** Any other value used to bind `0.0.0.0` while the start-up policy called it loopback. It now keeps the REST API down.
  - **The login throttle holds under simultaneous requests**, audit records cannot be forged through the username, response times no longer show whether a username exists, and the RBAC store is private on POSIX.
  - **A severity from a threat feed can no longer put script into the dashboard.**
  - **A local user can no longer crash or blind the agent** with a process name, a very long command line, or a FIFO in a watched directory.
  - **Every new log line reaches the server.** The agent sent the first 32 lines of each read and dropped the rest, so a burst of failed logins could hide the one that succeeded.
  - **File integrity monitoring includes directories with a leading dot**, and connections of IPv6 sockets are reported with addresses and checked for suspicious ports.
  - **The syslog listener checks `crl_path`**, and clients without a certificate can no longer use up `syslog_max_connections`.
  - **Upgrades, `certs crl` and `certs revoke` no longer overwrite the certificates and private keys in use.**
  - **Threat-intel feeds no longer turn malformed ranges into 0.0.0.0/N**, and a large domain list no longer costs hundreds of milliseconds per report.
  - **Telemetry text is read inside its fields, auth events are attributed to the agent that sent them, and report parsers limit their rows.**

  ### Added
  - `certs reissue-client`, and a warning in every installer run when a published certificate has expired or expires within 30 days.
  - `/api/stats` has `db_connected` and `db_rows_lost`.

  ### Changed
  - **Endpoints that read the database answer 503 while it is unavailable**, not an empty list. The dashboard shows the outage in red with the last known data, and asks for the token again when it has expired.
  - **Log delivery from the agent is at least once.** After a lost connection some records can arrive twice.
  - Hunts that cannot work are answered 400. The hunt sources `correlations` and `audit`, which never returned anything, are removed.
  - Settings appended to `db_pass` or `db_name` (`sslmode=...`) are not read any more; the server logs an error for a TLS setting there. Use `PGSSLMODE`.
  - `fim_critical_paths` and `fim_high_paths` are case-insensitive path fragments, not regular expressions.
  - `ir_webhook_url` and `ir_script_dir` are documented as not wired, and the two actions are recorded as failed.
  - `auth_log_max_events_per_cycle` is a limit per message on Linux.
  - A release tag must match VERSION; a suffix such as `-rc1` is allowed and publishes a pre-release.
  - The sample feeds no longer list six things that match ordinary logs, such as the hash of an empty file. Installed copies are not changed.
  - The manual no longer recommends the NSIS installer. The Windows programs run in a console or under a service wrapper.

  ### Fixed
  - **The installed Linux agent starts**, and an installed server loads `config/rules.conf`, `config/feeds/` and `config/sigma/`. New detections can appear after the restart.
  - The installer can upgrade a host while the services run, and `build` fails when a program was not built.
  - **Correlation rules and playbooks match what the detectors emit.** `ioc_then_exfil`, `fim_and_c2`, `dns_tunnel_exfil`, `brute_force_block`, `c2_containment` and `exfil_throttle` could never fire. `multi_device_campaign` needs two devices. `scan_then_exploit` is removed: nothing emits its second stage.
  - **The correlation engine keeps up with floods.** It walked up to 50,000 stored events for every new one.
  - **The traffic classifier no longer reports every healthy agent as a C2 beacon**, nor the first report after a gap as DDoS, and its keywords match whole words.
  - ML anomaly features use byte rates.
  - **A slow, locked or absent PostgreSQL no longer holds up detection for every agent.** Lost rows are counted and logged, a restart costs none, and tables are created when the database comes up after the server.
  - Text that is not valid UTF-8, and values longer than their column, no longer cost the database row.
  - `db_pass` may contain spaces, quotes and backslashes, and no part of it is written to server.log.
  - The agent survives dead links, resets and a server that vanishes during the handshake. Lines written into a dead connection are sent again. A scan longer than the heartbeat timeout no longer ends the session.
  - `fim_max_files` and `fim_max_file_size` no longer make files look deleted. A scan always fits into one message.
  - The syslog listener no longer closes collectors 120 s after they connect, nor for what follows a large message. Rule hits in syslog messages count towards the alert thresholds.
  - `rules.conf` patterns may contain `|`. Feed lines and Sigma rules the server cannot use are skipped with a message, severities are case-insensitive, and a `rules_file` or `feeds_dir` that does not exist is reported.
  - Windows FIM paths get their intended severity.
  - A successful login no longer rewrites `users.db` from the server's start-up copy. `--create-admin` reports a store it cannot write.
  - Hunts with several `where` stages, `stats count by` with many groups, and `\uXXXX` escapes in request bodies.
  - Container ids are no longer reported as base64 in a URL; DNS names in dnsmasq and unbound logs are inspected.
  - The ingest thread pool joins idle workers, and the alert engine no longer keeps events for ever in categories without a threshold.
  - **Chimera ingest runs in bounded memory** and remembers the last 50,000 records of each sensor; an older record it cannot tell from a replay is refused as `replay_window`. A stopped sensor is reported even when its old records keep arriving. The SSH fingerprint notice works on with a full table and behind a dual-stack listener.

  ### Removed
  - `cls_c2_jitter_max` is no longer read.
  ```
- CHANGELOG.md [5.1.2] "Upgrade" says that agents keep their client certificates. That is wrong for certificates from the 5.1.1 installer; point it to "Upgrading to 5.1.2" in the manual.
- version bump: MINOR with the rest of [Unreleased] (Phase 36 is in there already; by the CHANGELOG's rule detections that run for the first time are not PATCH material); release: owner's call; redeploy: no
