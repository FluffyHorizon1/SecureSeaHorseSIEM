# Handoff: integration/fixes-and-db-queue
Phase: Unreleased — fixes after v5.1.2, and a queue for the database   Base: main @ 9a5f94a (with Phase 36 and #67)   Built: 2026-12-24

This replaces `integration/fix-branches-combined-2`: the same eleven areas, on today's main, plus seven commits. Use this one. The other one fails the secret scan on main after "Rebase and merge": the scan takes a line of its handoff note for a key, and the baseline entry from #63 names a commit that gets a new id then. It also replaces `integration/fix-branches-combined` and the six `fix/...` branches from 23 December.

It is an integration branch and mixes areas. To review one of them, read its commit. The queue (17) is the largest and the newest. It was attacked from four sides before it was finished (faults of real PostgreSQL servers, hostile senders and races, operation and upgrade, and the tests themselves by 353 deliberate errors), and what that found is repaired.

## What changed
One commit per area, in the order they have to go in. Each builds and passes its tests on its own.

First round, as on the older branches, moved to today's main:
1. `ingest: fix two remote crashes in auth-log and FIM parsing`
2. `rest/rbac: close the REST bind, login throttle and user-store holes`
3. `ingest: five robustness fixes on the agent ingest path`
4. `classifier: stop three sources of false detections` — the fourth is fixed in main by #67
5. `rules/threat-intel: load what was written, report what was rejected`
6. `correlation/ir: make the default rules and playbooks reachable` — adapted to Phase 36, see below

New:

7. `correlation/chimera: survive floods and run in bounded memory`
8. `installer/docs/release: make an installed SIEM start, load and upgrade`
9. `syslog/rules: keep collectors connected, say when a rule cannot work`
10. `db/rest/dashboard: keep rows with odd text, show an outage as one`
11. `agent: survive hostile input and dead links, deliver every log line`

New since `integration/fix-branches-combined-2`:

12. `ingest: read Windows logon events as Windows writes them` — the same fix as #66
13. `classifier: C2 signatures know the names the tools have` — on top of #67
14. `ir: a rate limit is recorded as not implemented` — a part of #65
15. `correlation: a failed login does not complete a brute force`
16. `ml: one thread trains the model`
17. `db: keep rows in memory while the database cannot take them` — the queue, see "The queue" below
18. `server: a stop does not wait for agents that say nothing`

Between 11 and 12 is one commit that makes the tests build and pass on Windows. This file is the last commit. main still has the Phase 36 HANDOFF.md, which this one overwrites. Remove the file before the merge.

## Why
The commit messages say what was wrong in each area. The ones that hit every installation:
- An agent installed on Linux as the manual says never started, and an installed server ignored its rules, feeds and Sigma rules (8).
- One log record, FIM path, slow REST connection or process name from outside could end the server or the agent (1, 10, 11).
- Of every read of the logs an agent sent the first 32 lines and dropped the rest (11).
- A database row was lost for one odd byte, and the dashboard showed an outage as "nothing found" (10).
- Three playbooks and five correlation rules could never run (6).
- Every row that PostgreSQL could not take at once was lost, and a PostgreSQL that stopped answering held up every agent (17).

## The queue
Decided, and what for:
- **One writer thread owns the insert connection.** `insert_*()` cleans the values, puts the row in memory (`db_queue.h`) and returns. `db_link.h` is the only code that talks to libpq; it sends a statement and waits for the answer in steps of 100 ms, so that a stop request is seen. Nothing calls `PQexec()` any more, and `tests/fake_libpq.h` does not have it, so such a call would not link.
- **`db_queue_mb` (64) is the limit**, counted as what a row really takes. When it is used up, the agent that takes up the most gives up its oldest row: from its telemetry, which counts four times, its events, which count twice, or its detections. So one that floods the server pushes out its own rows and nobody else's, and after a long outage every agent has the same share left. All syslog senders are one agent here.
- **A row is stored when PostgreSQL is ready for the next statement**, not when it says `INSERT 0 64`: it says that before it commits. A server that is stopped at once, or restarts because one of its processes was killed, sends it and stores nothing.
- **An agent that sends faster than the database stores waits for its own rows** once it holds more than a quarter of a queue that is more than half full, for up to 5 s per row, and only while rows are being stored. That is how a report with 100,000 file changes costs no row while the database is well.
- **An INSERT that is not answered is waited for without limit.** A new connection would wait in the same place (stopped process, missing synchronous standby), leave one more session on the server each time, and store the rows once more when the server goes on. After 15 s `db_connected` is false.
- **Rows go in batches of up to 64.** One row for each commit is limited by the disk: 555 rows a second with 1 ms per commit. When a batch is refused for a reason that can be a single row, its rows are sent one by one, and after a time limit the next batches of that table are smaller.
- **What becomes of a row** is in `verdict()` and `store()` in `db_layer.h`. A lock or a full disk: the table waits, 2 s at first and up to 30 s, and the others go on. A value, a constraint or a trigger that says no: the row is given up. Anything else, such as a missing table or right, a policy, a time limit, can be the table or the row, so a row of another device is tried. If the table does not take that one either, it waits. If it does, and that happens three times, it was the row. A row that ends the connection twice without a word from PostgreSQL is given up too.
- **`received_at` is when the server took the row**, on the clock of the database, and grows strictly within a table, except for a row that was tried out of its turn. It used to be the time of the INSERT, which was the same thing.

## Together with Phase 36
- Phase 36 decides on targets. The address check of the older branch is gone; `ir_guardrails.h` does that better. A block still acts only on the remote address of a detection.
- `brute_force_block`, `c2_containment` and `exfil_throttle` match what the classifier emits now, which the Phase 36 handoff lists as open. The classifier names no remote address, so the block in the first two is refused; the quarantine acts on the reporting device.
- Webhook, script and rate limit actions are recorded as failed ("not implemented"). They used to be recorded as done.
- With `ir_dry_run = true`, the default, all of this only shows up in the audit trail.

## Invariants touched
- Wire protocol and database schema: no message and no column changes. One new index, `telemetry(received_at)`. The agent now reads the sequence number a PONG already carried; a connection's protocol can be `udp6`, a FIM entry can have an empty hash.
- REST, changed on purpose: endpoints that read the database answer 503 while it is unavailable (before: 200 with an empty list). Hunts that cannot work are answered 400; the hunt sources `correlations` and `audit`, which never returned anything, are gone. `/api/stats` gains `db_connected`, `db_rows_lost`, `db_rows_queued`, `db_queue_used_pct` and `db_queue_oldest_s`. `POST /api/alerts/disposition` answers 503 while the database is down; 404 means that there is no such alert.
- Configuration: `db_queue_mb` is new.
- Log delivery from the agent is at least once instead of at most once.
- Detection does not wait for the database. A row is stored, waiting, or counted as lost; there is no fourth case.
- Every syslog message comes from a peer with a verified certificate, and that is checked against `crl_path` now.
- A published certificate or key is only replaced by an explicit command.
- Correlation results of the faster engine are identical to those of the previous one in 12,000 random streams.
- The eight headers that exist in `server/src` and `client/src` are byte-identical.

## How I verified
All of this on the last code commit, on Linux, except where it says otherwise.
- ctest: 60 of 60 test programs with GCC 13 (Release, `-Werror`), with Clang 18 (the same) and with ASan and UBSan, no warning. main @ 9a5f94a: 28 of 28.
- Each commit on its own, GCC with `-Werror`: builds without a warning, and all tests of that commit pass.
- ThreadSanitizer on the tests of the queue, the connection, the sockets, the thread pool and the ML model: no report.
- The fuzz target as CI runs it: 565,505 runs in 61 s, nothing found.
- The smoke test of CI against PostgreSQL 16. It does more now: it upgrades an old telemetry table, looks at the values that are stored, sets labels, takes the database away for some seconds while the agent goes on, and measures the stop.
- Windows: cross-compiled with MinGW-w64 without a warning, and 55 of 55 test programs pass under Wine. That found one fault: `shutdown()` does not wake a waiting `recv()` there. **Not with MSVC and not on a real Windows machine**, so the Windows job of CI is the one to watch.
- Real PostgreSQL 16 servers, 1,256 rows in 25 s with ten seconds of trouble in the middle:

  | | main | this branch |
  |---|---|---|
  | restarted | 516 rows lost | none |
  | started late | 515 rows lost | none |
  | one table locked | 552 rows lost, callers held up 2 s | none, longest call 4 ms |
  | does not answer | none lost, callers held up 10 s | none, longest call 3 ms |

- PostgreSQL killed in the middle of storing, 41 times in three rounds of 75,001 rows: every row is there, 36, 65 and 73 of them twice.
- 353 small faults put into the queue one at a time. The first version of the tests missed 104 that matter. Now 101 of those are noticed, 12 of them by the smoke test. Two cannot be made any more, and the last one, a `db_connected` that ignores an INSERT that hangs, was tried by hand on a frozen server.
- Not tried: PostgreSQL in another version than 16, a real network in between, a deploy.

## Not done / watch out

What an operator will notice after the upgrade:
- Rules, feeds and Sigma rules of an installed server take effect for the first time. So do three playbooks and five correlation rules. Expect new alerts.
- More log records arrive from the agents, after an outage in one burst, and some twice after a lost connection. Failed logins then count twice towards brute-force rules.
- Scripts that read the API have to handle 503. The dashboard turns red when the database is away.
- The first start builds the new index. On a large telemetry table that takes a while; agents are accepted meanwhile and their rows wait in memory. The server uses two database connections.
- Rows that wait are in memory only. A restart of the server during an outage loses them; the log says how many.
- With `db_enabled = true` and no PostgreSQL, which is what a fresh host has, the 64 MB fill up. Set `db_enabled = false` there.
- `db_rows_lost` stays at 0 at the beginning of an outage. The field to monitor is `db_queue_oldest_s`: it shows an outage, a slow database and a single table that cannot be written to.
- After an outage that filled the queue the process keeps that memory until it is restarted.
- When PostgreSQL crashes or its connection breaks at the moment of a commit, up to 64 rows can be stored twice. They used to be lost.
- A pooler between the server and PostgreSQL has to be in session mode.
- A job that copies new rows out of the database by `received_at` misses the ones that waited. It should go by `id`.
- `sslmode` appended to `db_pass` or `db_name` is not read any more; the server logs an error when it sees that. Use `PGSSLMODE` in the environment of the service.
- Files in directories with a leading dot, and files above `fim_max_file_size`, appear once as added if the server keeps running while agents are upgraded.
- Patching two or more hosts within five minutes can raise `multi_device_campaign`.
- With the syslog listener on: alerts for collectors, and an expired CRL refuses all of them, as it already refuses agents. With Sigma on: an installed `linux_persistence_cron.yml` from before is skipped until its asterisks are escaped.
- The agent's log and positions move from `/` to `/opt/seahorse/client` on hosts where someone had worked around the missing working directory.
- Coming from 5.1.1 or older: read "Upgrading to 5.1.2" in the manual (section 3) first. Without it a fleet that works today is cut off.

Decisions left open:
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
- An agent with many connections that sends file reports of 100,000 changes on each can take the server process to 1.6 GB: a report becomes a list of alerts before the first row is stored. There is no limit on connections per agent.
- 64 slow connections can make the REST API unavailable for as long as somebody keeps them up; the agents are not affected.
- The Windows branches of the agent, of the syslog listener and of the REST server have never run on a real Windows host.

Open pull requests. Each was merged into this branch for a try, built with GCC and `-Werror`, and tested:
- #59 and #62: no conflict. 60 of 60 pass.
- #60 (61 of 61 pass) and #64: both sides stay. In `client/src/client.cpp` that is the includes and the start of the session loop: `last_blocklist` goes in front of `guarded_send`, and `for (;;)` with its first `if` stays instead of the `while`. In `tests/CMakeLists.txt` it is the test list and one longer block; **put an `endif()` where its `=======` line was**, or CMake stops. #64 also has one place in the manual, where this branch's side stays, **and it needs a change in the code**: its rules are made from the entries of `IoCStore`, and commit 5 no longer loads the ones the matcher cannot use, IPv6 above all. `for_each_network()` has to hand those over as well, and an entry with an unknown severity, which is loaded as high now, must not become a rule. With that 63 of 63 pass; without it `test_feed_rules` fails. The owner has it as a patch.
- #65 (61 of 61 pass): keep this branch's side in all three files, and add two lines of theirs: `r.per_indicator=true;` in `brute_force_block`, and `static seahorse::BruteForceTracker brute_force_tracker;` in `server.cpp`. What is left of it is the count of failed logins by source address, which gives the brute-force block an address.
- #66: close it. (12) has all of it, and on top of this branch it does not compile, because both add the same test.
- #59, #60 and #64 build on each other, in that order, and all three change HANDOFF.md.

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
  - **Rows wait in memory while PostgreSQL cannot take them** (`db_queue_mb`, 64) and are stored when it can again, in batches and with the time they were received. When the memory is used up, the agent that takes up the most gives up its oldest rows, telemetry first.
  - `/api/stats` has `db_connected`, `db_rows_lost`, `db_rows_queued`, `db_queue_used_pct` and `db_queue_oldest_s`, and the dashboard shows when the database is behind.

  ### Changed
  - **Endpoints that read the database answer 503 while it is unavailable**, not an empty list. The dashboard shows the outage in red with the last known data, and asks for the token again when it has expired.
  - **Log delivery from the agent is at least once.** After a lost connection some records can arrive twice.
  - Hunts that cannot work are answered 400. The hunt sources `correlations` and `audit`, which never returned anything, are removed.
  - Settings appended to `db_pass` or `db_name` (`sslmode=...`) are not read any more; the server logs an error for a TLS setting there. Use `PGSSLMODE`.
  - `fim_critical_paths` and `fim_high_paths` are case-insensitive path fragments, not regular expressions.
  - `ir_webhook_url` and `ir_script_dir` are documented as not wired. Webhook, script and rate limit actions are recorded as failed: nothing implements them.
  - `received_at` is the time the server received a row, also when the row is stored later. Copy new rows out of the database by `id`.
  - Labelling an alert answers 503, not 404, while the database is down.
  - `auth_log_max_events_per_cycle` is a limit per message on Linux.
  - A release tag must match VERSION; a suffix such as `-rc1` is allowed and publishes a pre-release.
  - The sample feeds no longer list six things that match ordinary logs, such as the hash of an empty file. Installed copies are not changed.
  - The manual no longer recommends the NSIS installer. The Windows programs run in a console or under a service wrapper.

  ### Fixed
  - **The installed Linux agent starts**, and an installed server loads `config/rules.conf`, `config/feeds/` and `config/sigma/`. New detections can appear after the restart.
  - The installer can upgrade a host while the services run, and `build` fails when a program was not built.
  - **Correlation rules and playbooks match what the detectors emit.** `ioc_then_exfil`, `fim_and_c2`, `dns_tunnel_exfil`, `brute_force_block`, `c2_containment` and `exfil_throttle` could never fire. `multi_device_campaign` needs two devices. `scan_then_exploit` is removed: nothing emits its second stage.
  - **The correlation engine keeps up with floods.** It walked up to 50,000 stored events for every new one.
  - **The traffic classifier no longer reports the first report after a gap or a reboot as DDoS or exfiltration**, and its scan and flood keywords match whole words. The C2 signatures also find `dns2tcpc`, `dns2tcpd`, `iodined`, `shell_reverse_tcp`, `reverse_http` and a reverse PowerShell.
  - `brute_force_then_login` needs a successful login on the attacked host.
  - ML anomaly features use byte rates, and one thread trains the model.
  - **A slow, locked, absent or hanging PostgreSQL no longer holds up detection, and a restart, a locked table or a late start costs no row.** What is lost is counted and logged. Tables are created when the database comes up after the server, agents are accepted while an index is built, and the start no longer waits for a running `pg_dump`.
  - An API query on a PostgreSQL that hangs is given up after 35 seconds at most, and `/api/stats` answers all the same. Both used to block.
  - The server stops within seconds. It used to sleep for up to 30 seconds first, and to wait up to two minutes for an agent that had gone without a word.
  - Text that is not valid UTF-8, and values longer than their column, no longer cost the database row.
  - `db_pass` may contain spaces, quotes and backslashes, and no part of it is written to server.log.
  - The agent survives dead links, resets and a server that vanishes during the handshake. Lines written into a dead connection are sent again. A scan longer than the heartbeat timeout no longer ends the session.
  - `fim_max_files` and `fim_max_file_size` no longer make files look deleted. A scan always fits into one message.
  - The syslog listener no longer closes collectors 120 s after they connect, nor for what follows a large message. Rule hits in syslog messages count towards the alert thresholds.
  - `rules.conf` patterns may contain `|`. Feed lines and Sigma rules the server cannot use are skipped with a message, severities are case-insensitive, and a `rules_file` or `feeds_dir` that does not exist is reported.
  - Windows FIM paths get their intended severity, and logon events from Windows keep their user name and address.
  - A successful login no longer rewrites `users.db` from the server's start-up copy. `--create-admin` reports a store it cannot write.
  - Hunts with several `where` stages, `stats count by` with many groups, and `\uXXXX` escapes in request bodies.
  - Container ids are no longer reported as base64 in a URL; DNS names in dnsmasq and unbound logs are inspected.
  - The ingest thread pool joins idle workers, and the alert engine no longer keeps events for ever in categories without a threshold.
  - **Chimera ingest runs in bounded memory** and remembers the last 50,000 records of each sensor; an older record it cannot tell from a replay is refused as `replay_window`. A stopped sensor is reported even when its old records keep arriving. The SSH fingerprint notice works on with a full table and behind a dual-stack listener.

  ```
- CHANGELOG.md [5.1.2] "Upgrade" says that agents keep their client certificates. That is wrong for certificates from the 5.1.1 installer; point it to "Upgrading to 5.1.2" in the manual.
- version bump: MINOR with the rest of [Unreleased] (Phase 36 is in there already; by the CHANGELOG's rule detections that run for the first time are not PATCH material); release: owner's call; redeploy: no
