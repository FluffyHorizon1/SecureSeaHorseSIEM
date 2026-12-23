# Handoff: fix/correlation-categories
Phase: Unreleased — fixes after v5.1.2   Base: main @ 1587137   Built: 2026-12-03, rebased onto current main, reviewed and re-verified 2026-12-23

## What changed
- correlation: fire rules on the events the detectors emit
- correlation: count distinct events and devices for multi_device_campaign
- ir: match playbooks to the classifier's category names
- ir: give correlation incidents the address of their device
- correlation: feed a FIM report as one event per kind of change
- tests: rename two locals in test_correlation_rules that hid earlier ones
- This file (remove before merge).

## Why
- Five of the eight default correlation rules could never fire. Their
  stages asked for traffic categories the classifier does not emit
  (`brute_force`, `data_exfiltration`, `c2_beacon`, `port_scan`,
  `exploit_attempt`), and server.cpp never passed IoC matches, FIM alerts or
  network-inspector findings to the correlator. A critical IoC hit followed
  by exfiltration on the same host, a FIM change plus C2, or a DNS tunnel
  plus exfiltration raised no correlation incident. Nobody had to do
  anything to trigger this; the detections were simply never joined up.
- `multi_device_campaign` ("Multiple high-severity events across different
  devices") summed matches per stage and never checked the device count.
  Its two stages were identical, so two high-severity events from one host
  made four matches and raised a critical incident, which incident response
  turned into block_ip and quarantine records. Two `sudo` commands by an
  admin on one Linux host were enough.
- The `brute_force_block`, `c2_containment` and `exfil_throttle` playbooks
  matched `brute_force`, `c2_beacon` and `data_exfiltration`, while the
  classifier reports `bruteforce`, `c2_beaconing` and `exfiltration`. They
  never ran.
- Correlation incidents reached `critical_response` with no address, so
  block_ip logged `IP blocked: ` and put an entry with ip `""` in the
  blocklist.
- Found in review of this branch, before it was pushed: the first commit
  passed FIM alerts to the correlator one event per changed file. The
  correlator evaluates every rule over its whole window (up to 50,000
  events) for each event it is given, so seven reports of 8,000 changes
  from three devices spent 87.6 s in the correlator, filled the window and
  pushed an earlier port-scan detection out of it. A report now reaches the
  correlator as one event per kind of change and severity (at most a
  handful); the same seven reports take under 10 ms.

## Invariants touched
- Source and category names — now defined once in
  `server/src/event_names.h` and used by the classifier, the network
  inspector, the auth-log ingest path, server.cpp, the correlation rules and
  the playbooks. The string values the classifier, inspector and auth paths
  emit are unchanged.
- Correlation matching — a stage still matches on exact source, exact
  category and minimum severity. `min_events` now counts distinct events;
  for every default rule except `multi_device_campaign` (whose stages
  overlapped) that is the same number as before. New `min_devices`
  (default 1) is checked before the cooldown is stamped, so a rule that
  does not fire no longer uses up the cooldown.
- FIM in the correlator — one `fim` event per kind of change
  (`fim_added`, `fim_modified`, `fim_deleted`) and severity per report,
  carrying the first such path and the number of further files. Incident
  response, the database and the log still get one record per file, as
  before this branch.
- Default correlation rules — 7 instead of 8: `scan_then_exploit` is
  removed because nothing emits an exploitation-attempt event.
  `multi_device_campaign` needs 4 distinct high-severity events from at
  least 2 devices.
- IR action targets — block_ip and rate_limit act only on one IPv4 or IPv6
  host address that is not loopback or unspecified; quarantine only on a
  device id above 0. A refused action is logged, recorded in
  `/api/ir/actions` with `success: false`, and changes no state. Before,
  every block_ip, quarantine and rate_limit was recorded as a success
  whatever its target.
- IR actions still act on nothing outside the server — unchanged.
  block_ip writes the in-memory list behind `/api/ir/blocklist`, quarantine
  the set behind `/api/ir/quarantined`, rate_limit only the audit trail.
  Nothing in the server reads them back (`is_ip_blocked` and
  `is_device_quarantined` have no callers), no firewall, process or host
  call exists, webhook and script actions are not used by any default
  playbook and only record "queued". There is no dry-run or simulation
  flag; `ir_enabled = true` is the shipped default and is unchanged.
- Config keys — none added, removed or changed.
- REST — same routes and fields. `/api/correlations` can now show
  `ioc_then_exfil`, `fim_and_c2`, `dns_tunnel_exfil` and
  `brute_force_then_login`, and its event lists include `ioc`, `fim` and
  `network_inspector` events. `/api/ir/actions` can now show refusals.
- Byte-identical twins (`session_tracker.h`, `process_monitor.h` and the
  rest) — unchanged; `cmp` against `client/src` is clean.
- Wire protocol: unchanged.

## How I verified
- commands, from the repository root: `cmake -S . -B build -G Ninja
  -DCMAKE_BUILD_TYPE=Release -DSIEM_WERROR=ON && cmake --build build -j2 &&
  ctest --test-dir build --output-on-failure`; clang adds
  `-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++`; ASan+UBSan is the
  linux-sanitizers job (Debug, `-fsanitize=address,undefined`, ctest with
  `halt_on_error=1`). The new tests alone: `ctest --test-dir build -R
  "test_correlation_rules|test_ir_actions" --output-on-failure`.
- gcc Release -Werror: 28/28 ctest, 0 warnings — main baseline: 26/26
- clang Release -Werror: 28/28, 0 warnings
- ASan+UBSan Debug: 28/28, no sanitizer report
- `.github/scripts/e2e_smoke.sh` against this branch's gcc build and a local PostgreSQL 16: `smoke ok`.
- FIM feed, measured with a harness on the routing functions (gcc -O2, idle
  4-core machine): seven reports of 8,000 changes from three devices, one
  event per file: 87.6 s in `CorrelationEngine::ingest`, window at its
  50,000 cap, a detection ingested just before no longer in the window. One
  event per kind and severity: under 10 ms, 15 events in the window, the
  earlier detection still there. `test_correlation_rules` covers the shape:
  a report with 8,001 changes gives five events and `fim_and_c2` still
  fires.
- These three and the smoke run are from the rebased tree (main @ 1587137, v5.1.2). The per-fix checks below were made on 2026-12-03 against main @ 649fab2 and were not repeated after the rebase unless a line says so.
- fuzz_ingest 60 s: not affected — it drives only the wire deserializers
  (`process_monitor.h`, `connection_inventory.h`, `session_tracker.h`,
  `software_inventory.h`, `fim_common.h`, `log_batch.h`), none of which
  changed
- each new test failed on main before its fix:
  - defect 1: the new checks need `rules()`, `window_events()` and the
    routing functions, so the defect was first shown with a scratch
    harness on 649fab2: real classifier categories plus hand-made
    ioc/fim/network_inspector events fired none of brute_force_then_login,
    scan_then_exploit, fim_and_c2, ioc_then_exfil, dns_tunnel_exfil
    (5 failures), and server.cpp had no correlator call in its IoC, FIM and
    network-inspector blocks. `test_correlation_rules` built against the old
    rule strings and the old server.cpp: 10 failed checks (`missing == 0`
    with 6 stages reported as having no producer, 4 rules not firing, 5
    server.cpp feed calls missing).
  - defect 2: the `multi_device_campaign` checks in
    `test_correlation_rules` against the commit-1 engine: 7 failures; two
    sudo lines through the MSG_LOG_BATCH path gave "multi_device_campaign |
    critical | devices=1 events=4 | ... | 1 device(s), 4 events in 300s
    window".
  - defect 3: scratch harness on unchanged incident_response.h: real high
    bruteforce, high/critical c2_beaconing and critical exfiltration
    detections ran general_log and critical_response only;
    brute_force_block, c2_containment, exfil_throttle: not run. Against the
    old playbook names, old action code and old server.cpp, 8 of the new
    checks in `test_correlation_rules` and 19 in `test_ir_actions` fail.
  - defect 4: scratch harness with server.cpp's correlation callback on
    649fab2: "[IR] block_ip | rule=critical_response | dev=7001 | IP
    blocked: " and a blocklist entry with ip "". The new checks without the
    address propagation and with the previous server.cpp: 5 failures.
- Windows: the first CI run of this branch failed in the MSVC job, and
  only there: `test_correlation_rules.cpp` declared `fim` and `c2` in an
  inner block of `main()` that already has locals of those names (C4456,
  an error under /W4 /WX; gcc and clang do not warn without -Wshadow).
  The two are renamed, and `clang++ -Wshadow` over both new tests is
  clean. Every other job of that run passed.
- could not run locally: Windows MSVC build (no Windows host here). Apart from
  the smoke script, which runs one agent for a few reports and raises no
  detection, the checks above are unit and in-process tests.

## Not done / watch out
- C2 false positive (not in this branch): the
  classifier flags a healthy agent's own 2 s report cadence as
  `c2_beaconing`/`c2_periodic_beacon` (high) — 271 of 300 reports in a
  simulated ten-minute run on this branch. With this branch alone, after an
  upgrade:
  - `c2_containment` runs for every connected agent, at most once per
    agent per 10 minutes: log, block_ip on the agent's reported address for
    2 h, quarantine of the device.
  - `fim_and_c2` turns any medium-or-higher FIM change on such an agent
    into a critical correlation incident (at most one per device per
    5 minutes); `critical_response` then records block_ip on the device
    address for 1 h and quarantine.
  - `multi_device_campaign` already fired on this false positive before
    the branch, with a single agent; it now needs two or more agents online
    and then still raises a critical incident about every 5 minutes.
    `critical_response` acts on it at most every 10 minutes: block_ip is
    refused (no single address) and the lowest device id is quarantined.
  These are records only (see Invariants), but the dashboard's Blocked IPs
  card, `/api/ir/blocklist` and `/api/ir/quarantined` will list the fleet.
  Merge `fix/traffic-classifier-false-positives` first or together, and
  tell anyone who scripts against those endpoints.
- Everything that runs after an upgrade and did not run before:
  - `brute_force_block` (classifier `bruteforce`, high+): log, block_ip on
    the device address for 30 min. Classifier incidents carry no attacker
    address, so this records the monitored host's own address, not the
    source of the attempts. With the current agent the classifier's
    brute-force detection does not fire (see below), so this playbook is not
    expected to run in practice.
  - `c2_containment` (classifier `c2_beaconing`, high+): log, block_ip for
    2 h, quarantine.
  - `exfil_throttle` (classifier `exfiltration`, high+): log, rate_limit
    record on the device address.
  - `critical_response` for the newly reachable critical correlation rules
    (`ioc_then_exfil`, `fim_and_c2`, `dns_tunnel_exfil`,
    `brute_force_then_login`): log, block_ip on the device address when one
    device is involved, quarantine.
  - refusals: block_ip on a domain, hash, URL, email or CIDR IoC value, on
    `unknown`, on the agent's `127.0.0.1` fallback address, or with no
    address is now refused and logged instead of being recorded.
- Patching several hosts at once now raises `multi_device_campaign`
  (critical). FIM changes had never reached the correlator; the rule fires
  on 4 events of high severity or above from at least 2 devices within
  5 minutes, and the monitor rates `/usr/sbin/`, `/boot/` and
  `/etc/cron.d/` critical and `/etc/systemd/`, `/opt/` and `/var/www/`
  high. Checked with the routing functions: an upgrade that touches
  `/usr/sbin` and `/etc/systemd` on 2 hosts inside the window fires it, and
  so does a change under `/etc/systemd` alone on 4 hosts; on one host
  neither does. `critical_response` then records a quarantine of the
  lowest device id (block_ip is refused, there is no single address). The
  rule has no notion of a maintenance window. Whether FIM should count
  towards it is a decision about the rule and was not made here.
- The correlator still evaluates every rule over the whole window, under
  its lock, for each event from any source. FIM no longer drives that, but
  a session report can carry 500 auth events and a process report 5,000
  processes, and each flagged one is an event. Not changed here.
- `brute_force_then_login` is wired to the classifier's `bruteforce`
  detection, which needs 5 auth failures in one report. The agent's preview
  is one line, so with the current agent the rule still does not fire;
  `auth_brute_force` covers forwarded auth logs. DETECTIONS.md says so.
- `scan_then_exploit` is gone. USER_MANUAL §7.2 still lists "Exploit
  Attempt" and "Cryptomining" as classifier detections, which the
  classifier does not have (unchanged here).
- The address a single-device correlation incident carries comes from its
  newest contributing event. Producers fill that field differently:
  classifier, IoC and network-inspector events carry the agent-reported
  address; FIM, process, session and auth-log events carry the TCP peer
  address, which is the NAT gateway for agents behind NAT.
- Refusals are logged through the IR engine's existing failure level, which
  AsyncLogger prints as `[DEBUG]`, the same as a webhook with no URL.
- `fix/ingest-robustness` replaces every `current.machine_ip` in `process_report()` with a bounded copy and adds a
  check to `test_telemetry_text` that fails if server.cpp reads the raw field again. This branch adds two calls
  there that pass `current.machine_ip` (`incident_from_ioc`, `corr_event_from_ioc`). Whichever branch merges
  second has to pass the bounded copy (`machine_ip`) in those two calls.
- Merge conflicts with `fix/traffic-classifier-false-positives` are likely
  in `traffic_classifier.h` (this branch replaces the category argument of
  every `make_threat()` call with a `seahorse::category` constant) and in
  the classifier block of `process_report` in server.cpp. Resolve by
  keeping that branch's logic and these constants.
- `tests/test_correlation_rules.cpp` reads server.cpp to check that the
  routing functions are called, the same pattern as `test_wire_auth`.
- Not touched: correlation windows still compare agent timestamps with the
  server clock.

## Suggested pusher actions
- CHANGELOG.md [Unreleased]:
  - Fixed: Correlation rules match the categories the detectors emit, and
    IoC matches, FIM alerts and network-inspector findings now reach the
    correlator, so `ioc_then_exfil`, `fim_and_c2` and `dns_tunnel_exfil` can
    fire. A FIM report reaches it as one event per kind of change and
    severity, not one per file. `scan_then_exploit` is removed: no detector emits an
    exploitation-attempt event.
  - Fixed: `multi_device_campaign` counts each event once and needs at least
    two devices; two high-severity events on one host no longer raise a
    critical incident.
  - Fixed: The `brute_force_block`, `c2_containment` and `exfil_throttle`
    playbooks match the classifier's `bruteforce`, `c2_beaconing` and
    `exfiltration` detections and now run.
  - Security: Incident response refuses block_ip and rate_limit on an empty,
    non-IP, loopback or unspecified target, and quarantine without a device
    id; the refusal is logged and audited. A correlation incident on one
    device carries that device's address.
- version bump: no separate bump from this branch. It is not PATCH material
  under CHANGELOG.md's rule (PATCH is defensive-only): detections and
  playbooks that never ran now run and a correlation rule is removed. Ship
  it with the rest of [Unreleased] in the next MINOR; nothing breaks the
  wire protocol, schema or REST contract, so no MAJOR. release: no;
  redeploy: no
