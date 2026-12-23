# Handoff: fix/traffic-classifier-false-positives
Phase: Unreleased — fixes after v5.1.2   Base: main @ 1587137   Built: 2026-12-03, rebased onto current main, reviewed and re-verified 2026-12-23

## What changed
- classifier: removed the report-interval C2 check; C2 detection in the classifier is log signatures only, `cls_c2_jitter_max` is no longer read (server.conf, DETECTIONS.md, PHASE4 tuning guide and USER_MANUAL table updated).
- baseline: a report whose counters went backwards, or that arrives more than 2x the device's usual report interval after the previous one, only re-seeds the counters; the volume and ratio baselines are not fed and the classifier skips those checks for it (`DeviceBaseline::net_comparable`).
- classifier: `RST`, `nmap|masscan|zmap`, `fingerprint` and `syncookies` match only as whole tokens; `RST`, `fingerprint` and `syncookies` case-sensitively.
- ml: the isolation forest gets bytes per second over the report interval (`counter_rate_per_s()` in `ml_anomaly.h`) instead of the cumulative interface counters.
- This file (remove before merge). The message of the commit that added it speaks of five fixes and a z-score fix; that fix was taken out before the branch was pushed, so there are four. See the first item under "Not done / watch out".

## Why
- **Every healthy agent was a "C2 beacon".** `detect_c2_beaconing()` took the coefficient of variation of the time between one agent's telemetry reports. That interval is the agent's own fixed `sleep_for(2000 ms)`, so after the 20-report warm-up nearly every report of every healthy agent raised `c2_beaconing/c2_periodic_beacon` (high), which was stored, sent to incident response and fed to the correlator. Nothing an attacker does is needed; installing the agent is enough. The tuning advice (raise `cls_c2_jitter_max`) made it worse.
- **The first report after a gap or a reboot raised critical alerts.** Byte deltas are per report. After a reconnect or an outage the first report carries the whole gap's traffic and was scored against 2 s deltas: `ddos_volumetric` (critical, which triggers the critical IR playbook) and `exfil_volume_anomaly`. After a reboot the counters go backwards; the code fed 0 deltas and an in/out ratio of 0.0 and raised `exfil_large_transfer`.
- **Benign log words raised port-scan and SYN-flood detections.** Patterns were case-insensitive and unanchored: `RST` in "first"/"burst", `nmap` in "munmap" (glibc's `munmap_chunk(): invalid pointer`), `fingerprint` in fprintd's "Starting Fingerprint Authentication Daemon" and GDM's `gdm-fingerprint`, `syncookies` in the `net.ipv4.tcp_syncookies` sysctl (`ddos_syn_flood`, critical).
- **The ML forest scored uptime, not traffic.** `server.cpp` fed `current.net_bytes_in/out` (bytes since boot) as `net_in_rate`/`net_out_rate`. A 100 MB burst barely moved the feature and the T1041 tag depended on since-boot totals.

## Invariants touched
- Wire protocol — unchanged; all changes are server-side analysis. The agent is untouched.
- Database schema and REST contract — unchanged. `threat_detections` no longer gets `c2_periodic_beacon` rows; ML evidence now reads `net_in=...B/s`.
- Config — `cls_c2_jitter_max` removed from the shipped server.conf and no longer read. `AppConfig` ignores unknown keys silently, so a deployed file that still sets it keeps working. `check_conf_keys` still reports 41 unread keys, the same as on main; no new key.
- Normal reports — fed to the baselines exactly as before (`test_baseline` compares the tracker against a plain EWMA of the same deltas, bit for bit). CPU, RAM and event-rate baselines are fed on every report as before.
- Signature detections — the C2 signature checks and the attack lines in the tests still match.
- server.cpp — two local hunks: one line removed in the classifier set-up (`cls_c2_jitter_max`), and the ML feature block (interval computed first, then two rate lines).
- Byte-identical twins — none touched. fuzz_ingest inputs — none touched.
- Portability — no new platform code; new includes `<iomanip>`, `<algorithm>`, `<chrono>` are standard; casts are explicit. Test traffic uses fixed patterns, not `std::*_distribution`, where the result matters, because those distributions differ between standard libraries.

## How I verified
- gcc Release -Werror: 29/29 ctest, 0 warnings — main baseline: 26/26
- clang Release -Werror: 29/29, 0 warnings
- ASan+UBSan Debug: 29/29, no sanitizer report
- `.github/scripts/e2e_smoke.sh` against this branch's gcc build and a local PostgreSQL 16: `smoke ok`.
- These three and the smoke run are from the rebased tree (main @ 1587137, v5.1.2). The per-fix checks below were made on 2026-12-03 against main @ 649fab2 and were not repeated after the rebase unless a line says so.
- fuzz_ingest 60 s: not affected (it reaches process_monitor, connection_inventory, session_tracker, software_inventory, fim_common and log_batch; none changed), not run
- each new test failed on main before its fix (built against main's headers; `traffic_classifier.h` needs `-include iomanip` there):
  - `test_traffic_classifier`, built against main @ 1587137: 11 failed checks — 271 of 300 agent reports flagged as `c2_beaconing`; 10 s and 300 s gaps raised `ddos_volumetric` (critical, z=4.35) and `exfil_volume_anomaly`; a counter restart raised `exfil_large_transfer` (ratio_z=-3.98); the benign lines matched the scan and flood keywords.
  - `test_baseline`, built against main @ 1587137: 9 failed checks — restart and gap fed the volume and ratio EWMAs (in mean 177528 -> 1368651 after a 300 s gap), and the usual interval went 2001 -> 16901 ms.
  - `test_ml_features`: needs the new helper, so it does not build on main; its server.cpp check, pointed at main's server.cpp, fails twice (both rate fields assigned from counters). A harness replaying main's feature code for eight hosts with the same traffic: a 100 MB burst scored 0.603 (steady mean 0.635), a steady host with two years of uptime 0.735; with rates the burst scored 0.707 (tagged T1041) and the long-uptime and rebooted hosts 0.521.
  - On 2026-12-03 each fix's tests also failed on the commit just before it (C2 1, gaps 4+9, keywords 6, ML source check 2 failed checks), and one guard was checked against a wrong fix: without the interval clamp a 10 s gap right after a 300 s one raises `ddos_volumetric`.
- could not run: Windows MSVC build (no Windows host here). Apart from the smoke script, which runs one agent for a few reports, the evidence is unit-level and harness-level.

## Not done / watch out
- **Open, needs a decision: the z-score is taken after the sample is folded into the baseline.** `EwmaMetric::z_score()` scores a sample against a mean and variance that already include it, which bounds |z| at sqrt((1-alpha)/alpha). At the shipped `cls_baseline_alpha = 0.05` every z threshold is therefore stricter than it reads: 3.0 fires at 4.24 standard deviations of the baseline before the sample, 2.5 at 3.13, 2.0 at 2.31 (threshold T fires at T / sqrt(1 - alpha(1 + T^2))). At alpha 0.1, the "fast" value server.conf documents, a threshold of 3.0 can never fire. A fix that scores the sample before folding it in was built and then taken out of this branch: it is correct, but with no other change it makes the shipped thresholds mean what they say, and on simulated steady traffic with no attack (100 devices x 1800 reports, alpha 0.05) `ddos_volumetric` went from 0.011 % to 0.29 % of reports with 10 % normal noise and from 0.74 % to 2.1 % with bursty lognormal noise, several false critical alerts per device-hour. The two ways out are to leave the statistic and document the real sensitivity (and that alpha must stay below 1/(1+T^2)), or to score before folding and raise the shipped thresholds to about 4.25 / 3.15 / 2.3 so the default configuration alerts on the same deviations as today. Either is a product decision about alert sensitivity, so neither was made here.
- Traffic that moves during a reporting gap is not scored by the volume and ratio checks at all, neither by z-score nor by the absolute caps: the report that closes the gap only re-seeds the counters. That removes the false critical alerts after every reconnect; the cost is that a transfer made while the agent was not reporting is seen only by the other detectors.
- Merge order: `fix/correlation-categories` makes the `c2_containment` playbook match the classifier's `c2_beaconing` category. Until this branch has removed the report-interval check, that playbook would run for every connected agent, so this branch goes in first.
- Volume deltas are still per report. A cycle that runs long but under 2x the usual interval (the agent runs its FIM and software scans inside the report loop) is still scored with a proportionally larger delta. Bytes per second, as the ML features now use, is the real fix, but it changes what `cls_ddos_inbound_abs_bytes` / `cls_exfil_outbound_abs_bytes` ("per interval") mean.
- A lasting change of agent cadence: the interval baseline adapts by about 5 % per report, volume scoring is skipped meanwhile, and the per-report volume baselines then see larger deltas until they adapt.
- Only counters going backwards are treated as a restart. An interface that comes up with a large counter (the agent sums all up interfaces) makes the sum jump forward and is scored.
- Remaining keyword noise, not changed here: lower-case "fingerprint" in other benign tools, `tcp.*backlog` matching the `tcp_max_syn_backlog` sysctl, and "too many open" matching "Too many open files" (`ddos_application_layer`).
- The ML beaconing scorer (`BeaconingScorer`) also scores the time between agent reports, i.e. the agent's own cadence. It is gated by lag-1 autocorrelation >= 0.35, and on the same replayed agent cadence as the classifier test it raised nothing (0 of 300 reports). Not changed here.
- After a counter reset the ML features for that one report are 0 B/s.
- Operators will notice: no more `c2_periodic_beacon`; no DDoS/exfiltration alert on the first report after a reconnect or reboot; fewer port-scan and SYN-flood keyword hits.

## Suggested pusher actions
- CHANGELOG.md [Unreleased]:
  - `### Fixed`
    - **The traffic classifier no longer reports every healthy agent as a C2 beacon.** Its report-interval check scored the agent's own 2 s report cadence; it is removed and C2 detection in the classifier is log signatures only.
    - **No DDoS or exfiltration alert for the first report after a reporting gap or a counter reset.** A report whose counters went backwards, or that arrives more than twice the device's usual report interval after the previous one, re-seeds the counters and is not scored by the volume and ratio checks.
    - **Classifier keywords match whole tokens.** RST, nmap/masscan/zmap, fingerprint and syncookies no longer match inside "first", "munmap", fprintd's "Fingerprint", `gdm-fingerprint` or the `tcp_syncookies` sysctl.
    - **ML anomaly features use byte rates.** The isolation forest received the cumulative interface counters as `net_in_rate` / `net_out_rate`; it now gets bytes per second over the report interval, and the T1041 rule's 1e6 means 1 MB/s.
  - `### Removed`
    - `cls_c2_jitter_max` (server.conf) is no longer read.
- version bump: no separate bump. These are fixes with no wire, schema or REST contract change and no new feature, so by CHANGELOG.md's rule they would only justify a PATCH, and they ride in [Unreleased] with the pending v5.2 work; release: no; redeploy: no
