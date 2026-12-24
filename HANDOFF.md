# Handoff: phase-36/ir-guardrails
Phase: 36 — Incident response guardrails   Base: main @ 1587137   Built: 2026-12-23

## What changed
- `server/src/ir_guardrails.h` (new): decides whether a block or quarantine may take effect. Allowlist, protected devices, built-in protected ranges, cap per window, maximum block lifetime, dry run.
- `server/src/incident_response.h`: every action except log and webhook goes through that gate and a kill switch. Audit rows carry `outcome`. Expired blocks leave the list. Analyst release.
- `server/src/server.cpp`: seven `ir_*` keys; `GET /api/ir/guardrails`, `POST /api/ir/release`, `POST /api/ir/kill-switch`.
- Conf, user manual, threat model, changelog, `tests/test_ir_guardrails.cpp`.

## Why
Step 1 of the IPS build plan (design doc "Defensive AI IPS: architecture and threat model"). Blocks are only records today. The next step enforces them on endpoints, so the limits have to exist first.

## Behaviour changes to know about
- `ir_dry_run` defaults to true, also when the key is missing. After an upgrade `/api/ir/blocklist` and `/api/ir/quarantined` stay empty until an operator sets `ir_allowlist` and turns dry run off.
- An incident with no indicator used to block `machine_ip`, which is the victim. It is now refused.

## Invariants touched
- Zero trust / fail safe: input that cannot be parsed leads to "do not act". An unreadable kill switch path counts as engaged.
- Wire protocol: unchanged. Database schema: unchanged. No new dependency.

## How I verified
Windows 11, MSYS2 UCRT64 g++, Release, SIEM_WERROR=ON plus `-Wno-unknown-pragmas -Wno-unused-function` (main does not build under -Werror on MinGW without them).
- ctest: 26/26 on this branch; main baseline 25/25. `test_syslog_listener` needed the second flag and was built and run on its own, in both trees.
- `test_ir_guardrails` also built with MSVC /W4 /WX and passed.
- New routes exercised on a running server (loopback, database off) with viewer, analyst and admin tokens, and across a restart.
- Not run here: Linux build, Clang, sanitizers, fuzzing, coverage, e2e smoke, `test_pki`, full MSVC build. CI covers these.

## Not done / watch out
- No enforcement. Nothing touches a firewall.
- The signed blocklist export from step 1 is left for the enforcer branch, which defines the format it needs.
- Playbook categories do not match the traffic classifier: playbooks expect `brute_force`, `c2_beacon`, `data_exfiltration`; the classifier emits `bruteforce`, `c2_beaconing`, `exfiltration`. Those three playbooks never fire for its detections. Already so on main, not changed here.
- The cap recovers by itself when the window clears. The design doc can also be read as "stay alert-only until a person resets it".
- Guardrail state is global, not per tenant (see THREAT_MODEL).
- `rate_limit`, `script`, `webhook` and `disable_user` still report success without doing anything, as before.

## Suggested pusher actions
- changelog already under Unreleased; version bump: no; release: no; redeploy: no

# Handoff: c2 beacon false positives
Phase: classifier C2 false positives   Base: main @ 5d2cc92

## What changed
- `detect_c2_beaconing` no longer scores `report_interval_ms`. `cls_c2_jitter_max` is not read. Nothing else in `server/src` or `client/src` consumed it.
- C2 log patterns are narrower. Plain interval wording is not an alert (it is not lowered to informational, because those lines must not alert at all). Explicit C2 context still alerts.
- One C2 alert per `(device, sub_type)` for 15–60 minutes (default 30). The repeat count is on the classifier's held alert. The database row is inserted once; the schema is unchanged, so the count is not written back.
- `MlAnomalyDetector::observe` does not feed `interval_ms` to `BeaconingScorer`. Flow intervals go through `note_flow_interval` only. Nothing in the server calls that yet.

## Merge notes
- `fix/traffic-classifier-false-positives` (`da0f31d`) removes the same cadence check, and also changes baselines, keyword matching, and ML byte rates. Those other commits are not in this branch. Its `HANDOFF.md` replaces this file and would drop the Phase 36 notes above; do not take that copy. Its `tests/CMakeLists.txt` hunk deletes the `test_ir_guardrails` thread link while inserting tests. This branch only appends `test_traffic_classifier`.
- Draft PR #65 retargets the C2 playbook onto `c2_beaconing`. It must land after this branch, or rebase onto it, or `c2_containment` can quarantine healthy hosts. This branch does not modify #65, #59, #60, or #62.
