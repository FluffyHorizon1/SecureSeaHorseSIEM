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
