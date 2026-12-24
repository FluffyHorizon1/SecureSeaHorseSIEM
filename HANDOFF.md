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

# Handoff: dashboard browser tests and class names
Phase: none, tests and a fix for the embedded dashboard   Base: main @ 9a5f94a   Built: 2026-12-24
Branch: `scs-bot/dazzling-cray-82znp5`

## What changed
- `tests/dashboard` (new): browser tests for the page the server sends at `/`. They start the real `SeaHorseServer` on a PostgreSQL database of their own and drive the page in Chromium: signing in with the REST token and with an RBAC token, panels, stats cards, the 15-second refresh, hostile text, class names, and answers the server should never give.
- `server/src/dashboard_html.h`: `sevClass()` and `changeClass()` look the value up in a fixed list. They made the class from the stored value. The stats cards print a number or 0.
- `.github/workflows/ci.yml`: job `dashboard-browser`. `ci-pass` requires it and now counts eleven results. Dependabot watches the pinned test runner.
- `CHANGELOG.md`, `docs/THREAT_MODEL.md` (TB2), `README.md`, `tests/dashboard/README.md`.

## Behaviour change to know about
A severity such as `high risk` used to get the colour of its first word and is now shown in the plain text colour. Only the four severities of the manual and the three kinds of change have a colour, in any letter case. The server compares the exact word too, so it never counted such a value as high.

## Why
No test opened the dashboard. `ctest` does not, and the smoke job only looks for its title in the answer to `GET /`.

## Invariants touched
- What the API returns is not trusted by the page: each value is escaped, chosen from a list, or made a number before it is written. Class names and stats values now follow that too.
- Secrets: the suite makes its token, keys and passwords at run time, keeps them out of logs, traces and uploaded results, and fails if it finds one there.
- Wire protocol: unchanged. REST API: unchanged. Database schema: unchanged.
- New dependency, for tests only: `@playwright/test` 1.63.0, pinned exactly, with a lockfile. No dependency is added to the server or the agent.

## How I verified
Ubuntu 24.04, PostgreSQL 16, Chromium from Playwright 1.63.0.
- GCC 13 and Clang 18, Release, SIEM_WERROR=ON: no warnings, ctest 28/28 with each; main baseline 28/28 (GCC).
- Browser tests: 84/84, three runs in a row (155 s, 95 s and 95 s on a busy machine), and once more with `CI=true`.
- Tests first: against the page of the commit before each fix, 6 of the 9 class name tests and 11 of the 30 tests with made-up answers fail, nothing else does. With the fixes all pass.
- The finished page was changed on purpose in 146 small ways, one at a time, and a test noticed 141. One of the other five does no harm. The other four would add something the page does not do today: read another field of an answer (two), show the server's own words at a failed sign-in, or leave values unescaped that look like a MITRE id.
- An interrupted run leaves nothing behind: Ctrl-C, SIGTERM, SIGQUIT and SIGHUP at many moments, also twice in a row. Only SIGKILL does.
- actionlint 1.7.12, gitleaks 8.30.1 (tree and history) and npm audit: nothing found.
- The page is one string literal of 12,910 bytes; MSVC takes up to about 16 KB. The header passes a MinGW syntax check.
- Not run here: Windows and MSVC, sanitizers, fuzzing, coverage, the smoke job. CI covers these. The apt and browser-download steps of the new job run for the first time on the pull request.

## Not done / watch out
- **An expired login looks like an all-clear.** With RBAC on, a login lasts `rbac_token_ttl_s` (8 hours by default). After that every request is answered 401, and an open dashboard shows 0 threats, "No threats detected" and a green "Connected", because `api()` in the page never looks at the HTTP status. Already so on main, not changed here. This should be the next fix.
- The page has no request timeout. If the API stops answering, it stays "Connected" with old rows and an "Updated" time that stands still.
- The dashboard is sent without a `Content-Security-Policy` or any other security header.
- The server took between 2 and 30 seconds to exit after SIGTERM in these runs. Up to half of the suite's time is that.
- `SecureSeaHorseServer` has its own copy of the page and needs the same change. The pinned `SEAHORSE_SERVER_REF` still has the old one.
- `tests/test_pki.sh` leaves eight servers and one agent running after every `ctest` run. It stops the shell around them and not the programs. Already so on main, not changed here.
- #68 adds a CI job too, and its `ci-pass` also counts eleven. Whichever of the two lands second must count twelve, in the Python check and in the comments. The conflict in `ci.yml` is easy to resolve to eleven by mistake.
- #62 edits the checkout steps in `ci.yml` and merges cleanly.

## Suggested pusher actions
- changelog already under Unreleased; version bump: no, it moves with the release; release: owner's call; redeploy: no
