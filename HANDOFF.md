# Handoff: integration/fix-branches-combined
Phase: Unreleased — fixes after v5.1.2   Base: main @ 1587137   Built: 2026-12-23

## What changed
Six commits, one per fix branch, in the order the branches should merge. Each is that branch squashed, without its HANDOFF.md:
- ingest: fix two remote crashes in auth-log and FIM parsing — `fix/ingest-regex-stack-overflow`
- rest/rbac: close the REST bind, login throttle and user-store holes — `fix/rest-auth-hardening`
- ingest: five robustness fixes on the agent ingest path — `fix/ingest-robustness`
- classifier: stop four sources of false detections — `fix/traffic-classifier-false-positives`
- rules/threat-intel: load what was written, report what was rejected — `fix/rule-and-feed-loading`
- correlation/ir: make the default rules and playbooks reachable — `fix/correlation-categories`
- This file (remove before merge).

## Why
Each branch passes on its own against main, but they are not independent: all six add to `tests/CMakeLists.txt`, and `fix/correlation-categories` touches lines that two of the others change. Merged one after another as separate pull requests, the fourth, fifth and sixth each stop on a conflict. This branch is what main looks like after all six, with those conflicts resolved, so the combination has a CI run of its own and can go in as one pull request.

The only content here that is on none of the six branches is the resolution of three conflicts:
- `tests/CMakeLists.txt` — every branch's tests and target blocks are kept.
- `server/src/server.cpp`, the IoC block of `process_report()` — the routing calls from `fix/correlation-categories` (`incident_from_ioc`, `corr_event_from_ioc`), passed the bounded `machine_ip` copy from `fix/ingest-robustness` instead of `current.machine_ip`. `test_telemetry_text` checks that server.cpp does not read the raw field.
- `server/src/traffic_classifier.h` — the report-interval C2 check stays removed (`fix/traffic-classifier-false-positives`); the constant `fix/correlation-categories` put on a line inside it goes with it.

## Invariants touched
- Nothing beyond what the six branches touch; each branch's HANDOFF.md lists its own.
- Wire protocol: unchanged.
- Byte-identical twins in `server/src` and `client/src` — `cmp` clean on this tree.

## How I verified
- gcc Release -Werror: 41/41 ctest, 0 warnings — main baseline: 26/26
- clang Release -Werror: 41/41, 0 warnings
- ASan+UBSan Debug: 41/41, no sanitizer report
- fuzz_ingest 60 s, run as CI runs it: 738,646 runs, no ASan or UBSan finding. The fuzz and smoke runs were made before the last change to this tree, a rename of two locals in `tests/test_correlation_rules.cpp`, which neither of them builds; the three ctest runs above are from the final tree.
- `.github/scripts/e2e_smoke.sh` against this tree's gcc build and a local PostgreSQL 16: `smoke ok`
- every commit before the last one builds and passes on its own (gcc Release -Werror): 28/28, 29/29, 34/34, 37/37 and 39/39 ctest. On the first pass `test_syslog_listener` failed at the fourth and fifth commit while another build on the same machine was running the same test; it deletes and recreates one fixed directory under the system temp directory, so two runs at once break each other. Run again on a quiet machine, the full suite passed at both commits.
- the test list at every commit is main's plus exactly the lines of the branches merged so far (checked line by line)
- secret scan, both commands of `.github/workflows/secret-scan.yml`, over this branch: no leaks
- could not run: Windows MSVC build (no Windows host here). In CI, five of the six branches passed the Windows job on their own; `fix/correlation-categories` failed it once on two shadowed locals in a test (C4456), which are renamed there and here.

## Not done / watch out
- Use this branch or the six, not both. After this one merges, the six are fully contained in main and can be deleted.
- The open items of the six branches all still apply. The ones that need a decision:
  - the baseline z-score is taken after the sample is folded in, so the shipped thresholds are stricter than they read (`fix/traffic-classifier-false-positives`);
  - FIM changes now count towards `multi_device_campaign`, so patching several hosts inside five minutes can raise it (`fix/correlation-categories`);
  - a FIM snapshot that does not fit one frame is skipped by the agent, not delivered (`fix/ingest-robustness`);
  - paths in FIM and process reports are still sent unescaped (`fix/ingest-robustness`).
- The private server repository is refreshed from SIEM main, so these fixes reach it with the next refresh after they merge, and `SEAHORSE_SERVER_REF` moves after that.

## Suggested pusher actions
- Rebase-merge to keep the six commits on main, or squash to one. The CHANGELOG.md [Unreleased] lines are in each branch's HANDOFF.md under "Suggested pusher actions".
- version bump: none here. Five of the six are PATCH-level on their own terms; `fix/correlation-categories` is not (detections and playbooks that never ran now run), so the set rides with the next MINOR. release: no; redeploy: no
