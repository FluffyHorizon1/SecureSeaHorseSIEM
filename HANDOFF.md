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
