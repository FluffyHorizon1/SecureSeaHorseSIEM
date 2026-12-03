# Handoff: fix/rule-and-feed-loading
Phase: Unreleased — fixes after v5.1.2   Base: main @ 1587137   Built: 2026-12-03, rebased onto current main, reviewed and re-verified 2026-12-23

## What changed
- rules: keep '|' in rules.conf patterns; skip ones that do not compile
- threat-intel: look up parent domains instead of scanning the feed
- threat-intel: reject feed lines the matcher cannot use, and log them
- This file (remove before merge).

## Why
- **rules.conf.** The loader split every line on each
  `|` and kept only the fourth field as the pattern, so regex alternation
  could not be written. `(a|b)` became `(a`, failed to compile and was
  replaced by a pattern that never matches; `a|b` silently became `a`. The
  rule of the same name was erased first, so an operator who copied a
  built-in that uses alternation (5 of the 18 do, among them
  `win_logon_failure_4625`) to raise its severity switched that detection
  off. The startup line still counted the rule as loaded and the only trace
  was one line on stderr, not in the server log. Four of the examples
  shipped in `server/config/rules.conf` loaded as dead rules. Triggered by
  whoever edits `rules.conf`.
- **Domain matching cost.** Every host-name-like token
  in every telemetry report (host names, `cron.service`, `error.log`) was
  compared with every loaded domain indicator. With a 200,000-entry
  blocklist one ordinary report cost about 0.2-0.3 s of CPU in an -O2
  build, so a dozen agents reporting every 2 s saturate a core and
  telemetry processing for every device falls behind. Triggered as soon as
  an operator loads a real blocklist; any agent's log text adds tokens.
- **Feed loading.** `useragent` entries were loaded
  but never matched. A `cidr` entry that was not IPv4 (`2000::/3`, a typo
  like `bogus/1`) became a range anchored at 0.0.0.0, so ordinary addresses
  such as 10.1.2.3, 1.1.1.1 and 8.8.8.8 were reported as IoC hits and routed
  to incident response. Unknown types (a header row, `domian`) became IP
  indicators, a `#` anywhere cut the line (URL fragments), and `ipv6`
  entries were accepted although nothing IPv6 is ever matched. All of it
  silent. Triggered by whoever writes or supplies a feed file.

## Invariants touched
- Built-in regex rules — unchanged (same 18 rules and patterns, same flags;
  the flags now live in `compile_rule_pattern()`).
- rules.conf override — a line replaces a rule of the same name only if its
  pattern compiles; otherwise the existing rule stays and the line is not
  counted in `user_rules_loaded()`.
- Matching of valid indicators — unchanged for ip, cidr, domain, hash, url
  and email. A domain still matches itself and its subdomains; when both a
  domain and its parent are listed, the more specific entry is now the one
  reported. The shipped sample feeds load exactly as before (43 indicators,
  none rejected). `ip_to_uint32()` is now strict, so a log token such as
  `999.1.2.3` is ignored for CIDR checks instead of being folded into a
  wrapped address.
- Feed reload and locking — unchanged: the new store is built without the
  lock and swapped under the write lock; the log callback runs on the
  loading thread (startup or the diagnostics thread).
- Config keys — none added, removed or renamed.
- Wire protocol: unchanged

## How I verified
- gcc Release -Werror: 28/28 ctest, 0 warnings — main baseline: 26/26
- clang Release -Werror: 28/28, 0 warnings
- ASan+UBSan Debug: 28/28, no sanitizer report
- `.github/scripts/e2e_smoke.sh` against this branch's gcc build and a local PostgreSQL 16: `smoke ok`.
- These three and the smoke run are from the rebased tree (main @ 1587137, v5.1.2). The per-fix checks below were made on 2026-12-03 against main @ 649fab2 and were not repeated after the rebase unless a line says so.
- Commands (from the repository root; I ran the same out of tree):
  `cmake -S . -B build-gcc -G Ninja
  -DCMAKE_BUILD_TYPE=Release -DSIEM_WERROR=ON`, `cmake --build build-gcc -j2`,
  `ctest --test-dir build-gcc --output-on-failure`; the same with
  `-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++`; and Debug with
  `-DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer
  -fno-sanitize-recover=undefined"`,
  `-DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"`, run with
  `ASAN_OPTIONS=halt_on_error=1:abort_on_error=1:detect_leaks=1` and
  `UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1:print_stacktrace=1`.
- fuzz_ingest 60 s: not affected. `fuzz/fuzz_ingest.cpp` reaches the wire
  deserializers and `session_tracker.h`; none of the changed files
  (`regex_engine.h`, `threat_intel.h`) is included by it. Not run.
- each new test failed on main before its fix:
  - `test_rules_conf`: 25 failed checks against the old loader (its log
    callback stubbed out, since the old constructor has none): four shipped
    examples never matched, `alpha-token|beta-token` lost `beta-token`, a
    broken `ssh_failed_password` override replaced the built-in, nothing
    was reported. With the new loader but the old `rules.conf`, the Event ID
    4719 and 4950 examples also matched `Event ID: 47190` / `49501`.
  - `test_threat_intel`, domain part: needs `domain_match_keys()`, which the
    fix adds. The same lookups run against the old code: "most specific
    domain wins" failed, and five `match()` calls against a 200,000-domain
    feed took 278.6 ms (0.6 ms after). A cost harness measured 267 ms per
    512-byte report at 200,000 domains before and 0.1 ms after; after the
    fix the cost is flat (0.2 ms) from 1,000 to 1,000,000 domains.
  - `test_threat_intel`, feed part: 21 failed checks against the previous
    loader (log callback stubbed, parser unit checks left out), including
    the false matches of 10.1.2.3, 1.1.1.1 and 8.8.8.8 on `2000::/3` and of
    100.64.0.9 on `bogus/1`.
- could not run: Windows MSVC build (no Windows host here). The new code
  uses no POSIX calls and makes its integer conversions explicit; MSVC
  /W4 /WX has not seen it.

## Not done / watch out
- Operators will see new warnings in the server log. A feed with IPv6
  entries, user agents, a header row or trailing `# comments` now logs up
  to 10 lines per file plus a summary at startup and on every reload, and
  those lines are no longer counted in the IoC totals.
- Inline comments in feeds are gone: `#` is a comment only at the start of
  a line. A value followed by `# note` is now rejected (it contains a
  space) instead of being loaded without the note. Move such notes to
  their own line.
- rules.conf: everything after the third `|` is the pattern, so a line
  that had a fifth column now carries it into the pattern (as alternation).
  The documented format has four fields; I found no such line in the tree.
- User-agent and IPv6 indicators are rejected, not matched. Matching them
  needs a data source first (web/proxy logs from the agent, the Chimera
  HTTP events, or IPv6 extraction from log text); docs/DETECTIONS.md and
  `server/config/feeds/README.md` say so.
- Still not validated at load (they load and can never match if wrong):
  hash length other than 32/40/64 hex, URLs without `http(s)://`,
  malformed domains (`*.evil.com`, trailing dot) and emails. Values longer
  than 2048 bytes are still truncated silently.
- RegexEngine messages still say `rules.conf:<line>` even when `rules_file`
  names another file.
- Left alone (other findings or pre-existing docs): `docs/USER_MANUAL.md`
  §4.3 and §7.3 describe an INI rules format and a comma-separated feed
  format that the code never accepted; `docs/PHASE5_CHANGELOG.md` (v1.5.0
  history) still lists `useragent`; docs/DETECTIONS.md §2.6 still says no
  indicator files ship.

## Suggested pusher actions
- CHANGELOG.md [Unreleased]:
  - Security: **Threat-intel feeds no longer turn malformed ranges into
    0.0.0.0/N.** A `cidr` value that is not an IPv4 range (an IPv6 range, a
    typo) is rejected at load; it used to become a range anchored at
    0.0.0.0 that reported ordinary addresses such as 10.1.2.3, 1.1.1.1 and
    8.8.8.8 as IoC hits.
  - Security: **Domain IoC matching no longer scans the whole feed per host
    name.** Matching does one hash lookup per label, so a large domain
    blocklist no longer costs hundreds of milliseconds per agent report.
  - Fixed: **rules.conf patterns may contain `|`.** The pattern is the rest
    of the line after the third `|`; a pattern that does not compile is
    skipped with a warning in the server log, is not counted, and no longer
    switches off a built-in of the same name. The Event ID examples in
    `rules.conf` end in `\b`.
  - Fixed: **Feed lines the matcher cannot use are rejected and logged.**
    Unknown types, `useragent` entries (no agent source collects the web
    or proxy logs user agents appear in) and IPv6 values are skipped with a
    warning, the first 10 per file then a count. `#` starts a comment only
    at the start of a line.
- version bump: no. These are defensive fixes with no wire, schema or REST
  change and no new feature, so on their own they are PATCH-level under the
  CHANGELOG rule; they ride with whatever bump the next release takes.
  release: no; redeploy: no
