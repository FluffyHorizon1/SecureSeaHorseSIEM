# Handoff: fix/rest-auth-hardening
Phase: Unreleased — fixes after v5.1.2   Base: main @ 1587137   Built: 2026-12-03, rebased onto current main, reviewed, amended and re-verified 2026-12-23

## What changed
- `rest: refuse a rest_bind that is not an IPv4 address` — `rest_bind_ipv4()` is now the one parse behind `RestServer::start()`, `is_loopback_bind()` and the startup policy; `localhost` binds 127.0.0.1, any other value that is not a dotted-quad IPv4 address keeps the API down.
- `rbac: stop rewriting users.db on login; report store write failures` — `login()` no longer saves `users.db`; the remaining writers replace the file atomically and return false on failure, so `--create-admin` exits 1 instead of printing a password for an account that was never stored.
- `auth: reserve login attempts before the password hash` — `FailureThrottle::try_begin()`/`finish()` and `gated_attempt()` (`rate_limiter.h`) reserve each attempt under the per-IP and per-user limits in the same locked step as the lock check; the login handler uses them.
- `rbac: keep one audit record per event; reject control-byte usernames` — every `audit.log` field is filtered (`|`, CR, LF and other control bytes become `?`, 256-byte cap); the login handler answers 400 for usernames with control bytes or over 256 bytes.
- `rbac: create the RBAC store 0600 in a 0700 directory` — POSIX only: `users.db`/`tenants.db` written 0600, `audit.log` opened 0600, new store directories 0700 whatever the umask (`rbac_ensure_parent_dir()` in `rbac.h` replaces server.cpp's `ensure_parent_dir()`).
- `rbac: hash on every login path so timing does not reveal usernames` — unknown and disabled accounts pay the same PBKDF2 hash as a wrong password.
- `rbac: create store directories on Windows as before` — review fix: `rbac_ensure_parent_dir()` uses `create_directories()` again under `_WIN32`; the per-element 0700 loop is POSIX only.
- `rbac: never replace a user or tenant store that could not be read` — review fix: `load()` records when `users.db` or `tenants.db` exists but could not be read; while that holds no writer runs, `--create-admin` exits 1 without touching the store, and the running server logs an ERROR naming the files (`RbacManager::store_unreadable()`).
- `auth: keep in-flight login reservations when another attempt succeeds` — review fix: `FailureThrottle::record_success()` keeps the entry while attempts are pending, and `gated_attempt()` releases its own reservation first.

## Why
- **REST listening on every interface (P1).** `start()` ignored `inet_pton()`'s result, so `rest_bind = localhost`, `::1`, `127.1`, `127.0.0.1:8080`, an empty value or a host name listened on 0.0.0.0, while `is_loopback_bind()` called the first four loopback. With `rest_allow_noauth = true` that served the whole API without credentials to the network; with a token or RBAC it exposed plaintext HTTP on interfaces the operator never named. Set off by the operator's config, usable by anyone who can reach the port.
- **Lost RBAC accounts (P1, P2).** The server read `users.db` at start-up and rewrote it from that copy after every successful login. An admin created with `--create-admin` while the server ran was deleted by the next login of anyone, and an account disabled on disk was enabled again. `--create-admin` also reported success, with a password, when the store could not be written.
- **Login throttle bypass (P1).** The handler checked the lock, ran the ~0.2 s PBKDF2 check, then recorded the failure. Requests sent together all passed the check: 40 simultaneous logins ran 40 password checks against a limit of 5, and the one with the right password got a token. No credential needed.
- **Forged audit records (P1).** The login username went into `rbac/audit.log` unescaped and `json_field()` turns `\n` into a newline, so one unauthenticated request could append a well-formed "login ok" record of its choosing; a `|` shifted the columns; nothing capped the length.
- **World-readable password hashes (P2).** `users.db`, `tenants.db` and `audit.log` were created 0644 in a 0755 directory, so every local account could copy the PBKDF2 hashes for offline guessing.
- **Username enumeration by timing (P2).** Unknown and disabled accounts were refused before the hash (under 1 ms against ~200 ms for a real account), so a client could list real usernames while staying under the throttle.

## Invariants touched
- REST fails closed (no credential, no API; unauthenticated only on loopback) — tightened: the loopback test and the listener use the same parse, and a bind that cannot be parsed keeps the API down instead of widening it.
- Login brute-force limits — now also hold for simultaneous requests; one-at-a-time behaviour is unchanged (5 × 401, then 429).
- REST contract — `/api/auth/login` can now also answer 400 `invalid username` (control bytes, or more than 256 bytes) and 429 with `Retry-After: 1` while attempts in progress use up a limit; every other answer is unchanged.
- `users.db` / `tenants.db` / `audit.log` formats — unchanged (same headers and columns); the running server no longer updates `last_login` (nothing read it).
- Config keys — none added or removed (`tests/check_conf_keys.py` and `test_conf_honest` pass).
- Windows — same behaviour except that the store files are written to a temporary file and renamed over the old one; modes and directory creation are as on main there (`create_directories()`).
- The store on disk is never replaced by a process that could not read it — new: an unreadable `users.db`/`tenants.db` (owner, mode, I/O error, a directory in its place) blocks every write instead of loading as an empty store.
- Wire protocol: unchanged.

## How I verified
- gcc Release -Werror: 27/27 ctest, 0 warnings — main baseline: 26/26
- clang Release -Werror: 27/27, 0 warnings
- ASan+UBSan Debug: 27/27.
- `.github/scripts/e2e_smoke.sh` run locally against this branch's gcc build and a local PostgreSQL 16: `smoke ok` (admin bootstrap, agent telemetry row, dashboard, login, `/api/stats`, `/api/devices`).
- The four lines above are from the rebased tree (main @ 1587137, v5.1.2) with the three review fixes. Before the rebase the branch was 23/23 against a 22/22 baseline at 649fab2; the per-fix and end-to-end checks listed below were made then.
- review fixes, each run against the code just before it: the unreadable-store block of `test_rbac` (run without the file-permission override root has; with it the block prints `skipped`) loses both seeded accounts and both tenants on the previous `rbac.h` (8 failed checks) and passes now with `store_unreadable=1` and the files byte-identical; the two in-flight blocks of `test_rate_limiter` fail on the previous `rate_limiter.h` (3 failed checks: a second attempt is admitted while the budget is in use) and pass now.
- `test_rbac` takes about 30 s under ASan (each PBKDF2 hash is about 1 s there) and about 4.5 s in Release.
- fuzz_ingest 60 s: not affected — none of the headers `fuzz/fuzz_ingest.cpp` includes changed; not run.
- extra: `tests/test_rate_limiter.cpp` built with clang `-fsanitize=thread` and run 3 times: no reports; its race passed 15/15 runs in gcc Release, 10/10 in clang Release and 10/10 under ASan (always exactly 5 and 30 checks).
- each new test failed on main before its fix (each run against the code just before that fix, which is main's code for what the test exercises):
  - `test_rest_auth`: 23 failures — `is_loopback_bind()` true for `::1`, `127.1`, `127.0.0.1:8080`; `start()` listening for `localhost6`, `::1`, `127.1`, `127.0.0.1:8080`, `""` and a host name; the policy enabling the API on those binds. (The `rest_bind_ipv4()` checks were left out of that run: the function is new.)
  - `test_rbac`, store block: 8 failures — 2 accounts on disk instead of 3 after one login on the running server (the admin created meanwhile gone, the disabled one enabled again); `create_user()`/`create_tenant()` reporting success on an unwritable store and on a failed rename.
  - `test_rate_limiter`, race: the test needs the new `try_begin()`/`gated_attempt()`; the same race driven through main's handler sequence (`retry_after_ms()`, check, `record_failure()`) let 64 of 64 attempts reach the password check for one username (limit 5) and for one address (limit 30).
  - `test_rbac`, audit block: 6 failures — 6 lines for 3 events, the forged "login ok" record on a line of its own, 9 separators, a 64 KB line.
  - `test_rbac`, modes block: needs the new `rbac_ensure_parent_dir()`; main's directory creation and writers gave `rbac/` 0755 and all three files 0644 under umask 022 (0777 and 0666 under umask 0).
  - `test_rbac`, timing block: 2 failures — wrong password 161 ms for an existing account, 0.00 ms for unknown and disabled ones.
- end to end, main's binary against this branch's, on loopback ports, every server stopped afterwards:
  - `rest_bind = localhost` with `rest_allow_noauth`: REST listens on 127.0.0.1 only (`0100007F` in `/proc/net/tcp`); `rest_bind = ::1`: REST stays down with the `rest_bind` message, ingest still starts.
  - `--create-admin` with `rbac_users_db` under a regular file: main exits 0 and prints `[OK]` and a password; the branch exits 1 with the existing error and no password.
  - admin created while the server runs, then the first admin logs in: `users.db` keeps both; the new admin gets 401 until a restart and 200 after it.
  - 40 simultaneous logins, correct password last: main 39 × 401 + 1 × 200 (token issued); the branch 5 × 401 + 35 × 429 and 5 `bad password` audit records.
  - injected-newline username and a 300-byte username: 400 and no audit line; `a|b`: 401 and one record `a?b`.
  - `--create-admin` under umask 022: `rbac/` 700, `users.db`, `tenants.db`, `audit.log` 600.
  - wrong password, 4 requests each: main 154–234 ms for the real account against 0.4–0.6 ms for an unknown one; the branch 173–240 ms against 156–250 ms.
- could not run: Windows MSVC build (no Windows host here). `test_rest_auth` now calls `WSAStartup()` on Windows because `rest_bind_ipv4()` uses `inet_pton()`; the throwing check in `test_rate_limiter` reads a volatile flag so /W4 cannot flag the code after it as unreachable (C4702). The replace-over-existing behaviour of `std::filesystem::rename` on MSVC is assumed, not tested here.

## Not done / watch out
- Operators will notice: `rest_bind` values that are not an IPv4 address (`::1`, a host name, `127.1`) now keep the REST API down with an ERROR line naming `rest_bind`, where they used to listen on 0.0.0.0. `localhost` keeps working, bound to 127.0.0.1.
- Accounts are read at start-up only: restart after `--create-admin` or after editing `users.db` (now said in `server.conf` and `PILOT_READINESS.md`). Disabling an account does not revoke tokens already issued; they stay valid until they expire (`rbac_token_ttl_s`, 8 h shipped) unless `rbac_jwt_secret` is rotated.
- File ownership: new store files and directories are private to the account that creates them. A first `--create-admin` run as root creates `rbac/` 0700 owned by root, which the `seahorse` service account cannot read — run it as the service account (`sudo -u seahorse ...`) or `chown -R seahorse:seahorse rbac` afterwards (the manual's file-permissions item and `server.conf` now say so, directory included). A rewrite run as root keeps the existing file's owner.
- An unreadable store stops everything that writes it. If `users.db` or `tenants.db` exists but the process cannot read it, the server starts with RBAC on and no accounts from that file, logs an ERROR naming both files, and `--create-admin`, `set_password` and `disable_user` all fail until the file is readable. That is deliberate: the alternative was replacing the file with whatever the process knew. A `users.db` that is a directory counts as unreadable.
- Existing installs: files and directories written by earlier versions keep 0644/0755 until rewritten (`audit.log` at the next login attempt, `users.db`/`tenants.db` at the next `--create-admin`). The manual suggests `chmod 700 rbac && chmod 600 rbac/*` once.
- The atomic replace turns a symlinked `users.db`/`tenants.db` into a regular file (it used to write through the link) and breaks hard links.
- `RbacManager`'s mutators still rewrite `users.db` from the process's own copy. That is safe in the short-lived `--create-admin` process; a user-management API inside the running server would need re-read-and-merge first. Two `--create-admin` runs at the same moment can lose one update.
- Unknown-username attempts now cost a full PBKDF2 hash under `RbacManager`'s mutex, like wrong passwords always did; the per-IP limit bounds that per address, and logins are still serialised on that mutex as before.
- Throttle after a success: a correct password clears the user's failure history and lock, but attempts still in flight keep their reservations and their failures count from zero afterwards. A burst around a successful login therefore gets the normal budget once, not twice.
- `rbac_audit_field()` keeps bytes ≥ 0x80 so UTF-8 names stay readable; raw 8-bit C1 bytes are therefore not filtered.
- `test_rbac`'s timing check asks for the unknown and disabled paths to take at least a quarter of the existing-account time (fastest of three interleaved runs); a badly overloaded runner could still make it flaky.
- Left alone, each needs an owner decision: the agent's OCSP stapling check (it accepts any response the responder marks successful, and the server never staples), and the strength of a static `rest_api_token` together with `#` cutting a config value short.
- Seen in passing, not changed: under the installer's systemd unit (`ProtectSystem=strict`, only `logs/` and `data/` writable) the service cannot write `rbac/`, so `audit.log` appends fail silently; `--create-admin` accepts usernames with `|`, quotes or newlines, which would corrupt `users.db` or the JWT claims; when `start()` fails to bind it closes the listening socket but keeps the descriptor number, and `stop()` closes it again later.

## Suggested pusher actions
- CHANGELOG.md [Unreleased]:
  - Security:
    - **`rest_bind` must be an IPv4 address, or `localhost` (bound as `127.0.0.1`).** A value `inet_pton()` rejects (`localhost`, `::1`, `127.1`, `127.0.0.1:8080`, an empty value, a host name) used to bind `0.0.0.0` while the startup policy called it loopback, so `rest_allow_noauth = true` with `rest_bind = localhost` served an unauthenticated API on every interface. Any other non-IPv4 value now keeps the REST API down, and the log names `rest_bind`.
    - **The login throttle holds under simultaneous requests.** Each `POST /api/auth/login` attempt is reserved against the per-user and per-IP limits before the PBKDF2 hash; 40 requests at once used to run 40 password checks against a limit of 5. While attempts in progress use up a limit, further requests get `429` with `Retry-After: 1`.
    - **`rbac/audit.log` records cannot be forged through the login username.** Every field has `|`, CR, LF and other control bytes replaced with `?` and is cut at 256 bytes; `POST /api/auth/login` answers `400` for usernames with control characters or longer than 256 bytes.
    - **The RBAC store is private on POSIX.** `users.db`, `tenants.db` and `audit.log` are written `0600` and a new store directory is created `0700`, whatever the umask; files from earlier versions are tightened when next written. Run `--create-admin` as the account the server runs as.
    - **Login response time no longer shows whether a username exists.** Unknown and disabled accounts cost the same PBKDF2 hash as a wrong password.
  - Fixed:
    - **A successful login no longer rewrites `users.db` from the server's start-up copy**, which deleted accounts created with `--create-admin` while the server ran and re-enabled accounts disabled on disk. The users and tenants files are read at start-up (changes take effect at restart) and replaced atomically when written.
    - **`--create-admin` reports a store it cannot write**: it exits 1 without printing a password instead of claiming success.
    - **A user or tenant store that exists but cannot be read is never replaced.** It used to load as an empty store, so the next `--create-admin` by an account that could write the directory but not read the files deleted every other account. The server now logs an ERROR and refuses to write until the file is readable.
- version bump: no bump on this branch. Every change is defensive, so on its own it is PATCH-level under CHANGELOG.md's rule; the number of the next release also depends on what else is in [Unreleased] (main is at 5.1.2 and already carries the Chimera ingest), which is the owner's call. release: no; redeploy: no
