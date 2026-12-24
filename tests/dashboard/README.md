# Dashboard browser tests

Browser tests for the dashboard that `SeaHorseServer` serves at `/`
(`server/src/dashboard_html.h`). They start the real server on a PostgreSQL
database of their own, put rows into that database, open the page in Chromium
and check what it shows.

The test runner is Playwright Test, pinned to an exact version. It is the only
dependency: the database is reached with the PostgreSQL command-line clients.
In CI this is the `dashboard-browser` job of `.github/workflows/ci.yml`, which
`ci-pass` requires.

## What you need

- A `SeaHorseServer` built from this source tree. The page it serves is
  compared with `server/src/dashboard_html.h`, and a server with any other
  page is refused as stale.
- A PostgreSQL server for testing and a role on it that can log in and create
  databases (`CREATEDB`, nothing more). It must be PostgreSQL 14 or later. CI
  uses 16, and no other version has been tried.
- `psql`, `createdb`, `dropdb` and `openssl` on the `PATH`.
- Node 20 or later, with npm.
- Linux or another POSIX system: the suite relies on signals and process
  groups. It has only been run on Linux.

## Run it

From the root of the repository:

```bash
cmake -S . -B build && cmake --build build -j
cd tests/dashboard
npm ci --ignore-scripts
npx playwright install chromium     # once for each Playwright version
SIEM_SERVER_BIN=../../build/server/SeaHorseServer PGUSER=seahorse npx playwright test
```

`npx playwright install --with-deps chromium` also installs the system
libraries Chromium needs, with the package manager and `sudo`.

| Variable | Meaning | If unset |
| --- | --- | --- |
| `SIEM_SERVER_BIN` | The server binary. A relative path starts from the current directory. | the run stops |
| `PGHOST` | Host name, address or socket directory of the PostgreSQL server. | `127.0.0.1` |
| `PGPORT` | Its port. | `5432` |
| `PGUSER` | The role. | `seahorse` |
| `PGPASSWORD` | The role's password, if the server asks for one. | no password |
| `CI` | Set by CI systems. `test.only` is then an error, failures are also reported as GitHub annotations, the run stops after 10 failed tests, and a failed test keeps a trace but no screenshot. | local run |

`PGSERVICE` and `PGHOSTADDR` would override `PGHOST`, so the run stops if one of
them is set.

The arguments of `playwright test` work as usual, for example a file name
(`specs/refresh.spec.ts`), `-g "wrong token"` or `--headed`. There are two
exceptions (see [Secrets](#secrets)):

- `--trace on` records the token. Such a trace is deleted at the end, and the
  run fails.
- Reports written with `--reporter=html`, `json` or `blob` are not searched for
  secrets and can hold what a failed step saw. Do not share them.

A run takes about a minute. Up to half of that is the server stopping.

## What a run does

1. It checks the variables, the programs, the PostgreSQL role and that Chromium
   starts. Then it starts the server once, on a database of its own, to see that
   it starts and serves the right page, and ends it again. That way anything
   missing is reported once and not by every test.
2. It creates a database for the tests and starts the server on it. Everything
   that server needs or writes is in a temporary directory: `server.conf`, a
   throwaway certificate, a copy of `server/config/rules.conf`, the logs. The
   dashboard and the REST API listen on `127.0.0.1`, on a free port. The agent
   port is a free one too, but open on every interface, because the server has
   no setting for that. It accepts only clients with a certificate from a CA
   that was made for this run, and the key of that CA is deleted before the
   server starts.
3. It runs the tests one at a time. Before each one, the four tables the
   dashboard reads are emptied. `specs/rbac.spec.ts` gets a second server, with
   `rbac_enabled = true`, on the same database.
4. It stops the servers with SIGTERM. A server that has stopped before that,
   is still there a minute later or does not exit with status 0 fails the run.
   A normal exit takes up to half a minute, because the server waits for a
   background thread that sleeps 30 seconds at a time.
5. It removes the temporary directories, drops the databases and searches
   `test-results/` for secrets.

After a failed test, Playwright goes on in a new worker process, which gets a
server and a database of its own.

## What it does to the PostgreSQL server

It creates databases whose names begin with `seahorse_dash_test_`, and drops
them again: one for the check at the start, one for the tests and one more
after each failed test. It changes nothing in a database it did not create. It
connects to `postgres` (or `template1`) to ask about the role, and `createdb`
and `dropdb` do the same.

Two runs at the same time do not disturb each other: each has its own
databases, ports and directories. In the same checkout they do share
`test-results/`, which every run empties when it starts. Give one of them
another directory with `--output`.

### If a run is cut short

After Ctrl-C the suite still stops the server, removes its directories and
drops its databases, which takes up to half a minute. A second Ctrl-C gives the
prompt back, and the rest is finished in the background. The same is cleaned up
when the terminal is closed or the run gets a SIGTERM or SIGQUIT.

Only a run that is killed outright cannot clean up: by SIGKILL (`kill -9`, the
kernel when memory runs out), also if that hits just the worker process, or
because the machine goes down. Then three kinds of things can be left. When no
other run is active, remove them by hand:

```bash
# Servers. Those of the suite run in a directory called seahorse-dash-...
for pid in $(pgrep -f 'SeaHorseServer --config server.conf'); do ls -l /proc/$pid/cwd; done
kill <pid>
# Directories. Playwright may leave some too: playwright_chromiumdev_profile-...
rm -r "${TMPDIR:-/tmp}"/seahorse-dash-*
# Databases. These are the suite's defaults; if the run had others, set those.
export PGHOST="${PGHOST:-127.0.0.1}" PGPORT="${PGPORT:-5432}" PGUSER="${PGUSER:-seahorse}"
psql -d postgres -Atc "SELECT datname FROM pg_database WHERE datname LIKE 'seahorse\_dash\_test\_%'"
dropdb --force <name>
```

## Secrets

The REST token, and for the RBAC server the JWT signing secret and the admin's
password, are made when a server is started, from 32 random bytes each. They
are kept in memory and in the server's temporary directory, which only its
owner can read, and are gone when the run ends. The admin's password is also an
argument of `SeaHorseServer --create-admin`: while that command runs, other
users of the machine can see it in the process list.

None of them may turn up in what a run prints or leaves behind:

- A spec cannot read the credential it signs in with. It can have it typed into
  the page, or ask whether some text holds it.
- Traces are kept on CI only, for failed tests, and without DOM snapshots. A
  snapshot holds the value of the sign-in field, and the network log that comes
  with snapshots holds the `Authorization` header. `specs/secrets.spec.ts`
  checks that a trace made the way CI does it holds neither.
- Whatever looks like a secret is taken out of the errors a failed test prints.
- After the tests every file in `test-results/` is searched, the insides of
  archives included. If one holds a secret, all results of that test are
  deleted and the run fails.
- What a picture shows cannot be searched. On CI none are taken, neither as a
  screenshot nor in a trace, because the results are uploaded there. A local run
  keeps a screenshot of each failed test.
- `leak-check.txt` in `test-results/` says that the search was done. The CI job
  uploads the directory only if a test failed and that file is there.

`PGPASSWORD` is not one of the secrets the search knows. It stays in the
environment, and the suite writes it to no file.

## Test data

Synthetic only: addresses from 192.0.2.0/24, 198.51.100.0/24 and
203.0.113.0/24, host names under `.lab.test`, and `example.invalid`. No real
host, user, address or log line.

## Write a test

```ts
import { expect, test } from '../support/fixtures';

test('a new threat is listed', async ({ dashboard, seed, issues }) => {
  const rows = await seed({ threats: [{ severity: 'high', description: 'Port scan from 198.51.100.7' }] });
  await dashboard.open();
  await dashboard.signIn();

  await dashboard.expectRows(rows);
  expect(issues.list()).toEqual([]);
});
```

- Import `test` and `expect` from `support/fixtures.ts`. Its fixtures give a
  test empty tables, the running server and the three helpers below.
- `seed()` inserts rows into the tables behind the four panels and returns them
  as stored. A column that is left out gets the default from `support/rows.ts`.
  Later rows are newer. Values are passed as data and never become part of an
  SQL text, so they can hold whatever the column accepts. A value that is too
  long for its column is an error.
- `dashboard` is the page. `expectRows()` compares all four panels with the
  rows given: every cell, every `title`, every element and attribute of a row,
  and the number in the panel's header. `expectOnlyTemplateMarkup()` checks
  that the whole document holds no element, attribute, script or event handler
  the page itself does not write.
- The page's clock stands still at 10:00:00. `dashboard.refresh()` moves it to
  the next refresh and waits for the new data; `tick()` and `wait()` only move
  it. No test should wait for real time to pass.
- `disconnect()` makes the page's requests fail as if the server were gone, and
  `reconnect()` ends that. `replaceAnswer()` hands the page an answer the test
  made up. Everything else comes from the real server.
- `issues` records what a healthy page never does: console errors and warnings,
  exceptions, dialogs, new windows, failed requests, HTTP errors, requests to
  another origin, WebSockets. End a test with
  `expect(issues.list()).toEqual([])`. If a test provokes some of these, name
  them: `await issues.expectOnly([...])`.
- Do not skip, retry or loosen a test to make it pass.

## What is where

| File | What it holds |
| --- | --- |
| `specs/sign-in.spec.ts` | Signing in with the REST token: right, wrong, by Enter, and where the token must not turn up |
| `specs/rbac.spec.ts` | Signing in with a JWT when RBAC is on |
| `specs/panels.spec.ts` | What the panels and the stats cards show |
| `specs/refresh.spec.ts` | The refresh every 15 seconds, and a server that cannot be reached |
| `specs/hostile-text.spec.ts` | Markup and other hostile text in the database is shown as text |
| `specs/class-names.spec.ts` | Severity and change type get their class from a fixed list, whatever the value |
| `specs/unexpected-answers.spec.ts` | Answers the real server does not give: wrong types, too long, no list |
| `specs/secrets.spec.ts` | The suite's own handling of secrets |
| `support/fixtures.ts` | The fixtures of a test |
| `support/dashboard.ts` | The page: opening, signing in, reading it, and what it should look like |
| `support/rows.ts`, `support/seed.sql` | The rows: types, defaults, and how they get into the database |
| `support/issues.ts` | The recorder of things that should not happen |
| `support/lab.ts`, `support/server.ts`, `support/database.ts` | The servers and the database of a run |
| `support/secrets.ts` | Making, typing, hiding and searching for secrets |
| `support/global-setup.ts` | The checks before the tests and the search after them |
| `support/env.ts`, `support/proc.ts`, `support/last-resort.ts` | Environment variables, running programs, clean-up when a run is cut short |
