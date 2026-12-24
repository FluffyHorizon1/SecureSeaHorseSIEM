// The fixtures every spec gets. Import `test` and `expect` from this file,
// not from @playwright/test.
//
//   dashboard  the page under test: open(), signIn(), panels, cards, tick()
//   seed       inserts rows into the four tables the dashboard reads
//   issues     what a healthy page never does (console errors, dialogs, ...)
//
// One real SeaHorseServer and one PostgreSQL database of the suite's own
// serve every test of a worker; the tables are emptied before each test.

import { test as base, type TestInfoError } from '@playwright/test';

import { Dashboard } from './dashboard';
import { Issues } from './issues';
import { Lab } from './lab';
import { type NewRows, Seeder, type StoredRows } from './rows';
import { redact } from './secrets';
import type { SiemServer } from './server';

interface WorkerFixtures {
  /** The run's database and the servers started on it. */
  lab: Lab;
  /** A second server with rbac_enabled = true, started only for the spec that asks for it. */
  rbacServer: SiemServer;
}

interface TestFixtures {
  /** Runs around every test: takes secrets out of what a failed test prints. */
  redactErrors: void;
  /** The server this test talks to: the one with a static REST token, unless a spec says otherwise. */
  server: SiemServer;
  /** Runs before every test: the four tables start out empty. */
  emptyTables: void;
  /** Inserts rows; a later row is newer. Returns the rows as stored. */
  seed: (rows: NewRows) => Promise<StoredRows>;
  issues: Issues;
  dashboard: Dashboard;
}

/**
 * A failed assertion prints what it saw, and that is up to the page. (The
 * error's errorContext, the text of the page or of one element, is not
 * printed but written to error-context.md, where global-setup.ts looks for
 * secrets.)
 */
function redactError(error: TestInfoError): void {
  if (error.message) error.message = redact(error.message);
  if (error.stack) error.stack = redact(error.stack);
  if (error.value) error.value = redact(error.value);
  if (error.cause) redactError(error.cause);
}

export const test = base.extend<TestFixtures, WorkerFixtures>({
  lab: [
    async ({}, use) => {
      const lab = await Lab.open();
      try {
        await lab.server('token');
        await use(lab);
      } finally {
        // Stops the servers (waiting for a clean exit) and drops the
        // database, also when starting up failed half way.
        await lab.close();
      }
    },
    // Starting takes about a second; a server can take half a minute to
    // exit after SIGTERM and is given a full one.
    { scope: 'worker', timeout: 240_000 },
  ],

  rbacServer: [
    async ({ lab }, use) => {
      await use(await lab.server('rbac'));
    },
    { scope: 'worker', timeout: 60_000 },
  ],

  // This is the first fixture of a test to be set up and so the last to be
  // torn down: what the other fixtures report passes through here as well.
  redactErrors: [
    async ({}, use, testInfo) => {
      await use();
      testInfo.errors.forEach(redactError);
    },
    { auto: true },
  ],

  server: async ({ lab }, use) => {
    await use(await lab.server('token'));
  },

  baseURL: async ({ server }, use) => {
    await use(server.origin);
  },

  emptyTables: [
    async ({ lab }, use) => {
      await lab.database.empty();
      await use();
    },
    { auto: true },
  ],

  seed: async ({ lab, emptyTables: _emptied }, use) => {
    const seeder = new Seeder(lab.database);
    await use((rows) => seeder.add(rows));
  },

  issues: async ({ page, server }, use) => {
    await use(await Issues.watch(page, server.origin));
  },

  // Depends on `issues` so that every page is watched and can reach no
  // other origin, whether or not the test looks at the record.
  dashboard: async ({ page, server, issues: _watched }, use) => {
    await use(new Dashboard(page, server.origin, server.credential));
  },
});

export { expect } from '@playwright/test';
