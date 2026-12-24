import { defineConfig, devices } from '@playwright/test';

import { onCi } from './support/env';
import { SAFE_TRACE } from './support/secrets';

export default defineConfig({
  testDir: './specs',
  outputDir: './test-results',
  globalSetup: './support/global-setup.ts',

  // One SeaHorseServer and one database serve the whole run, and every test
  // empties the tables first, so tests run one at a time.
  workers: 1,
  fullyParallel: false,
  retries: 0,
  forbidOnly: onCi,
  // A failed test costs up to a minute: the worker ends, and its server takes
  // a while to stop. If a change to the page breaks every test, the CI job
  // must still get to its end, or it uploads nothing.
  maxFailures: onCi ? 10 : 0,
  reporter: onCi ? [['list'], ['github']] : [['list']],

  use: {
    headless: true,
    // The page writes times with toLocaleTimeString().
    locale: 'en-GB',
    timezoneId: 'UTC',
    serviceWorkers: 'block',
    // On CI a failed test keeps a trace and no picture: the results are uploaded
    // there, and what a picture shows cannot be searched for secrets.
    screenshot: onCi ? 'off' : 'only-on-failure',
    trace: onCi ? { mode: 'retain-on-failure', ...SAFE_TRACE } : 'off',
  },

  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
