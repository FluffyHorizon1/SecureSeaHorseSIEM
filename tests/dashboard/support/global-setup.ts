// Runs once before the tests and, through the function it returns, once
// after them.
//
// Before: checks what the suite needs, and starts the server once on a
// database of its own to see that it starts and serves this source tree's
// dashboard. That server is ended again at once. A missing piece or a stale
// binary is so reported one time, in plain words, instead of failing every
// test in turn.
//
// After: looks through everything the run left in its output directory (error
// contexts, traces) for anything shaped like a secret of the run. If a file
// holds one, the results of that test are deleted and the run fails. As long
// as the dashboard keeps the token to itself this finds nothing; the check is
// there so that the directory can be published without taking that on trust.
// What a picture shows cannot be searched, so none are taken on CI (see
// playwright.config.ts). leak-check.txt in the directory says that the search
// was done, and the CI job uploads nothing without it.

import * as fs from 'node:fs';
import * as path from 'node:path';

import { chromium, type FullConfig } from '@playwright/test';

import { checkPostgres } from './database';
import { pgTarget, serverBinary } from './env';
import { Lab } from './lab';
import { run } from './proc';
import { scanForSecrets } from './secrets';

export default async function globalSetup(config: FullConfig): Promise<() => Promise<void>> {
  serverBinary();
  await run('openssl', ['version'], 'Looking for openssl');
  for (const tool of ['psql', 'createdb', 'dropdb']) {
    await run(tool, ['--version'], `Looking for the PostgreSQL client ${tool}`);
  }
  await checkPostgres(pgTarget());
  // If the browser is missing, Playwright's message names the command to install it.
  await (await chromium.launch()).close();

  const trial = await Lab.open();
  try {
    await trial.server('token');
  } finally {
    await trial.abandon();
  }

  return async () => {
    const leaking: string[] = [];
    for (const directory of new Set(config.projects.map((project) => project.outputDir))) {
      for (const file of scanForSecrets(directory)) {
        const name = path.relative(directory, file);
        leaking.push(name);
        // Each test has a directory of its own in there. It goes as a whole: a
        // picture cannot be searched, and one taken next to a text that holds
        // a secret may show the same thing.
        fs.rmSync(path.join(directory, name.split(path.sep)[0]), { recursive: true, force: true });
      }
      fs.mkdirSync(directory, { recursive: true });
      fs.writeFileSync(
        path.join(directory, 'leak-check.txt'),
        'After the tests had ended, every file in this directory was searched for secrets of the run.\n' +
          'What a picture shows cannot be searched. None are taken when CI is set.\n',
      );
    }
    if (leaking.length) {
      throw new Error(
        'These files in the output directory held something shaped like a secret of the run (the REST ' +
          'token, a JWT or a private key). The results of the tests they belong to were deleted:\n' +
          leaking.map((name) => `  ${name}\n`).join('') +
          'The dashboard, a test or a setting put a secret where Playwright records it; see "Secrets" in ' +
          'tests/dashboard/README.md.',
      );
    }
  };
}
