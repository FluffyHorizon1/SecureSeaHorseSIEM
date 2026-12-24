// The suite's own promise: a secret of the run does not get into what the run
// prints or leaves behind. That rests on what Playwright records and what it
// does not, so it is checked here and not only when a test happens to fail.

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import type { BrowserContext } from '@playwright/test';

import { onCi } from '../support/env';
import { expect, test } from '../support/fixtures';
import { lastResort } from '../support/last-resort';
import { newSecret, redact, SAFE_TRACE, scanForSecrets } from '../support/secrets';

/** Saves a trace of what `act` does in the browser, recorded as for a failed test on CI. */
async function record(context: BrowserContext, file: string, act: () => Promise<void>): Promise<void> {
  // On CI every test is being recorded already. Then this is a piece of that
  // recording, and a new one is begun for the test runner to end.
  if (onCi) await context.tracing.startChunk();
  else await context.tracing.start(SAFE_TRACE);
  await act();
  await context.tracing.stopChunk({ path: file });
  if (onCi) await context.tracing.startChunk();
  else await context.tracing.stop();
}

test('a trace recorded as on CI does not hold the token', async ({ dashboard, context }, testInfo) => {
  await record(context, testInfo.outputPath('trace.zip'), async () => {
    await dashboard.open();
    await dashboard.signIn();
    await dashboard.refresh();
    expect(await dashboard.credentialPlaces()).toEqual([]);
  });

  expect(fs.readdirSync(testInfo.outputDir)).toEqual(['trace.zip']);
  expect(scanForSecrets(testInfo.outputDir)).toEqual([]);
  fs.rmSync(testInfo.outputDir, { recursive: true });
});

test('a secret in a file, in a trace or in an error message is found', async ({ page, context }) => {
  // Outside the output directory, whose own check would find it as well.
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'seahorse-dash-'));
  const remove = () => fs.rmSync(directory, { recursive: true, force: true });
  const withdraw = lastResort(remove);
  try {
    const secret = newSecret();
    fs.writeFileSync(path.join(directory, 'plain.txt'), `It says ${secret} somewhere.`);
    fs.writeFileSync(path.join(directory, 'cut-short.txt'), secret.slice(0, 50));
    fs.writeFileSync(path.join(directory, 'harmless.txt'), 'Nothing to see here.');
    // The plain way to fill in a field, which Playwright does record.
    await record(context, path.join(directory, 'trace.zip'), async () => {
      await page.setContent('<input type="password">');
      await page.locator('input').fill(secret);
    });

    const found = scanForSecrets(directory).map((file) => path.basename(file));
    expect(found.sort()).toEqual(['cut-short.txt', 'plain.txt', 'trace.zip']);
    expect(redact(`Received: "${secret}"`)).toBe('Received: "[secret removed]"');
    // A printed difference has colour codes in it, also inside a value.
    expect(redact(`Received: "\u001b[31m${secret.slice(0, 40)}\u001b[7m${secret.slice(40)}\u001b[27m"`)).toBe('Received: "[secret removed]"');
  } finally {
    remove();
    withdraw();
  }
});
