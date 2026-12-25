// The page asks the API again every 15 seconds. The page's clock is stopped
// when it opens (at 10:00:00) and moved by the test, so nothing here waits.

import { COLOUR, REFRESH_CALLS, REFRESH_MS, signedIn } from '../support/dashboard';
import { expect, test } from '../support/fixtures';
import { unreachable } from '../support/issues';

test('rows added since the last load are shown 15 seconds later', async ({ dashboard, seed, issues }) => {
  const first = await seed({ threats: [{ description: 'there from the start' }], events: [{}] });
  await dashboard.open();
  await dashboard.signIn();
  await expect(dashboard.updatedText).toHaveText('Updated 10:00:00');
  await dashboard.expectRows(first);
  dashboard.takeApiCalls();

  const added = await seed({ threats: [{ description: 'added after the first load' }], iocs: [{}], fims: [{}, {}] });
  // One millisecond short of the interval nothing has been asked for yet...
  await dashboard.wait(REFRESH_MS - 1);
  expect(dashboard.takeApiCalls()).toEqual([]);
  await expect(dashboard.updatedText).toHaveText('Updated 10:00:00');
  await dashboard.expectRows(first);
  // ...and on the 15th second the page asks once and draws the new rows.
  await dashboard.wait(1);
  await expect(dashboard.updatedText).toHaveText('Updated 10:00:15');
  await dashboard.expectRows({
    threats: [...first.threats, ...added.threats],
    iocs: added.iocs,
    fims: added.fims,
    events: first.events,
  });
  expect((await dashboard.cards())[1]).toMatchObject({ label: 'Threats', value: '2' });
  expect(dashboard.takeApiCalls()).toEqual(signedIn(REFRESH_CALLS));
  await expect(dashboard.statusText).toHaveText('Connected');
  expect(issues.list()).toEqual([]);
});

test('the page keeps refreshing, once every 15 seconds', async ({ dashboard, seed, issues }) => {
  await dashboard.open();
  await dashboard.signIn();
  dashboard.takeApiCalls();

  for (const [updated, count] of [['Updated 10:00:15', 1], ['Updated 10:00:30', 2], ['Updated 10:00:45', 3]] as const) {
    await seed({ events: [{}] });
    await dashboard.tick();
    await expect(dashboard.updatedText).toHaveText(updated);
    await expect(dashboard.panels.events.badge).toHaveText(String(count));
    expect(dashboard.takeApiCalls()).toEqual(signedIn(REFRESH_CALLS));
  }
  expect(issues.list()).toEqual([]);
});

test('rows that are gone from the database are gone after the next refresh', async ({ dashboard, seed, lab, issues }) => {
  const rows = await seed({ threats: [{}, {}], iocs: [{}] });
  await dashboard.open();
  await dashboard.signIn();
  await dashboard.expectRows(rows);

  await lab.database.empty();
  await dashboard.refresh();

  await dashboard.expectRows({ threats: [], iocs: [], fims: [], events: [] });
  expect(issues.list()).toEqual([]);
});

test('when the API cannot be reached the dot turns red, and green again when it answers', async ({ dashboard, seed, issues }) => {
  const rows = await seed({ threats: [{}], iocs: [{}], fims: [{}], events: [{}] });
  await dashboard.open();
  await dashboard.signIn();
  await expect(dashboard.statusDot).toHaveCSS('background-color', COLOUR.green);
  await expect(dashboard.statusText).toHaveText('Connected');
  expect(issues.list()).toEqual([]);

  await dashboard.disconnect();
  const added = await seed({ threats: [{ description: 'added while the page could not connect' }] });
  await dashboard.tick();

  await expect(dashboard.statusText).toHaveText('Connection lost');
  await expect(dashboard.statusDot).toHaveCSS('background-color', COLOUR.red);
  // What was on the page stays, with the time of the last load that worked.
  await expect(dashboard.updatedText).toHaveText('Updated 10:00:00');
  await dashboard.expectRows(rows);
  await issues.expectOnly(unreachable(REFRESH_CALLS));

  // Still unreachable 15 seconds on: asked again, and still red.
  await dashboard.tick();
  await issues.expectOnly(unreachable(REFRESH_CALLS));
  await expect(dashboard.statusText).toHaveText('Connection lost');
  await expect(dashboard.statusDot).toHaveCSS('background-color', COLOUR.red);

  await dashboard.reconnect();
  await dashboard.tick();

  await expect(dashboard.statusText).toHaveText('Connected');
  await expect(dashboard.statusDot).toHaveCSS('background-color', COLOUR.green);
  await expect(dashboard.updatedText).toHaveText('Updated 10:00:45');
  await dashboard.expectRows({ ...rows, threats: [...rows.threats, ...added.threats] });
  expect(issues.list()).toEqual([]);
});

test('one request of the five that fails is enough for "Connection lost"', async ({ dashboard, seed, issues }) => {
  const rows = await seed({ threats: [{}], fims: [{}] });
  await dashboard.open();
  await dashboard.signIn();

  await dashboard.disconnect('/api/fim');
  await seed({ threats: [{ description: 'added before the failing refresh' }] });
  await dashboard.tick();

  await expect(dashboard.statusText).toHaveText('Connection lost');
  await expect(dashboard.statusDot).toHaveCSS('background-color', COLOUR.red);
  // Nothing of that refresh is drawn, not even what did arrive.
  await expect(dashboard.updatedText).toHaveText('Updated 10:00:00');
  await dashboard.expectRows(rows);
  await issues.expectOnly(unreachable(['GET /api/fim?limit=50']));
});
