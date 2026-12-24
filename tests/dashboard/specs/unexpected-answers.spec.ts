// Answers the real server does not give.
//
// SeaHorseServer sends numbers in /api/stats and arrays of rows in the four
// lists, and in a row the severity and the change type are text of at most 16
// characters. The answers in this file are made up and reach the page in place
// of the server's (page.route). They are tested because the page has to stay
// safe whatever the API returns: its escaping is the last thing between an
// answer and the operator's browser, and must not count on every part before
// it doing its job.
//
// Safe means that nothing from an answer becomes an element, an attribute, a
// class name or a script, and that no panel shows the rows of another. It does
// not mean that a value of the wrong type is shown nicely. The page may also
// give up on the refresh and say "Connection lost".

import {
  cardsFor, type Dashboard, outlineOf, PANEL_NAMES, type PanelName, PANELS, ROW_OUTLINE, withAnyClass,
} from '../support/dashboard';
import { expect, test } from '../support/fixtures';
import type { Issues } from '../support/issues';
import { newestFirst, type StoredRows } from '../support/rows';

const PATHS: Record<PanelName, string> = { threats: '/api/threats', iocs: '/api/ioc', fims: '/api/fim', events: '/api/events' };

const ELEMENT = '<img src=x onerror=alert(1)>';

// ---------------------------------------------------------------------------
// The numbers in the stats cards

/** Every field of /api/stats that the cards show. */
const STATS_FIELDS = [
  'fleet_online', 'devices_online', 'fleet_total', 'total_threats', 'total_ioc_hits', 'total_fim_changes', 'ir_blocked_ips',
  'ir_quarantined', 'net_findings', 'ir_actions_executed', 'ir_incidents', 'uptime_hours', 'api_requests',
];

/** An /api/stats answer that has the same JSON text in all of them. */
const inEveryField = (json: string) => `{${STATS_FIELDS.map((field) => `"${field}":${json}`).join(',')}}`;

/** Eight cards, with a number and nothing else wherever a number belongs. */
async function expectNumbers(dashboard: Dashboard): Promise<void> {
  const cards = await dashboard.cards();
  // A number as JavaScript writes it, which can be 0.5 or 1e+30.
  const text = cards.map((card) => `${card.label}: ${card.value}, ${card.sub}`.replace(/-?\d+(\.\d+)?(e[+-]\d+)?/g, '#'));
  expect(text).toEqual([
    'Fleet Online: #, of # devices',
    'Threats: #, detected',
    'IoC Hits: #, feed matches',
    'FIM Changes: #, file integrity',
    'Blocked IPs: #, # quarantined',
    'Net Findings: #, deep inspection',
    'IR Actions: #, # incidents',
    'Uptime: #h, # API reqs',
  ]);
  const card = /^div\[class="stat-card (info|critical|warn|ok)"\]\(div\[class="label"\],div\[class="value"\],div\[class="sub"\]\)$/;
  for (const outline of await dashboard.cardOutlines()) expect(outline, 'elements and attributes of a card').toMatch(card);
}

// As JSON text, because of the last one: it is a number in JSON, the browser
// reads it as Infinity, and JSON.stringify() cannot write it.
const NO_NUMBER: Record<string, string> = {
  'an element': JSON.stringify(ELEMENT),
  'a script element': JSON.stringify('<script>alert(1)</script>'),
  'an array with an element in it': JSON.stringify([ELEMENT]),
  'an empty array': '[]',
  'an object': '{"a":1}',
  'an object that cannot be made into text': '{"toString":1,"valueOf":1}',
  true: 'true',
  null: 'null',
  'the word NaN': '"NaN"',
  'a number and words': '"7 of 9"',
  'a number that is too large': '1e400',
};

for (const [what, json] of Object.entries(NO_NUMBER)) {
  test(`the stats cards show numbers when the API sends ${what}`, async ({ dashboard, seed, issues }) => {
    const rows = await seed({ threats: [{}], iocs: [{}], fims: [{}], events: [{}] });
    await dashboard.open();
    await dashboard.signIn();

    await dashboard.replaceAnswer('/api/stats', inEveryField(json));
    await dashboard.refresh();

    await expectNumbers(dashboard);
    await dashboard.expectRows(rows);
    await dashboard.expectOnlyTemplateMarkup();
    expect(issues.list()).toEqual([]);
  });
}

test('the stats cards show numbers when one field alone is wrong', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.signIn();

  // The others are missing, which counts as 0. One field can stand in for
  // another, so each has to be wrong on its own.
  for (const field of STATS_FIELDS) {
    await dashboard.replaceAnswer('/api/stats', { [field]: ELEMENT });
    await dashboard.refresh();
    await expectNumbers(dashboard);
  }
  expect(issues.list()).toEqual([]);
});

test('the stats cards show any number as it is', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.signIn();

  for (const number of [-5, 0.5, 9007199254740991, 1e30]) {
    await dashboard.replaceAnswer('/api/stats', inEveryField(String(number)));
    await dashboard.refresh();
    expect(await dashboard.cards()).toEqual(cardsFor(Object.fromEntries(STATS_FIELDS.map((field) => [field, number]))));
    await expectNumbers(dashboard);
  }
  expect(issues.list()).toEqual([]);
});

// ---------------------------------------------------------------------------
// Severity and change type

const ODD: Record<string, unknown> = {
  'markup, and longer than the column': ELEMENT,
  'a number': 5,
  'a boolean': true,
  null: null,
  missing: undefined,
  'an object': { high: 1 },
  'an array with a known word in it': ['high'],
  'an array with an element in it': [ELEMENT],
};

for (const [what, value] of Object.entries(ODD)) {
  test(`every panel is drawn when a severity and a change type are ${what}`, async ({ dashboard, seed, issues }) => {
    const three = [{}, {}, {}];
    const rows = await seed({ threats: three, iocs: three, fims: three, events: three });
    await dashboard.open();
    await dashboard.signIn();
    await dashboard.expectRows(rows);

    // The same rows again, but for the middle one of each list.
    const change = <T>(severity: T) => ({
      threats: rows.threats.map((row, n) => (n === 1 ? { ...row, severity } : row)),
      iocs: rows.iocs.map((row, n) => (n === 1 ? { ...row, severity } : row)),
      fims: rows.fims.map((row, n) => (n === 1 ? { ...row, severity, change_type: severity } : row)),
      events: rows.events.map((row, n) => (n === 1 ? { ...row, severity } : row)),
    });
    const answers = change(value);
    for (const name of PANEL_NAMES) await dashboard.replaceAnswer(PATHS[name], newestFirst<object>(answers[name]));
    await dashboard.refresh();

    await dashboard.expectRows(change(String(value ?? '')), { anyClass: true });
    await dashboard.expectOnlyTemplateMarkup();
    expect(issues.list()).toEqual([]);
  });
}

// ---------------------------------------------------------------------------
// Everything else

/** Whatever became of the answer for one panel, the page wrote all its markup itself, and the others show their rows. */
async function expectNoHarm(dashboard: Dashboard, panel: PanelName, rows: StoredRows, issues: Issues): Promise<void> {
  const own = (await dashboard.panels[panel].outline()).map(withAnyClass);
  const foreign = own.filter((outline) => outline !== ROW_OUTLINE[panel] && outline !== outlineOf.emptyLine(panel));
  expect(foreign, `${panel}: rows the template does not write`).toEqual([]);
  await dashboard.expectRows(rows, { panels: PANEL_NAMES.filter((name) => name !== panel) });
  await dashboard.expectOnlyTemplateMarkup();
  expect(issues.list()).toEqual([]);
}

const OTHER_FIELDS: Record<PanelName, string[]> = {
  threats: ['timestamp_ms', 'device_id', 'category', 'mitre_id', 'description'],
  iocs: ['timestamp_ms', 'device_id', 'ioc_type', 'ioc_value', 'feed_source'],
  fims: ['timestamp_ms', 'device_id', 'file_path', 'mitre_id'],
  events: ['timestamp_ms', 'device_id', 'rule_name', 'matched_text'],
};

// Each line is one answer, with a row for every value. One value the page
// cannot work with is enough to make it refuse the answer.
const ANY_VALUE: unknown[][] = [
  [null, undefined, `"'>${ELEMENT}`.repeat(100)],
  [5, -1e30, true, { a: 1 }, [ELEMENT], [['<b>'], ['x</b>']]],
  [{ toString: 1, valueOf: 1 }],
];

// Whole answers, as text. The last three are not even JSON.
const NO_LIST = [
  'null', 'true', '5', JSON.stringify(ELEMENT), JSON.stringify({ error: ELEMENT }), '{"length":3}', JSON.stringify({ length: ELEMENT }),
  '[null]', JSON.stringify([ELEMENT]), JSON.stringify([[ELEMENT]]), ELEMENT, '<b>x</b>', '',
];

for (const panel of PANEL_NAMES) {
  test(`values of any type in the list for ${PANELS[panel].heading} do no harm`, async ({ dashboard, seed, issues }) => {
    const rows = await seed({ threats: [{}], iocs: [{}], fims: [{}], events: [{}] });
    await dashboard.open();
    await dashboard.signIn();

    for (const field of OTHER_FIELDS[panel]) {
      for (const values of ANY_VALUE) {
        await dashboard.replaceAnswer(PATHS[panel], values.map((value) => ({ ...rows[panel][0], [field]: value })));
        await dashboard.refreshAnyway();
        await expectNoHarm(dashboard, panel, rows, issues);
      }
    }
  });

  test(`an answer that is no list of rows for ${PANELS[panel].heading} does no harm`, async ({ dashboard, seed, issues }) => {
    const rows = await seed({ threats: [{}], iocs: [{}], fims: [{}], events: [{}] });
    await dashboard.open();
    await dashboard.signIn();

    for (const answer of NO_LIST) {
      await dashboard.replaceAnswer(PATHS[panel], answer);
      await dashboard.refreshAnyway();
      await expectNoHarm(dashboard, panel, rows, issues);
    }

    // And the page still draws the next answer of the server.
    await dashboard.restoreAnswer(PATHS[panel]);
    await dashboard.refresh();
    await dashboard.expectRows(rows);
  });
}

test('an answer that is no object for the stats cards does no harm', async ({ dashboard, seed, issues }) => {
  const rows = await seed({ threats: [{}], iocs: [{}], fims: [{}], events: [{}] });
  await dashboard.open();
  await dashboard.signIn();

  for (const answer of NO_LIST) {
    await dashboard.replaceAnswer('/api/stats', answer);
    await dashboard.refreshAnyway();
    await expectNumbers(dashboard);
    await dashboard.expectRows(rows);
    await dashboard.expectOnlyTemplateMarkup();
    expect(issues.list()).toEqual([]);
  }
});
