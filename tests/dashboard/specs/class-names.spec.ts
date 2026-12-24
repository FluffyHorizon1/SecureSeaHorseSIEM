// Severity and change type, the two values that also choose a class.
//
// The page uses each of them twice: as the text of its cell, and to choose
// the class that gives the cell its colour. The columns hold whatever 16
// characters they are given, so the class comes from a fixed list and is
// never made from the value: a known word has its class and colour in any
// letter case, an empty value has the default, and everything else gets one
// neutral class.
//
// Every value here goes through the database and the real server.

import type { Dashboard, Panel } from '../support/dashboard';
import { expect, test } from '../support/fixtures';
import type { Issues } from '../support/issues';
import type { NewRows, StoredRows } from '../support/rows';

/** One row per value in each of the four tables, with the value as its severity. */
function withSeverity(values: string[]): NewRows {
  const rows = values.map((severity) => ({ severity }));
  return { threats: rows, iocs: rows, fims: rows, events: rows };
}

/** The same, and the FIM events have the value as their change type as well. */
function withValue(values: string[]): NewRows {
  return { ...withSeverity(values), fims: values.map((value) => ({ severity: value, change_type: value })) };
}

/** What a column shows, the oldest row first: each cell's text, class and colour, as in `"HIGH" sev-high amber`. */
async function look(panel: Panel, column: number): Promise<string[]> {
  const [rows, classes, colours] = [await panel.read(), await panel.classes(column), await panel.colours(column)];
  return rows.map((row, n) => `${JSON.stringify(row.cells[column])} ${classes[n]} ${colours[n]}`).reverse();
}

/** Every severity column shows exactly this. */
async function expectSeverities(dashboard: Dashboard, expected: string[]): Promise<void> {
  const { threats, iocs, fims, events } = dashboard.panels;
  expect(await look(threats, 3), 'severity of the threats').toEqual(expected);
  expect(await look(iocs, 4), 'severity of the IoC matches').toEqual(expected);
  expect(await look(fims, 4), 'severity of the FIM events').toEqual(expected);
  expect(await look(events, 3), 'severity of the security events').toEqual(expected);
}

/** The change column shows exactly this. */
async function expectChanges(dashboard: Dashboard, expected: string[]): Promise<void> {
  expect(await look(dashboard.panels.fims, 2), 'change type of the FIM events').toEqual(expected);
}

/** The rows as stored and nothing but the page's own markup, after the first load and after a refresh. */
async function expectPlain(dashboard: Dashboard, rows: StoredRows, issues: Issues): Promise<void> {
  await dashboard.expectRows(rows);
  await dashboard.expectOnlyTemplateMarkup();
  expect(issues.list()).toEqual([]);

  await dashboard.refresh();
  await dashboard.expectRows(rows);
  await dashboard.expectOnlyTemplateMarkup();
  expect(issues.list()).toEqual([]);
}

const spellings = (word: string) => [
  word,
  word.toUpperCase(),
  word[0].toUpperCase() + word.slice(1),
  Array.from(word, (letter, n) => (n % 2 ? letter.toUpperCase() : letter)).join(''),
];

test('a known severity has its class and colour in any letter case', async ({ dashboard, seed, issues }) => {
  const known = { critical: 'sev-critical red', high: 'sev-high amber', medium: 'sev-medium blue', low: 'sev-low grey' };
  const rows = await seed(withSeverity(Object.keys(known).flatMap(spellings)));
  await dashboard.open();
  await dashboard.signIn();

  await expectSeverities(dashboard, Object.entries(known).flatMap(([word, as]) => spellings(word).map((value) => `"${value}" ${as}`)));
  await expectPlain(dashboard, rows, issues);
});

test('a known change type has its class and colour in any letter case', async ({ dashboard, seed, issues }) => {
  const known = { added: 'change-added green', modified: 'change-modified amber', deleted: 'change-deleted red' };
  const rows = await seed({ fims: Object.keys(known).flatMap(spellings).map((change_type) => ({ change_type })) });
  await dashboard.open();
  await dashboard.signIn();

  await expectChanges(dashboard, Object.entries(known).flatMap(([word, as]) => spellings(word).map((value) => `"${value}" ${as}`)));
  await expectPlain(dashboard, rows, issues);
});

test('an empty severity looks like low, and an empty change type like added', async ({ dashboard, seed, issues }) => {
  const rows = await seed(withValue(['']));
  await dashboard.open();
  await dashboard.signIn();

  await expectSeverities(dashboard, ['"" sev-low grey']);
  await expectChanges(dashboard, ['"" change-added green']);
  await expectPlain(dashboard, rows, issues);
});

// Everything else gets one neutral class, which has no colour of its own.
const UNKNOWN: Record<string, string[]> = {
  'a word that is not on the list': [
    'informational', 'info', 'warning', 'emergency', 'none', 'unknown', 'other', 'renamed', 'hig', 'highest', 'sev-high', 'change-added',
  ],
  // A name every object has would be found in a plain object used as a table.
  'a name that every JavaScript object knows': [
    'constructor', '__proto__', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', '__defineGetter__', '__lookupSetter__', 'prototype', 'length',
  ],
  'a known word with something attached': [' ', '\t', '\n', '\r', '\u00a0', '"', "'", '<', '>', '&', '/', '\\', '=', '-', ';', '\u0307'].flatMap(
    (extra) => [`high${extra}`, `${extra}high`, `added${extra}`],
  ),
  'any known word with something before or after it': ['critical', 'high', 'medium', 'low', 'added', 'modified', 'deleted'].flatMap(
    (word) => [`${word}"`, `"${word}`, `${word} x`, `x ${word}`],
  ),
  'markup and character references': ['<b>x</b>', '<<b>x</b>', '&lt;b&gt;', '&amp;lt;'],
  // Without the zero byte, which PostgreSQL does not store.
  'all of ASCII, 16 characters at a time': String.fromCharCode(...Array.from({ length: 127 }, (_, n) => n + 1)).match(/[^]{1,16}/g) ?? [],
};

for (const [what, values] of Object.entries(UNKNOWN)) {
  test(`one neutral class and no colour for ${what}`, async ({ dashboard, seed, issues }) => {
    const rows = await seed(withValue(values));
    await dashboard.open();
    await dashboard.signIn();

    // The HTML parser turns a carriage return into a line feed.
    const shown = values.map((value) => JSON.stringify(value.replace(/\r/g, '\n')));
    await expectSeverities(dashboard, shown.map((text) => `${text} sev-other plain`));
    await expectChanges(dashboard, shown.map((text) => `${text} change-other plain`));
    await expectPlain(dashboard, rows, issues);
  });
}
