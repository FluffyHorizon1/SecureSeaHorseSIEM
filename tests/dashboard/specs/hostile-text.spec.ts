// Text from the database is shown as text.
//
// Every text column the dashboard shows can hold whatever an endpoint sent:
// a log line, a file path, an IoC value. Each case below stores one hostile
// value in all of those columns at once (inside what each column can hold)
// and checks that the page shows it as the characters it is:
//
//   - the cell's text is the stored value, cut where the page cuts it;
//   - the title attribute holds the whole value;
//   - the row has the elements and attributes of the page's template, and
//     the document has no element, attribute or script the page did not write;
//   - the rows before and after it, and the other panels, are all there;
//   - nothing ran: no dialog, no request, no console error.
//
// severity and change_type are not covered here. The page also uses those two
// to choose a class, which is what class-names.spec.ts is about.

import { expect, test } from '../support/fixtures';
import { COLUMN_LENGTH } from '../support/rows';

// Short enough for the narrowest columns, which hold 32 characters. (The
// database refuses a row with a value that is too long, and the test fails.)
const HOSTILE: Record<string, string> = {
  'a script element': '<script>alert(1)</script>',
  'an image with an error handler': '<img src=x onerror=alert(1)>',
  'an svg with a load handler': '<svg onload=alert(1)>',
  'a link with a script address': '<a href=javascript:alert()>x</a>',
  'closing tags that would leave the table': '</td></tr></tbody></table><p>',
  'a double quote that would end an attribute': '" onmouseover="alert(1)',
  'a single quote that would end an attribute': "' onfocus='alert(1)' x='",
  'a quote, then a tag': '"><iframe src=/api/stats>',
  'character references': '&lt;b&gt;&amp;&#60;i&#62;&quot;',
  'every character the page escapes': '&<>"\'`=/ ${alert(1)} {{7*7}}',
  'a comment and a CDATA opener': '<!-- --!><![CDATA[<b>]]>',
  'control characters': 'a\tb\nc\rd\r\ne\u0001f\u001fg\u007fh\u0085i\u2028j\u2029k',
  'a right-to-left override': 'report\u202Efdp.exe',
  'characters outside the basic plane': '<b>\u{1F40E}\u{20BB7}</b>',
};

// As long as a column allows, so that the page's cut lands inside a tag, an
// attribute or a character reference.
const filled = (unit: string) => (length: number) => unit.repeat(Math.ceil(length / unit.length)).slice(0, length);
const LONGEST: Record<string, (length: number) => string> = {
  'full of tags': filled('<img src=x onerror=alert(1)>'),
  'full of quotes and character references': filled('"\'&quot;&#39;&lt;`'),
  'full of characters beyond ASCII': filled('<b>\u65e5\u672c\u8a9e"\u00e9\u2019&'),
};

type Fill = (length: number) => string;

function hostileRows(value: Fill) {
  const { threats, iocs, fims, events } = COLUMN_LENGTH;
  return {
    // A plain row before and after the hostile one: a value that broke out
    // of its cell would swallow or shift its neighbours.
    threats: [
      { device_id: 1101 },
      { device_id: 1102, category: value(threats.category), mitre_id: value(threats.mitre_id), description: value(threats.description) },
      { device_id: 1103 },
    ],
    iocs: [
      { device_id: 1201 },
      { device_id: 1202, ioc_type: value(iocs.ioc_type), ioc_value: value(iocs.ioc_value), feed_source: value(iocs.feed_source) },
      { device_id: 1203 },
    ],
    fims: [
      { device_id: 1301 },
      { device_id: 1302, file_path: value(fims.file_path), mitre_id: value(fims.mitre_id) },
      { device_id: 1303 },
    ],
    events: [
      { device_id: 1401 },
      { device_id: 1402, rule_name: value(events.rule_name), matched_text: value(events.matched_text) },
      { device_id: 1403 },
    ],
  };
}

for (const [what, value] of Object.entries(HOSTILE)) {
  test(`shown as text: ${what}`, async ({ dashboard, seed, issues }) => {
    const rows = await seed(hostileRows(() => value));
    await dashboard.open();
    await dashboard.signIn();

    await dashboard.expectRows(rows);
    await dashboard.expectOnlyTemplateMarkup();
    expect(issues.list()).toEqual([]);

    // The same after the page has drawn the rows a second time.
    await dashboard.refresh();
    await dashboard.expectRows(rows);
    await dashboard.expectOnlyTemplateMarkup();
    expect(issues.list()).toEqual([]);
  });
}

for (const [what, value] of Object.entries(LONGEST)) {
  test(`shown as text: the longest value a column takes, ${what}`, async ({ dashboard, seed, issues }) => {
    const rows = await seed(hostileRows(value));
    await dashboard.open();
    await dashboard.signIn();

    // Spelled out for the description: 60 characters in the cell, all 512 in
    // the title.
    const threat = (await dashboard.panels.threats.read())[1];
    expect(threat.cells[5]).toBe(value(512).slice(0, 60));
    expect(threat.titles[5]).toBe(value(512));
    await dashboard.expectRows(rows);
    await dashboard.expectOnlyTemplateMarkup();
    expect(issues.list()).toEqual([]);
  });
}
