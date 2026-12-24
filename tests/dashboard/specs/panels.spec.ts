// What the four panels and the stats cards show for what is in the database.

import { cardsFor, PANEL_NAMES, PANELS } from '../support/dashboard';
import { expect, test } from '../support/fixtures';

test('each panel lists its own rows, newest first, and counts them in its badge', async ({ dashboard, seed, issues }) => {
  const rows = await seed({
    threats: [
      { device_id: 1101, category: 'port_scan', severity: 'low', mitre_id: 'T1046', description: 'Port scan from 198.51.100.7' },
      { device_id: 1102, category: 'brute_force', severity: 'high', mitre_id: 'T1110', description: 'Password guessing against host-a.lab.test' },
      { device_id: 1103, category: 'exfiltration', severity: 'critical', mitre_id: 'T1041', description: 'Large upload to 203.0.113.80' },
    ],
    iocs: [
      { device_id: 1201, ioc_type: 'ip', ioc_value: '203.0.113.66', severity: 'high', feed_source: 'lab-feed-a' },
      { device_id: 1202, ioc_type: 'domain', ioc_value: 'c2.example.invalid', severity: 'critical', feed_source: 'lab-feed-b' },
    ],
    fims: [
      { device_id: 1301, change_type: 'added', file_path: '/opt/lab.test/new.bin', severity: 'medium', mitre_id: 'T1105' },
      { device_id: 1302, change_type: 'modified', file_path: '/etc/lab.test/app.conf', severity: 'high', mitre_id: 'T1565.001' },
      { device_id: 1303, change_type: 'deleted', file_path: '/var/log/lab.test/audit.log', severity: 'critical', mitre_id: 'T1070.004' },
      { device_id: 1304, change_type: 'modified', file_path: '/etc/lab.test/hosts', severity: 'low', mitre_id: 'T1565.001' },
    ],
    events: [
      { device_id: 1401, rule_name: 'ssh_failed_password', severity: 'medium', matched_text: 'Failed password for lab from 203.0.113.9 port 50022 ssh2' },
    ],
  });
  await dashboard.open();
  await dashboard.signIn();

  await dashboard.expectRows(rows);
  // Spelled out for one panel: the last row inserted is on top.
  expect((await dashboard.panels.threats.read()).map((row) => row.cells.slice(1))).toEqual([
    ['1103', 'exfiltration', 'critical', 'T1041', 'Large upload to 203.0.113.80'],
    ['1102', 'brute_force', 'high', 'T1110', 'Password guessing against host-a.lab.test'],
    ['1101', 'port_scan', 'low', 'T1046', 'Port scan from 198.51.100.7'],
  ]);
  await expect(dashboard.panels.threats.badge).toHaveText('3');
  await expect(dashboard.panels.iocs.badge).toHaveText('2');
  await expect(dashboard.panels.fims.badge).toHaveText('4');
  await expect(dashboard.panels.events.badge).toHaveText('1');
  await dashboard.expectOnlyTemplateMarkup();
  expect(issues.list()).toEqual([]);
});

test('the four panels have their headings and column titles', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.signIn();

  await expect(dashboard.page.getByRole('heading', { level: 2 })).toHaveText(PANEL_NAMES.map((name) => PANELS[name].heading));
  for (const name of PANEL_NAMES) await expect(dashboard.panels[name].columnTitles, name).toHaveText(PANELS[name].columns);
  expect(issues.list()).toEqual([]);
});

test('severities and kinds of change have their colours, in any letter case', async ({ dashboard, seed, issues }) => {
  const severities = ['critical', 'High', 'MEDIUM', 'low'].map((severity) => ({ severity }));
  const rows = await seed({
    threats: severities,
    iocs: severities,
    fims: [...severities, { change_type: 'added' }, { change_type: 'Modified' }, { change_type: 'DELETED' }],
    events: severities,
  });
  await dashboard.open();
  await dashboard.signIn();

  await dashboard.expectRows(rows);
  // Newest first, so the other way round.
  const coloured = ['grey', 'blue', 'amber', 'red'];
  expect(await dashboard.panels.threats.colours(3)).toEqual(coloured);
  expect(await dashboard.panels.iocs.colours(4)).toEqual(coloured);
  expect((await dashboard.panels.fims.colours(4)).slice(3)).toEqual(coloured);
  expect((await dashboard.panels.fims.colours(2)).slice(0, 3)).toEqual(['red', 'amber', 'green']);
  expect(await dashboard.panels.events.colours(3)).toEqual(coloured);
  expect(issues.list()).toEqual([]);
});

test('with empty tables each panel says so and every count is zero', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.signIn();

  await dashboard.expectRows({ threats: [], iocs: [], fims: [], events: [] });
  // Spelled out:
  expect((await dashboard.panels.threats.read())[0].cells).toEqual(['No threats detected']);
  expect((await dashboard.panels.iocs.read())[0].cells).toEqual(['No IoC matches']);
  expect((await dashboard.panels.fims.read())[0].cells).toEqual(['No FIM events']);
  expect((await dashboard.panels.events.read())[0].cells).toEqual(['No security events']);
  for (const name of PANEL_NAMES) await expect(dashboard.panels[name].badge, name).toHaveText('0');
  const cards = await dashboard.cards();
  expect(cards.slice(1, 4)).toEqual([
    { label: 'Threats', value: '0', sub: 'detected', colour: 'green' },
    { label: 'IoC Hits', value: '0', sub: 'feed matches', colour: 'green' },
    { label: 'FIM Changes', value: '0', sub: 'file integrity', colour: 'green' },
  ]);
  await dashboard.expectOnlyTemplateMarkup();
  expect(issues.list()).toEqual([]);
});

test('a long value is cut in its cell and whole in the title', async ({ dashboard, seed, issues }) => {
  // The page shows the first 60 characters of a description, 40 of an IoC
  // value, 50 of a file path and 50 of a match. Each column gets a value one
  // character too long, one that just fits, and the longest the column takes.
  const long = (keep: number, length: number) => 'k'.repeat(keep) + 'x'.repeat(length - keep);
  const rows = await seed({
    threats: [{ description: long(60, 512) }, { description: long(60, 60) }, { description: long(60, 61) }],
    iocs: [{ ioc_value: long(40, 256) }, { ioc_value: long(40, 40) }, { ioc_value: long(40, 41) }],
    fims: [{ file_path: long(50, 512) }, { file_path: long(50, 50) }, { file_path: long(50, 51) }],
    events: [{ matched_text: long(50, 512) }, { matched_text: long(50, 50) }, { matched_text: long(50, 51) }],
  });
  await dashboard.open();
  await dashboard.signIn();

  const expectCut = async (name: 'threats' | 'iocs' | 'fims' | 'events', column: number, keep: number, longest: number) => {
    const shown = await dashboard.panels[name].read();
    // Newest first: one too long, just fits, the longest.
    expect(shown.map((row) => row.cells[column]), `${name}: cell text`).toEqual(['k'.repeat(keep), 'k'.repeat(keep), 'k'.repeat(keep)]);
    expect(shown.map((row) => row.titles[column]), `${name}: title`).toEqual([long(keep, keep + 1), long(keep, keep), long(keep, longest)]);
  };
  await expectCut('threats', 5, 60, 512);
  await expectCut('iocs', 3, 40, 256);
  await expectCut('fims', 3, 50, 512);
  await expectCut('events', 4, 50, 512);
  await dashboard.expectRows(rows);
  expect(issues.list()).toEqual([]);
});

test('the time shown comes from timestamp_ms', async ({ dashboard, seed, issues }) => {
  // The seeder stamps received_at at 09:00 and later; none of these is that.
  const rows = await seed({
    threats: [{ timestamp_ms: Date.UTC(2026, 5, 30, 23, 59, 58) }, { timestamp_ms: Date.UTC(2024, 1, 29, 0, 0, 5) }],
    iocs: [{ timestamp_ms: Date.UTC(2026, 0, 15, 13, 7, 9) }],
    fims: [{ timestamp_ms: Date.UTC(2025, 11, 31, 12, 0, 0) }],
    // A row without a time of its own shows a dash.
    events: [{ timestamp_ms: 0 }, { timestamp_ms: Date.UTC(2026, 0, 15, 4, 5, 6) }],
  });
  await dashboard.open();
  await dashboard.signIn();

  const times = async (name: 'threats' | 'iocs' | 'fims' | 'events') => (await dashboard.panels[name].read()).map((row) => row.cells[0]);
  expect(await times('threats')).toEqual(['00:00:05', '23:59:58']);
  expect(await times('iocs')).toEqual(['13:07:09']);
  expect(await times('fims')).toEqual(['12:00:00']);
  expect(await times('events')).toEqual(['04:05:06', '-']);
  await dashboard.expectRows(rows);
  expect(issues.list()).toEqual([]);
});

test('a value the database does not have is an empty cell', async ({ dashboard, seed, issues }) => {
  const rows = await seed({
    threats: [{ mitre_id: null, description: null }],
    iocs: [{ feed_source: null }],
    fims: [{ mitre_id: null }],
    events: [{ matched_text: null }],
  });
  await dashboard.open();
  await dashboard.signIn();

  const threat = (await dashboard.panels.threats.read())[0];
  expect([threat.cells[4], threat.cells[5], threat.titles[5]]).toEqual(['', '', '']);
  expect((await dashboard.panels.iocs.read())[0].cells[5]).toBe('');
  expect((await dashboard.panels.fims.read())[0].cells[5]).toBe('');
  const event = (await dashboard.panels.events.read())[0];
  expect([event.cells[4], event.titles[4]]).toEqual(['', '']);
  await dashboard.expectRows(rows);
  expect(issues.list()).toEqual([]);
});

test('a panel shows the 50 newest rows, the Threats card counts them all', async ({ dashboard, seed, issues }) => {
  const rows = await seed({ threats: Array.from({ length: 53 }, (_, n) => ({ device_id: 5000 + n })) });
  await dashboard.open();
  await dashboard.signIn();

  const shown = await dashboard.panels.threats.read();
  expect(shown.map((row) => row.cells[1])).toEqual(Array.from({ length: 50 }, (_, n) => String(5052 - n)));
  await expect(dashboard.panels.threats.badge).toHaveText('50');
  expect((await dashboard.cards())[1]).toEqual({ label: 'Threats', value: '53', sub: 'detected', colour: 'red' });
  await dashboard.expectRows({ threats: rows.threats.slice(3), iocs: [], fims: [], events: [] });
  expect(issues.list()).toEqual([]);
});

test('the stats cards show the counts the server reports', async ({ dashboard, seed, issues }) => {
  await seed({ threats: [{}, {}, {}], iocs: [{}, {}], fims: [{}], events: [{}, {}, {}, {}] });
  await dashboard.open();
  await dashboard.signIn();

  // What the server reported to this page, and that it counted the tables.
  const stats = await dashboard.serverStats();
  expect(stats).toMatchObject({ total_threats: 3, total_ioc_hits: 2, total_fim_changes: 1, total_events: 4 });
  const cards = await dashboard.cards();
  expect(cards).toEqual(cardsFor(stats));
  // Spelled out for the counts that come from the tables:
  expect(cards.slice(1, 4)).toEqual([
    { label: 'Threats', value: '3', sub: 'detected', colour: 'red' },
    { label: 'IoC Hits', value: '2', sub: 'feed matches', colour: 'amber' },
    { label: 'FIM Changes', value: '1', sub: 'file integrity', colour: 'amber' },
  ]);
  expect(cards.map((card) => card.label)).toEqual([
    'Fleet Online', 'Threats', 'IoC Hits', 'FIM Changes', 'Blocked IPs', 'Net Findings', 'IR Actions', 'Uptime',
  ]);
  expect(issues.list()).toEqual([]);
});

test('each stats card shows its own number from the /api/stats answer', async ({ dashboard, issues }) => {
  // A quiet test server reports zero for most of its counters, which would
  // not tell one card from another. Here the page is handed an answer with a
  // different number in every field it reads.
  await dashboard.open();
  await dashboard.signIn();
  await dashboard.replaceAnswer('/api/stats', {
    fleet_online: 7, fleet_total: 9, devices_online: 5, total_threats: 11, total_ioc_hits: 12, total_fim_changes: 13,
    ir_blocked_ips: 14, ir_quarantined: 15, net_findings: 16, ir_actions_executed: 17, ir_incidents: 18,
    uptime_hours: 19, api_requests: 20, total_events: 21,
  });
  await dashboard.refresh();

  expect(await dashboard.cards()).toEqual([
    { label: 'Fleet Online', value: '7', sub: 'of 9 devices', colour: 'blue' },
    { label: 'Threats', value: '11', sub: 'detected', colour: 'red' },
    { label: 'IoC Hits', value: '12', sub: 'feed matches', colour: 'amber' },
    { label: 'FIM Changes', value: '13', sub: 'file integrity', colour: 'amber' },
    { label: 'Blocked IPs', value: '14', sub: '15 quarantined', colour: 'amber' },
    { label: 'Net Findings', value: '16', sub: 'deep inspection', colour: 'amber' },
    { label: 'IR Actions', value: '17', sub: '18 incidents', colour: 'blue' },
    { label: 'Uptime', value: '19h', sub: '20 API reqs', colour: 'blue' },
  ]);

  // With no fleet count the card falls back to devices_online, and a card
  // whose number is zero is green.
  await dashboard.replaceAnswer('/api/stats', { fleet_online: 0, fleet_total: 0, devices_online: 5 });
  await dashboard.refresh();

  expect(await dashboard.cards()).toEqual([
    { label: 'Fleet Online', value: '5', sub: 'of 0 devices', colour: 'blue' },
    { label: 'Threats', value: '0', sub: 'detected', colour: 'green' },
    { label: 'IoC Hits', value: '0', sub: 'feed matches', colour: 'green' },
    { label: 'FIM Changes', value: '0', sub: 'file integrity', colour: 'green' },
    { label: 'Blocked IPs', value: '0', sub: '0 quarantined', colour: 'green' },
    { label: 'Net Findings', value: '0', sub: 'deep inspection', colour: 'green' },
    { label: 'IR Actions', value: '0', sub: '0 incidents', colour: 'blue' },
    { label: 'Uptime', value: '0h', sub: '0 API reqs', colour: 'blue' },
  ]);
  await dashboard.expectOnlyTemplateMarkup();
  expect(issues.list()).toEqual([]);
});
