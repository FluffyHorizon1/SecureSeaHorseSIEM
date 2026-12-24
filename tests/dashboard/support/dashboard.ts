// The dashboard page as a test sees it: opening it, signing in, reading the
// four panels and the stats cards, moving its clock to the next refresh, and
// saying what a correct page looks like for a given set of rows.

import { expect, type Locator, type Page, type Request } from '@playwright/test';

import { type FimEvent, type IocMatch, newestFirst, type SecurityEvent, type StoredRows, type Threat } from './rows';
import type { Credential } from './secrets';

/**
 * The page's clock is stopped at this instant (10:00:00 UTC) when the page
 * opens, and moves only when a test moves it. With the en-GB locale and the
 * UTC time zone of the Playwright project, the first "Updated" text is
 * therefore "Updated 10:00:00".
 */
export const OPENED_AT = Date.UTC(2026, 0, 15, 10, 0, 0);

/** The page asks the API again this long after the last time. */
export const REFRESH_MS = 15_000;

/** A time of day as the page writes it: toLocaleTimeString() in en-GB and UTC. */
export function shownTime(ms: number): string {
  if (!ms) return '-';
  const at = new Date(ms);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${two(at.getUTCHours())}:${two(at.getUTCMinutes())}:${two(at.getUTCSeconds())}`;
}

/**
 * A stored value as the browser has it after reading the page's markup. The
 * HTML parser turns a carriage return (alone or before a line feed) into a
 * line feed; every other character arrives unchanged.
 */
export function asParsed(value: string | null): string {
  return (value ?? '').replace(/\r\n?/g, '\n');
}

/** The first `count` characters, which is all the page shows of some columns. */
export function cut(value: string | null, count: number): string {
  return (value ?? '').substring(0, count);
}

export type PanelName = 'threats' | 'iocs' | 'fims' | 'events';

export const PANELS: Record<PanelName, { heading: string; columns: string[]; emptyLine: string }> = {
  threats: {
    heading: 'Recent Threats',
    columns: ['Time', 'Device', 'Category', 'Severity', 'MITRE', 'Description'],
    emptyLine: 'No threats detected',
  },
  iocs: {
    heading: 'IoC Matches',
    columns: ['Time', 'Device', 'Type', 'Value', 'Severity', 'Feed'],
    emptyLine: 'No IoC matches',
  },
  fims: {
    heading: 'FIM Events',
    columns: ['Time', 'Device', 'Change', 'File Path', 'Severity', 'MITRE'],
    emptyLine: 'No FIM events',
  },
  events: {
    heading: 'Security Events',
    columns: ['Time', 'Device', 'Rule', 'Severity', 'Match'],
    emptyLine: 'No security events',
  },
};

export const PANEL_NAMES = Object.keys(PANELS) as PanelName[];

/** One table row as shown: the text of each cell and its title attribute (null when it has none). */
export interface ShownRow {
  cells: string[];
  titles: (string | null)[];
}

/** What the page shows for a stored row. */
export const shown = {
  threats: (row: Threat): ShownRow => ({
    cells: [
      shownTime(row.timestamp_ms),
      String(row.device_id),
      asParsed(row.category),
      asParsed(row.severity),
      asParsed(row.mitre_id),
      asParsed(cut(row.description, 60)),
    ],
    titles: [null, null, null, null, null, asParsed(row.description)],
  }),
  iocs: (row: IocMatch): ShownRow => ({
    cells: [
      shownTime(row.timestamp_ms),
      String(row.device_id),
      asParsed(row.ioc_type),
      asParsed(cut(row.ioc_value, 40)),
      asParsed(row.severity),
      asParsed(row.feed_source),
    ],
    titles: [null, null, null, asParsed(row.ioc_value), null, null],
  }),
  fims: (row: FimEvent): ShownRow => ({
    cells: [
      shownTime(row.timestamp_ms),
      String(row.device_id),
      asParsed(row.change_type),
      asParsed(cut(row.file_path, 50)),
      asParsed(row.severity),
      asParsed(row.mitre_id),
    ],
    titles: [null, null, null, asParsed(row.file_path), null, null],
  }),
  events: (row: SecurityEvent): ShownRow => ({
    cells: [
      shownTime(row.timestamp_ms),
      String(row.device_id),
      asParsed(row.rule_name),
      asParsed(row.severity),
      asParsed(cut(row.matched_text, 50)),
    ],
    titles: [null, null, null, null, asParsed(row.matched_text)],
  }),
};

/**
 * The classes a severity cell and a change cell can have. There are no
 * others: a value the page does not know gets the last one of its list.
 */
export const SEVERITY_CLASSES = ['sev-critical', 'sev-high', 'sev-medium', 'sev-low', 'sev-other'];
export const CHANGE_CLASSES = ['change-added', 'change-modified', 'change-deleted', 'change-other'];

/** The class of a severity cell. Letter case does not matter, and an empty severity counts as low. */
export function severityClass(severity: string): string {
  const name = `sev-${(severity || 'low').toLowerCase()}`;
  return SEVERITY_CLASSES.includes(name) ? name : 'sev-other';
}

/** The class of a change cell. Letter case does not matter, and an empty change type counts as added. */
export function changeClass(changeType: string): string {
  const name = `change-${(changeType || 'added').toLowerCase()}`;
  return CHANGE_CLASSES.includes(name) ? name : 'change-other';
}

/**
 * The elements and attributes the page's template writes for a row of each
 * panel, in the form Panel.outline() reports them: the tag, its attribute
 * names in alphabetical order (with the value for class and colspan), and its
 * child elements in brackets. Anything else in a row was not written by the
 * template. "sev-*" and "change-*" stand for a class of the lists above.
 */
export const ROW_OUTLINE: Record<PanelName, string> = {
  threats: 'tr(td,td,td,td[class="sev-*"],td[class="mitre"],td[title])',
  iocs: 'tr(td,td,td(span[class="tag"]),td[title],td[class="sev-*"],td)',
  fims: 'tr(td,td,td[class="change-*"],td[title],td[class="sev-*"],td[class="mitre"])',
  events: 'tr(td,td,td,td[class="sev-*"],td[title])',
};

/** The outline of one row, with the classes that go with its severity and change type. */
export const outlineOf = {
  threats: (row: Threat) => ROW_OUTLINE.threats.replace('sev-*', severityClass(row.severity)),
  iocs: (row: IocMatch) => ROW_OUTLINE.iocs.replace('sev-*', severityClass(row.severity)),
  fims: (row: FimEvent) =>
    ROW_OUTLINE.fims.replace('change-*', changeClass(row.change_type)).replace('sev-*', severityClass(row.severity)),
  events: (row: SecurityEvent) => ROW_OUTLINE.events.replace('sev-*', severityClass(row.severity)),
  emptyLine: (panel: PanelName) => `tr(td[class="empty"][colspan="${PANELS[panel].columns.length}"])`,
};

/** An outline as in ROW_OUTLINE: a class that is on one of the two lists becomes "sev-*" or "change-*". */
export function withAnyClass(outline: string): string {
  return outline.replace(/"(sev|change)-[^"]*"/g, (quoted, list: string) =>
    [...SEVERITY_CLASSES, ...CHANGE_CLASSES].includes(quoted.slice(1, -1)) ? `"${list}-*"` : quoted,
  );
}

/** Every element the page's template can produce. */
export const TEMPLATE_ELEMENTS = [
  'body', 'button', 'div', 'h1', 'h2', 'head', 'html', 'input', 'meta', 'script', 'span', 'style',
  'table', 'tbody', 'td', 'th', 'thead', 'title', 'tr',
];

/** Every attribute the page's template (and its own script) can produce. */
export const TEMPLATE_ATTRIBUTES = [
  'autofocus', 'charset', 'class', 'colspan', 'content', 'id', 'lang', 'name', 'onclick', 'placeholder',
  'style', 'title', 'type',
];

/** Every class name the page's template (and its own script) can produce. */
export const TEMPLATE_CLASSES = [
  'badge', 'container', 'critical', 'dot', 'empty', 'error', 'green', 'info', 'label', 'login-box', 'login-overlay',
  'mitre', 'ok', 'panel', 'panel-body', 'panel-header', 'panels', 'red', 'stat-card', 'stats-row', 'status', 'sub',
  'tag', 'topbar', 'value', 'warn', ...SEVERITY_CLASSES, ...CHANGE_CLASSES,
];

/** The page's signal colours and that of plain text in a table, as getComputedStyle() reports them. */
export const COLOUR = {
  red: 'rgb(248, 81, 73)',
  amber: 'rgb(210, 153, 34)',
  green: 'rgb(63, 185, 80)',
  blue: 'rgb(88, 166, 255)',
  grey: 'rgb(139, 148, 158)',
  plain: 'rgb(201, 209, 217)',
} as const;

/** The name of a colour above, or the value itself for any other. */
function colourName(value: string): string {
  return Object.entries(COLOUR).find(([, known]) => known === value)?.[0] ?? value;
}

export interface StatCard {
  label: string;
  value: string;
  sub: string;
  /** The colour of the value: red, amber, green or blue. */
  colour: string;
}

/** The eight cards the page draws for an /api/stats answer. */
export function cardsFor(stats: Record<string, number | undefined>): StatCard[] {
  const n = (value: number | undefined) => value || 0;
  const alarm = (value: number | undefined, colour: string) => (n(value) > 0 ? colour : 'green');
  return [
    { label: 'Fleet Online', value: String(stats.fleet_online || stats.devices_online || 0), sub: `of ${n(stats.fleet_total)} devices`, colour: 'blue' },
    { label: 'Threats', value: String(n(stats.total_threats)), sub: 'detected', colour: alarm(stats.total_threats, 'red') },
    { label: 'IoC Hits', value: String(n(stats.total_ioc_hits)), sub: 'feed matches', colour: alarm(stats.total_ioc_hits, 'amber') },
    { label: 'FIM Changes', value: String(n(stats.total_fim_changes)), sub: 'file integrity', colour: alarm(stats.total_fim_changes, 'amber') },
    { label: 'Blocked IPs', value: String(n(stats.ir_blocked_ips)), sub: `${n(stats.ir_quarantined)} quarantined`, colour: alarm(stats.ir_blocked_ips, 'amber') },
    { label: 'Net Findings', value: String(n(stats.net_findings)), sub: 'deep inspection', colour: alarm(stats.net_findings, 'amber') },
    { label: 'IR Actions', value: String(n(stats.ir_actions_executed)), sub: `${n(stats.ir_incidents)} incidents`, colour: 'blue' },
    { label: 'Uptime', value: `${n(stats.uptime_hours)}h`, sub: `${n(stats.api_requests)} API reqs`, colour: 'blue' },
  ];
}

/** The five requests of one refresh. */
export const REFRESH_CALLS = [
  'GET /api/stats',
  'GET /api/threats?limit=50',
  'GET /api/ioc?limit=50',
  'GET /api/fim?limit=50',
  'GET /api/events?limit=50',
];

/** A request the page made to the API, and whether it carried this run's credential. */
export interface ApiCall {
  /** Method and address, for example "GET /api/fim?limit=50". */
  call: string;
  /** "right": the credential of this run. "other": some other value. "none": no Authorization header. */
  credential: 'right' | 'other' | 'none';
}

const byCall = (a: ApiCall, b: ApiCall) => a.call.localeCompare(b.call);

/** These requests, each with this run's credential, as takeApiCalls() lists them. */
export function signedIn(calls: string[]): ApiCall[] {
  return calls.map((call): ApiCall => ({ call, credential: 'right' })).sort(byCall);
}

/** The elements and attributes of an element's children, in the form described at ROW_OUTLINE. */
function childOutlines(parent: Locator): Promise<string[]> {
  return parent.evaluate((element) => {
    const outline = (child: Element): string => {
      const attributes = Array.from(child.attributes, (attribute) =>
        attribute.name === 'class' || attribute.name === 'colspan'
          ? `[${attribute.name}="${attribute.value}"]`
          : `[${attribute.name}]`,
      );
      const children = Array.from(child.children, outline);
      return child.localName + attributes.sort().join('') + (children.length ? `(${children.join(',')})` : '');
    };
    return Array.from(element.children, outline);
  });
}

export class Panel {
  /** The number in the panel's header. */
  readonly badge: Locator;
  readonly columnTitles: Locator;
  readonly rows: Locator;
  private readonly body: Locator;

  constructor(
    readonly name: PanelName,
    page: Page,
  ) {
    // Found by its heading, the way a reader finds it, and not by an id.
    const root = page.locator('div.panel').filter({
      has: page.getByRole('heading', { name: PANELS[name].heading, exact: true }),
    });
    this.badge = root.locator('.panel-header .badge');
    this.columnTitles = root.locator('thead th');
    this.body = root.locator('tbody');
    this.rows = this.body.locator('> tr');
  }

  /** Whatever stands in the table but in no cell: text between the rows or the cells, and comments. */
  outsideCells(): Promise<string> {
    return this.body.evaluate((body) =>
      [body, ...Array.from(body.children)]
        .flatMap((element) => Array.from(element.childNodes))
        .filter((node) => node.nodeType !== Node.ELEMENT_NODE)
        .map((node) => node.textContent)
        .join(''),
    );
  }

  /** The rows as shown, top to bottom. */
  read(): Promise<ShownRow[]> {
    return this.body.evaluate((body) =>
      Array.from(body.children, (row) => ({
        cells: Array.from(row.children, (cell) => cell.textContent ?? ''),
        titles: Array.from(row.children, (cell) => cell.getAttribute('title')),
      })),
    );
  }

  /** The elements and attributes of each row; see ROW_OUTLINE. */
  outline(): Promise<string[]> {
    return childOutlines(this.body);
  }

  /** The class attribute of one column's cells, top to bottom (null for none). Columns count from 0. */
  classes(column: number): Promise<(string | null)[]> {
    return this.body.evaluate((body, at) => Array.from(body.children, (row) => row.children[at].getAttribute('class')), column);
  }

  /** The text colour of one column's cells, top to bottom. Columns count from 0. */
  async colours(column: number): Promise<string[]> {
    const values = await this.body.evaluate(
      (body, at) => Array.from(body.children, (row) => getComputedStyle(row.children[at]).color),
      column,
    );
    return values.map(colourName);
  }
}

export class Dashboard {
  readonly loginBox: Locator;
  readonly tokenField: Locator;
  readonly signInButton: Locator;
  readonly loginError: Locator;
  readonly app: Locator;
  readonly statusDot: Locator;
  readonly statusText: Locator;
  readonly updatedText: Locator;
  readonly statsRow: Locator;
  readonly panels: Record<PanelName, Panel>;

  private pageTime = OPENED_AT;
  private readonly calls: ApiCall[] = [];
  private readonly addresses: string[] = [];
  private latestStats: Promise<Record<string, number>> | undefined;
  private probeInstalled = false;
  private cutOff: ((url: URL) => boolean) | undefined;
  private readonly replaced = new Map<string, (url: URL) => boolean>();

  constructor(
    readonly page: Page,
    private readonly origin: string,
    private readonly credential: Credential,
  ) {
    this.loginBox = page.locator('#login');
    this.tokenField = page.getByPlaceholder('API Token');
    this.signInButton = page.getByRole('button', { name: 'Sign In', exact: true });
    this.loginError = page.locator('#login-error');
    this.app = page.locator('#app');
    this.statusDot = page.locator('#conn-dot');
    this.statusText = page.locator('#conn-text');
    this.updatedText = page.locator('#refresh-text');
    this.statsRow = page.locator('#stats-row');
    this.panels = {
      threats: new Panel('threats', page),
      iocs: new Panel('iocs', page),
      fims: new Panel('fims', page),
      events: new Panel('events', page),
    };
    page.on('request', (request) => this.noteRequest(request));
    page.on('response', (response) => {
      const url = new URL(response.url());
      if (url.origin === this.origin && url.pathname === '/api/stats' && response.ok()) {
        this.latestStats = response.json() as Promise<Record<string, number>>;
        this.latestStats.catch(() => {});
      }
    });
  }

  private noteRequest(request: Request): void {
    const address = request.url();
    this.addresses.push(address);
    const url = new URL(address);
    if (url.origin !== this.origin || !url.pathname.startsWith('/api/')) return;
    const header = request.headers()['authorization'];
    this.calls.push({
      call: `${request.method()} ${url.pathname}${url.search}`,
      credential: header === undefined ? 'none' : this.credential.isBearerOf(header) ? 'right' : 'other',
    });
  }

  /** Opens the page with its clock stopped at OPENED_AT. Nothing is signed in yet. */
  async open(): Promise<void> {
    await this.page.clock.install({ time: OPENED_AT - 60_000 });
    await this.page.clock.pauseAt(OPENED_AT);
    await this.page.goto('/');
  }

  /**
   * Signs in with the credential of this run, by the button or by Enter in
   * the field, and waits until the page has loaded its data once.
   *
   * The credential is typed by Credential.typeInto(), which keeps it out of
   * Playwright's records. While it sits in the visible field this method
   * makes no assertion (a failed one would snapshot the page, field value
   * included), and if the box does not go away it empties the field before
   * it reports the failure. Every step has a limit well below the 30 seconds
   * of a test: when a test runs out of time, Playwright copies the page
   * before the field is empty.
   */
  async signIn(options: { submit?: 'button' | 'enter' } = {}): Promise<void> {
    await this.tokenField.fill('');
    try {
      const answered = this.page.waitForResponse((response) => new URL(response.url()).pathname === '/api/stats', { timeout: 15_000 });
      answered.catch(() => {}); // In case typing or submitting fails first.
      await this.credential.typeInto(this.page);
      if (options.submit === 'enter') await this.tokenField.press('Enter', { timeout: 10_000 });
      else await this.signInButton.click({ timeout: 10_000 });
      const status = (await answered).status();
      if (status !== 200) throw new Error(`The server refused this run's credential (HTTP ${status}).`);
      await this.loginBox.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {
        throw new Error("The server accepted this run's credential, but the page still shows the sign-in box.");
      });
    } finally {
      await this.page
        .evaluate(() => {
          const box = document.getElementById('login');
          const field = document.getElementById('token-input') as HTMLInputElement | null;
          if (box && field && getComputedStyle(box).display !== 'none') field.value = '';
        })
        .catch(() => {});
    }
    await expect(this.updatedText).toHaveText(this.updatedNow());
  }

  /** Types a value that is not a secret (a wrong token) and submits it. */
  async submit(value: string, options: { submit?: 'button' | 'enter' } = {}): Promise<void> {
    await this.tokenField.fill(value);
    if (options.submit === 'enter') await this.tokenField.press('Enter');
    else await this.signInButton.click();
  }

  /**
   * Moves the page's clock on by the time between two refreshes, which makes
   * the page ask the API again. Does not wait for the answer: follow it with
   * an expectation on updatedText or statusText.
   */
  async tick(): Promise<void> {
    await this.page.clock.runFor(REFRESH_MS);
    this.pageTime += REFRESH_MS;
  }

  /** Moves the page's clock on by less than a refresh. */
  async wait(ms: number): Promise<void> {
    await this.page.clock.runFor(ms);
    this.pageTime += ms;
  }

  /** The "Updated ..." text of a refresh that succeeds at the page's current time. */
  updatedNow(): string {
    return `Updated ${shownTime(this.pageTime)}`;
  }

  /** Moves to the next refresh and waits until the page has drawn it. */
  async refresh(): Promise<void> {
    await this.tick();
    await expect(this.updatedText).toHaveText(this.updatedNow());
  }

  /**
   * Moves to the next refresh and waits until the page is done with it,
   * whether it drew the answers or refused them ("Connection lost").
   */
  async refreshAnyway(): Promise<void> {
    // The page writes its status text at the end of every refresh, also when
    // the text stays the same.
    const end = await this.statusText.evaluateHandle((status) => ({
      reached: new Promise<void>((resolve) => new MutationObserver(() => resolve()).observe(status, { childList: true })),
    }));
    await this.tick();
    await end.evaluate(({ reached }) => reached);
  }

  /** The stats cards, left to right. */
  async cards(): Promise<StatCard[]> {
    const cards = await this.statsRow.evaluate((row) =>
      Array.from(row.children, (card) => {
        const text = (part: string) => card.querySelector(part)?.textContent ?? '';
        const value = card.querySelector('.value');
        return { label: text('.label'), value: text('.value'), sub: text('.sub'), colour: value ? getComputedStyle(value).color : '' };
      }),
    );
    return cards.map((card) => ({ ...card, colour: colourName(card.colour) }));
  }

  /** The elements and attributes of each stats card; see ROW_OUTLINE for the form. */
  cardOutlines(): Promise<string[]> {
    return childOutlines(this.statsRow);
  }

  /** The latest /api/stats answer the page received from the server. */
  async serverStats(): Promise<Record<string, number>> {
    if (!this.latestStats) throw new Error('The page has not received an /api/stats answer yet.');
    return this.latestStats;
  }

  /**
   * From now on the page gets this answer to one of its requests, such as
   * "/api/threats", and the server is not asked. An object is sent as JSON, a
   * string as it is. Replace "/api/stats" only after signing in: signing in
   * itself asks it, and that request must reach the server.
   */
  async replaceAnswer(path: string, answer: object | string): Promise<void> {
    await this.restoreAnswer(path);
    const matches = (url: URL) => url.origin === this.origin && url.pathname === path;
    this.replaced.set(path, matches);
    const body = typeof answer === 'string' ? answer : JSON.stringify(answer);
    await this.page.route(matches, (route) => route.fulfill({ contentType: 'application/json', body }));
  }

  /** Lets the server answer this request again. */
  async restoreAnswer(path: string): Promise<void> {
    const matches = this.replaced.get(path);
    if (matches) await this.page.unroute(matches);
    this.replaced.delete(path);
  }

  /**
   * From now on the page's requests to the API fail as they do when the
   * server cannot be reached: all of them, or only those to one path such as
   * "/api/fim". reconnect() lets them through again.
   */
  async disconnect(onlyPath?: string): Promise<void> {
    await this.reconnect();
    this.cutOff = (url) =>
      url.origin === this.origin && (onlyPath ? url.pathname === onlyPath : url.pathname.startsWith('/api/'));
    await this.page.route(this.cutOff, (route) => route.abort('connectionrefused'));
  }

  async reconnect(): Promise<void> {
    if (this.cutOff) await this.page.unroute(this.cutOff);
    this.cutOff = undefined;
  }

  /**
   * The API requests the page has made since the last call, in alphabetical
   * order: the page makes the five of a refresh at the same time.
   */
  takeApiCalls(): ApiCall[] {
    return this.calls.splice(0).sort(byCall);
  }

  /**
   * The panels compared with stored rows, newest first: cells, titles,
   * outline and badge. All four of them unless `panels` names some. With
   * `anyClass`, a severity or change cell may have any class of its list and
   * not only the one that goes with the value.
   */
  async expectRows(rows: StoredRows, options: { panels?: PanelName[]; anyClass?: boolean } = {}): Promise<void> {
    const threats = newestFirst(rows.threats);
    const iocs = newestFirst(rows.iocs);
    const fims = newestFirst(rows.fims);
    const events = newestFirst(rows.events);
    const expected: Record<PanelName, { shown: ShownRow[]; outline: string[] }> = {
      threats: { shown: threats.map(shown.threats), outline: threats.map(outlineOf.threats) },
      iocs: { shown: iocs.map(shown.iocs), outline: iocs.map(outlineOf.iocs) },
      fims: { shown: fims.map(shown.fims), outline: fims.map(outlineOf.fims) },
      events: { shown: events.map(shown.events), outline: events.map(outlineOf.events) },
    };
    const form = options.anyClass ? withAnyClass : (outline: string) => outline;
    for (const name of options.panels ?? PANEL_NAMES) {
      const panel = this.panels[name];
      const want = expected[name];
      if (want.shown.length === 0) {
        want.shown = [{ cells: [PANELS[name].emptyLine], titles: [null] }];
        want.outline = [outlineOf.emptyLine(name)];
        await expect(panel.badge, `${name}: badge`).toHaveText('0');
      } else {
        await expect(panel.badge, `${name}: badge`).toHaveText(String(want.shown.length));
      }
      expect(await panel.read(), `${name}: rows`).toEqual(want.shown);
      expect(await panel.outsideCells(), `${name}: text outside the cells`).toBe('');
      expect((await panel.outline()).map(form), `${name}: elements and attributes of the rows`).toEqual(want.outline.map(form));
    }
  }

  /**
   * The whole document holds nothing the page's own template does not
   * write: no other element, attribute or class name, no event handler but
   * the Sign In button's, no second script, no id used twice.
   */
  async expectOnlyTemplateMarkup(): Promise<void> {
    const found = await this.page.evaluate(() => {
      const elements = new Set<string>();
      const attributes = new Set<string>();
      const classes = new Set<string>();
      const handlers: string[] = [];
      const ids = new Map<string, number>();
      for (const element of Array.from(document.querySelectorAll('*'))) {
        elements.add(element.localName);
        for (const attribute of Array.from(element.attributes)) {
          attributes.add(attribute.name);
          if (attribute.name.startsWith('on')) handlers.push(`${element.localName}[${attribute.name}]`);
        }
        for (const name of Array.from(element.classList)) classes.add(name);
        if (element.id) ids.set(element.id, (ids.get(element.id) ?? 0) + 1);
      }
      return {
        elements: [...elements],
        attributes: [...attributes],
        classes: [...classes],
        handlers,
        repeatedIds: [...ids].filter(([, count]) => count > 1).map(([id]) => id),
        scripts: document.scripts.length,
      };
    });
    expect(found.elements.filter((name) => !TEMPLATE_ELEMENTS.includes(name)), 'elements the template does not write').toEqual([]);
    expect(found.attributes.filter((name) => !TEMPLATE_ATTRIBUTES.includes(name)), 'attributes the template does not write').toEqual([]);
    expect(found.classes.filter((name) => !TEMPLATE_CLASSES.includes(name)), 'class names the template does not write').toEqual([]);
    expect(found.handlers, 'event handler attributes').toEqual(['button[onclick]']);
    expect(found.repeatedIds, 'ids used more than once').toEqual([]);
    expect(found.scripts, 'script elements').toBe(1);
  }

  /**
   * Where the credential can be found once it has been typed, other than in
   * the page's own script variable and the hidden sign-in field: the names of
   * the places, never the credential.
   *
   * The page hands its text and storage to this process through a binding
   * and gets back only names. A page that did leak the credential would have
   * it in the result of a plain evaluate(), and that goes into the trace.
   */
  async credentialPlaces(): Promise<string[]> {
    if (!this.probeInstalled) {
      await this.page.exposeBinding('dashboardTestProbe', (_source, texts: Record<string, string>) =>
        Object.keys(texts).filter((place) => this.credential.isIn(texts[place])),
      );
      this.probeInstalled = true;
    }
    const places: string[] = await this.page.evaluate(() => {
      const dump = (storage: Storage) => JSON.stringify(Object.entries(storage));
      const fields = Array.from(document.querySelectorAll<HTMLInputElement>('input, textarea, select'));
      const probe = (window as unknown as { dashboardTestProbe(texts: Record<string, string>): Promise<string[]> })
        .dashboardTestProbe;
      return probe({
        'the address': location.href,
        'the page text': document.documentElement.innerText,
        'the page markup': document.documentElement.outerHTML,
        'the page title': document.title,
        'another form field': JSON.stringify(fields.filter((field) => field.id !== 'token-input').map((field) => field.value)),
        localStorage: dump(localStorage),
        sessionStorage: dump(sessionStorage),
        'document.cookie': document.cookie,
        'window.name': window.name,
        'the history state': JSON.stringify(history.state),
      });
    });
    if (this.addresses.some((address) => this.credential.isIn(address))) places.push('the address of a request');
    return places;
  }
}
