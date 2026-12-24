// Runs the script of the embedded dashboard page (server/src/dashboard_html.h)
// against a stub page and a stub API. Needs Node only, no packages.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const header = fs.readFileSync(
  path.join(__dirname, '..', 'server', 'src', 'dashboard_html.h'), 'utf8');
const html = header.slice(header.indexOf('R"RAWHTML(') + 10, header.lastIndexOf(')RAWHTML"'));
const script = html.slice(html.indexOf('<script>') + 8, html.lastIndexOf('</script>'));

let failures = 0;
function check(ok, what) {
  console.log((ok ? '  [PASS] ' : '  [FAIL] ') + what);
  if (!ok) failures++;
}

const STATS = { fleet_online: 2, fleet_total: 2, total_threats: 4, db_connected: true };

// A page with the ids of the real one, and an API whose answers a test can set.
function openPage() {
  const elements = {};
  for (const m of html.matchAll(/<[a-z]+[^>]*\bid="([^"]+)"[^>]*>/g)) {
    const cls = /class="([^"]*)"/.exec(m[0]);
    elements[m[1]] = {
      style: {}, value: '', innerHTML: '', textContent: '',
      className: cls ? cls[1] : '', addEventListener() {}, focus() {},
    };
  }
  const page = { elements, timers: new Map(), answers: {}, sent: [], nextTimer: 1 };
  const context = vm.createContext({
    window: { location: { origin: 'http://siem' } },
    document: {
      getElementById(id) {
        if (!elements[id]) throw new Error('no element ' + id);
        return elements[id];
      },
    },
    setInterval(fn) { page.timers.set(page.nextTimer, fn); return page.nextTimer++; },
    clearInterval(id) { page.timers.delete(id); },
    fetch(url, options) {
      const name = url.replace(/^.*\/api\//, '').replace(/\?.*$/, '');
      page.sent.push({ name, auth: options.headers.Authorization });
      const a = page.answers[name] || [200, name === 'stats' ? STATS : []];
      if (a === 'network') return Promise.reject(new TypeError('network'));
      const reply = { ok: a[0] >= 200 && a[0] < 300, status: a[0], json: () => Promise.resolve(a[1]) };
      return page.hold ? page.hold.then(() => reply) : Promise.resolve(reply);
    },
    console,
  });
  vm.runInContext(script, context);
  page.run = (code) => vm.runInContext(code, context);
  page.settle = () => new Promise((resolve) => setTimeout(resolve, 5));
  page.login = async (token) => {
    elements['token-input'].value = token;
    page.run('doLogin()');
    await page.settle();
  };
  page.refresh = async () => { page.run('refresh()'); await page.settle(); };
  page.shown = (id) => elements[id].style.display !== 'none';
  return page;
}

const threat = { timestamp_ms: 1, device_id: 7001, category: 'dga', severity: 'high', description: 'd' };

async function signIn() {
  const p = openPage();
  p.answers.threats = [200, [threat]];
  await p.login('token-1');
  return p;
}

async function main() {
  console.log('test_dashboard');

  {
    const p = await signIn();
    check(!p.shown('login') && p.shown('app'), 'a valid token opens the page');
    check(p.elements['conn-dot'].className === 'dot green', 'the indicator is green');
    check(p.elements['threat-body'].innerHTML.includes('7001'), 'the threat is listed');
    check(p.timers.size === 1, 'one refresh timer runs');
  }

  for (const [label, answer] of [['503', [503, { error: 'database unavailable' }]],
                                 ['500', [500, { error: 'x' }]], ['no network', 'network']]) {
    const p = await signIn();
    p.answers.threats = answer;
    p.answers.stats = [200, { ...STATS, total_threats: 0 }];
    await p.refresh();
    check(p.elements['conn-dot'].className === 'dot red', label + ': the indicator turns red');
    const text = label === '503' ? 'Database not connected' : 'Connection lost';
    check(p.elements['conn-text'].textContent === text, label + ': "' + text + '"');
    check(p.elements['threat-body'].innerHTML.includes('7001'), label + ': the old table stays');
    check(!p.shown('login'), label + ': no login box');
    delete p.answers.stats;
    p.answers.threats = [200, []];
    await p.refresh();
    check(p.elements['conn-dot'].className === 'dot green', label + ': green again afterwards');
    check(p.elements['threat-body'].innerHTML.includes('No threats detected'), label + ': and up to date');
  }

  {
    const p = await signIn();
    for (const name of ['stats', 'threats', 'ioc', 'fim', 'events'])
      p.answers[name] = [401, { error: 'Invalid or missing API token' }];
    await p.refresh();
    check(p.shown('login'), '401: the login box is shown');
    check(p.elements['conn-dot'].className === 'dot red', '401: the indicator is not green');
    check(!p.elements['threat-body'].innerHTML.includes('No threats detected'), '401: not "No threats"');
    p.answers = {};
    await p.login('token-2');
    check(!p.shown('login'), 'signing in again closes the login box');
    check(p.timers.size === 1, 'signing in again does not add a refresh timer');
    check(p.sent[p.sent.length - 1].auth === 'Bearer token-2', 'the new token is used');
  }

  {
    const p = openPage();
    p.elements['token-input'].value = 'token-1';
    p.run('doLogin();doLogin()');
    await p.settle();
    check(p.timers.size === 1, 'a double click on the button starts one refresh timer');
  }

  {
    // The answer to a request sent with the old token arrives after the new
    // login.
    const p = await signIn();
    let release;
    p.hold = new Promise((resolve) => { release = resolve; });
    p.answers.events = [401, {}];
    p.run('refresh()');
    p.hold = null;
    p.answers = {};
    await p.login('token-2');
    release();
    await p.settle();
    check(!p.shown('login'), 'a late 401 for the old token does not sign out the new one');
  }

  {
    const p = await signIn();
    p.answers.stats = [200, { ...STATS, total_threats: 0, db_connected: false }];
    await p.refresh();
    check(p.elements['conn-dot'].className === 'dot red', 'db_connected false: red');
    check(p.elements['conn-text'].textContent !== 'Connected', 'db_connected false: says so');
    check(p.elements['stats-row'].innerHTML.includes('<div class="value">4</div>'),
          'db_connected false: the last totals stay');
    // Rows that waited are being stored: the lists are not up to date yet.
    p.answers.stats = [200, { ...STATS, db_rows_queued: 1234, db_queue_oldest_s: 95 }];
    await p.refresh();
    check(p.elements['conn-dot'].className === 'dot yellow', 'rows waiting: yellow');
    check(p.elements['conn-text'].textContent.includes('1234 rows waiting'), 'rows waiting: says how many');
    p.answers.stats = [200, { ...STATS, db_rows_queued: 1, db_queue_oldest_s: 11 }];
    await p.refresh();
    check(p.elements['conn-dot'].className === 'dot yellow', 'one row waiting for 11 seconds: yellow');
    p.answers.stats = [200, { ...STATS, db_rows_queued: 5000, db_queue_oldest_s: 1 }];
    await p.refresh();
    check(p.elements['conn-dot'].className === 'dot green', 'rows on their way: green');
    p.answers.stats = [200, { ...STATS, db_connected: false, db_rows_queued: 1234, db_queue_oldest_s: 95 }];
    await p.refresh();
    check(p.elements['conn-dot'].className === 'dot red', 'rows waiting and no database: red');
    // db_enabled = false: the server leaves the field out.
    const { db_connected, ...csvOnly } = STATS;
    check(db_connected === true, 'fixture');
    p.answers.stats = [200, csvOnly];
    await p.refresh();
    check(p.elements['conn-dot'].className === 'dot green', 'no database configured: green');
  }

  {
    // severity and change_type end up in a class attribute.
    const p = await signIn();
    const bad = 'x" onmouseover="alert(1)';
    for (const v of ['critical', 'high', 'medium', 'low'])
      check(p.run('sevClass(' + JSON.stringify(v) + ')') === 'sev-' + v, 'severity ' + v);
    check(p.run('sevClass("Critical")') === 'sev-critical', 'severity in capitals');
    for (const v of ['added', 'modified', 'deleted'])
      check(p.run('changeClass(' + JSON.stringify(v) + ')') === 'change-' + v, 'change ' + v);
    for (const v of [bad, 'constructor', '', null]) {
      check(p.run('sevClass(' + JSON.stringify(v) + ')') === '', 'no severity class for ' + v);
      check(p.run('changeClass(' + JSON.stringify(v) + ')') === '', 'no change class for ' + v);
    }
    p.answers = {
      threats: [200, [{ ...threat, severity: bad }]],
      ioc: [200, [{ severity: bad, ioc_type: bad }]],
      fim: [200, [{ severity: bad, change_type: bad }]],
      events: [200, [{ severity: bad, rule_name: bad }]],
    };
    await p.refresh();
    for (const id of ['threat-body', 'ioc-body', 'fim-body', 'event-body']) {
      const text = p.elements[id].innerHTML;
      check(text.includes('onmouseover') && !text.includes('onmouseover='), id + ' stays inert');
    }
  }

  console.log(failures ? 'FAILURES (' + failures + ')' : 'ALL GREEN (0 failures)');
  process.exit(failures ? 1 : 0);
}

main();
