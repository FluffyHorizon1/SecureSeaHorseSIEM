// Starts and stops the real SeaHorseServer for a test run.
//
// The server gets a private temporary directory holding everything it needs:
// a throwaway server certificate for its agent port, a copy of the shipped
// detection rules, and a server.conf that points it at the run's own
// database, binds the REST API to 127.0.0.1 on a free port and carries a
// credential made for this run only. Everything the server writes goes to the
// same directory, which is removed when the server has ended.

import { type ChildProcess, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';

import { dashboardHeader, rulesFile, sourceRoot, type PgTarget } from './env';
import { lastResort } from './last-resort';
import { run } from './proc';
import { Credential, looksSecret, newSecret, redact } from './secrets';

/** How the REST API checks callers: a static token, or RBAC with JWTs. */
export type AuthMode = 'token' | 'rbac';

export interface ServerSetup {
  binary: string;
  pg: PgTarget;
  /** A database the suite created for this run. */
  database: string;
  auth: AuthMode;
}

const READY_WITHIN_MS = 30_000;
const EXIT_WITHIN_MS = 60_000;
const ADMIN_NAME = 'admin@lab.test';

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** The dashboard page as server/src/dashboard_html.h of this source tree has it. */
export function dashboardInSourceTree(): Buffer {
  const header = fs.readFileSync(dashboardHeader, 'utf8');
  const open = 'R"RAWHTML(';
  const close = ')RAWHTML"';
  const from = header.indexOf(open);
  const to = header.indexOf(close, from + open.length);
  if (from < 0 || to < 0) {
    throw new Error(`Cannot find the page between ${open} and ${close} in ${dashboardHeader}.`);
  }
  return Buffer.from(header.slice(from + open.length, to), 'utf8');
}

/**
 * Two different ports nothing is listening on right now, for the agents and
 * for the REST API. The server opens the agent port on every interface.
 */
async function freePorts(): Promise<{ agentPort: number; restPort: number }> {
  const probe = (address: string) =>
    new Promise<net.Server>((resolve, reject) => {
      const server = net.createServer();
      server.once('error', reject);
      server.listen(0, address, () => resolve(server));
    });
  const agent = await probe('0.0.0.0');
  const rest = await probe('127.0.0.1');
  const [agentPort, restPort] = [agent, rest].map((server) => (server.address() as net.AddressInfo).port);
  await Promise.all([agent, rest].map((server) => new Promise((resolve) => server.close(resolve))));
  return { agentPort, restPort };
}

/** Removes a server's directory, also if the server was still writing to it a moment ago. */
function removeDirectory(directory: string): void {
  fs.rmSync(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
}

/** A throwaway CA and a server certificate signed by it, as the CI smoke test makes them. */
async function makeCertificates(directory: string): Promise<void> {
  const certs = path.join(directory, 'certs');
  fs.mkdirSync(certs, { mode: 0o700 });
  const openssl = (args: string[]) => run('openssl', args, 'Making the throwaway TLS certificates', { cwd: certs });
  await openssl([
    'req', '-x509', '-newkey', 'rsa:2048', '-days', '2', '-nodes',
    '-keyout', 'ca.key', '-out', 'ca.crt',
    '-subj', '/CN=SeaHorse-Dashboard-Test-CA',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
  ]);
  fs.writeFileSync(
    path.join(certs, 'server.cnf'),
    [
      '[req]',
      'distinguished_name = dn',
      'prompt = no',
      '[dn]',
      'CN = 127.0.0.1',
      '[v3_server]',
      'basicConstraints = CA:FALSE',
      'keyUsage = digitalSignature, keyEncipherment',
      'extendedKeyUsage = serverAuth',
      'subjectAltName = IP:127.0.0.1,DNS:localhost',
      '',
    ].join('\n'),
  );
  await openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server.key', '-out', 'server.csr', '-config', 'server.cnf']);
  await openssl([
    'x509', '-req', '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
    '-days', '2', '-out', 'server.crt', '-extfile', 'server.cnf', '-extensions', 'v3_server',
  ]);
  fs.chmodSync(path.join(certs, 'server.key'), 0o600);
  // Only the certificates and the server key are needed from here on.
  for (const name of ['ca.key', 'ca.srl', 'server.csr', 'server.cnf']) {
    fs.rmSync(path.join(certs, name), { force: true });
  }
}

interface Secrets {
  token?: string;
  adminPassword?: string;
}

/** Writes server.conf (readable by the owner only) and returns the secrets it made. */
function writeConfig(directory: string, setup: ServerSetup, agentPort: number, restPort: number): Secrets {
  const secrets: Secrets = {};
  const lines = [
    '# Written by tests/dashboard for one test run and removed when it ends.',
    `port = ${agentPort}`,
    'ca_path = certs/ca.crt',
    'server_crt = certs/server.crt',
    'server_key = certs/server.key',
    'log_file = server.log',
    'csv_output = none',
    'rules_file = rules.conf',
    'db_enabled = true',
    `db_host = ${setup.pg.host}`,
    `db_port = ${setup.pg.port}`,
    `db_name = ${setup.database}`,
    `db_user = ${setup.pg.user}`,
    // A password, if any, reaches the server's libpq through PGPASSWORD.
    'db_pass =',
    'rest_enabled = true',
    'rest_bind = 127.0.0.1',
    `rest_port = ${restPort}`,
    'sigma_enabled = false',
    'chimera_ingest_enabled = false',
    'syslog_listener_enabled = false',
  ];
  if (setup.auth === 'token') {
    secrets.token = newSecret();
    lines.push(`rest_api_token = ${secrets.token}`, 'rbac_enabled = false');
  } else {
    secrets.adminPassword = newSecret();
    lines.push(
      'rest_api_token =',
      'rbac_enabled = true',
      `rbac_jwt_secret = ${newSecret()}`,
      'rbac_users_db = rbac/users.db',
      'rbac_tenants_db = rbac/tenants.db',
      'rbac_audit_log = rbac/audit.log',
      'rbac_default_tenant = default',
    );
  }
  fs.writeFileSync(path.join(directory, 'server.conf'), lines.join('\n') + '\n', { mode: 0o600, flag: 'wx' });
  return secrets;
}

function serverEnv(): NodeJS.ProcessEnv {
  // The server hands libpq a connection string without an encoding.
  return { ...process.env, PGCLIENTENCODING: 'UTF8' };
}

function howItEnded(child: ChildProcess): string {
  return child.signalCode ? `killed by ${child.signalCode}` : `exit status ${child.exitCode}`;
}

function hasEnded(child: ChildProcess): boolean {
  return child.exitCode !== null || child.signalCode !== null;
}

/** Resolves true when the process has ended, false if it is still running after the wait. */
function ended(child: ChildProcess, withinMs: number): Promise<boolean> {
  if (hasEnded(child)) return Promise.resolve(true);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.off('exit', onExit);
      resolve(false);
    }, withinMs);
    const onExit = () => {
      clearTimeout(timer);
      resolve(true);
    };
    child.once('exit', onExit);
  });
}

/** The end of the server's log and anything it wrote to standard error, secrets taken out. */
function lastWords(directory: string): string {
  const read = (name: string) => {
    try {
      return fs.readFileSync(path.join(directory, name), 'utf8');
    } catch {
      return '';
    }
  };
  const log = read('server.log').trimEnd().split('\n').slice(-25).join('\n');
  const stderr = read('server.stderr').trimEnd().split('\n').slice(-15).join('\n');
  let text = '';
  if (log) text += `\n--- end of the server log ---\n${log}`;
  if (stderr) text += `\n--- server standard error ---\n${stderr}`;
  return redact(text);
}

async function untilReady(child: ChildProcess, directory: string): Promise<void> {
  const logFile = path.join(directory, 'server.log');
  const deadline = Date.now() + READY_WITHIN_MS;
  for (;;) {
    const log = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';
    let problem: string | undefined;
    if (log.includes('PostgreSQL: connection failed')) problem = 'The server could not connect to its database.';
    else if (/REST API: (refusing to start|FAILED to start|disabled)/.test(log)) problem = 'The server did not start its REST API.';
    else if (log.includes('REST API: ENABLED') && log.includes('PostgreSQL: connected')) return;
    else if (hasEnded(child)) problem = `The server stopped before it was ready (${howItEnded(child)}).`;
    else if (Date.now() > deadline) problem = `The server was not ready after ${READY_WITHIN_MS / 1000} seconds.`;
    if (problem) throw new Error(problem + lastWords(directory));
    await sleep(50);
  }
}

/** Refuses a server whose dashboard is not the one in this source tree. */
async function checkDashboard(origin: string): Promise<void> {
  const response = await fetch(`${origin}/`, { signal: AbortSignal.timeout(10_000) });
  const served = Buffer.from(await response.arrayBuffer());
  const expected = dashboardInSourceTree();
  if (response.status === 200 && served.equals(expected)) return;
  let at = 0;
  while (at < served.length && at < expected.length && served[at] === expected[at]) at++;
  throw new Error(
    'Stale server binary: the page that SIEM_SERVER_BIN serves at GET / is not the dashboard in ' +
      `${path.relative(sourceRoot, dashboardHeader)} of this source tree (HTTP ${response.status}, ` +
      `${served.length} bytes served, ${expected.length} expected, first difference at byte ${at}). ` +
      'Rebuild the server from this tree, or point SIEM_SERVER_BIN at the binary that was.',
  );
}

/** Signs in as the throwaway admin and returns the JWT the server issues. */
async function logIn(origin: string, password: string): Promise<Credential> {
  const response = await fetch(`${origin}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: ADMIN_NAME, password }),
    signal: AbortSignal.timeout(10_000),
  });
  const body: unknown = await response.json().catch(() => undefined);
  const token = typeof body === 'object' && body !== null ? (body as { token?: unknown }).token : undefined;
  if (response.status !== 200 || typeof token !== 'string' || token === '') {
    throw new Error(`POST /api/auth/login did not issue a token for the throwaway admin (HTTP ${response.status}).`);
  }
  if (!looksSecret(token)) {
    throw new Error('The JWT the server issued does not have the shape support/secrets.ts looks for, so a leaked one would go unnoticed. Bring the two in line.');
  }
  return new Credential(token);
}

export class SiemServer {
  private stopped = false;

  constructor(
    /** Where the dashboard and the REST API answer: http://127.0.0.1:<port>. */
    readonly origin: string,
    /** What signs in at the dashboard: the REST token, or the admin's JWT. */
    readonly credential: Credential,
    private readonly child: ChildProcess,
    private readonly directory: string,
    private readonly withdrawLastResort: () => void,
  ) {}

  /**
   * Asks the server to stop (SIGTERM) and waits for it. Throws if it had
   * already stopped, did not stop in time, or did not exit cleanly. The
   * temporary directory is removed either way.
   */
  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    try {
      if (hasEnded(this.child)) {
        throw new Error(`The server stopped on its own during the run (${howItEnded(this.child)}).` + lastWords(this.directory));
      }
      this.child.kill('SIGTERM');
      if (!(await ended(this.child, EXIT_WITHIN_MS))) {
        const words = lastWords(this.directory);
        this.child.kill('SIGKILL');
        await ended(this.child, 10_000);
        throw new Error(`The server was still running ${EXIT_WITHIN_MS / 1000} seconds after SIGTERM and was killed.` + words);
      }
      if (this.child.exitCode !== 0) {
        throw new Error(`The server did not exit cleanly after SIGTERM (${howItEnded(this.child)}).` + lastWords(this.directory));
      }
    } finally {
      removeDirectory(this.directory);
      this.withdrawLastResort();
    }
  }

  /**
   * Ends the server at once, without the orderly shutdown, and removes its
   * temporary directory. For a server that was only started to see whether
   * it starts; a server that served tests is stopped with stop().
   */
  async kill(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    try {
      if (!hasEnded(this.child)) {
        this.child.kill('SIGKILL');
        await ended(this.child, 10_000);
      }
    } finally {
      removeDirectory(this.directory);
      this.withdrawLastResort();
    }
  }
}

/** Starts a server and returns once it is ready and known to serve this tree's dashboard. */
export async function startServer(setup: ServerSetup): Promise<SiemServer> {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'seahorse-dash-'));
  let child: ChildProcess | undefined;
  const withdrawLastResort = lastResort(() => {
    if (child && !hasEnded(child)) child.kill('SIGKILL');
    removeDirectory(directory);
  });
  try {
    fs.chmodSync(directory, 0o700);
    await makeCertificates(directory);
    fs.copyFileSync(rulesFile, path.join(directory, 'rules.conf'));
    const { agentPort, restPort } = await freePorts();
    const secrets = writeConfig(directory, setup, agentPort, restPort);

    if (secrets.adminPassword) {
      // The documented bootstrap: the server creates the first admin and exits.
      await run(
        setup.binary,
        ['--config', 'server.conf', '--create-admin', ADMIN_NAME, '--admin-password', secrets.adminPassword],
        'Creating the throwaway admin with --create-admin',
        { cwd: directory, env: serverEnv() },
      );
    }

    // Everything the server prints is also in its log file; only standard
    // error (OpenSSL and start-up complaints) is worth keeping separately.
    const stderr = fs.openSync(path.join(directory, 'server.stderr'), 'w', 0o600);
    try {
      child = spawn(setup.binary, ['--config', 'server.conf'], {
        cwd: directory,
        env: serverEnv(),
        stdio: ['ignore', 'ignore', stderr],
        // A process group of its own: Ctrl-C at the terminal ends the test
        // run, which then stops the server itself.
        detached: true,
      });
    } finally {
      fs.closeSync(stderr);
    }
    const started = child;
    await new Promise<void>((resolve, reject) => {
      started.once('spawn', resolve);
      started.once('error', (error) => reject(new Error(`Could not start ${setup.binary}: ${error.message}`)));
    });

    const origin = `http://127.0.0.1:${restPort}`;
    await untilReady(started, directory);
    await checkDashboard(origin);
    const credential = secrets.adminPassword
      ? await logIn(origin, secrets.adminPassword)
      : new Credential(secrets.token as string);
    return new SiemServer(origin, credential, started, directory, withdrawLastResort);
  } catch (error) {
    if (child && !hasEnded(child)) {
      child.kill('SIGKILL');
      await ended(child, 10_000);
    }
    removeDirectory(directory);
    withdrawLastResort();
    throw error;
  }
}
