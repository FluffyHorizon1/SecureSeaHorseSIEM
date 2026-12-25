// The suite's own PostgreSQL database, reached with the createdb, dropdb and
// psql command-line clients.
//
// The only database this file ever changes is one it has just created: an
// OwnDatabase can only be made by OwnDatabase.create(), which invents a new
// name starting seahorse_dash_test_. No database that was there before is
// emptied, written to or dropped.

import { randomBytes } from 'node:crypto';
import * as path from 'node:path';

import type { PgTarget } from './env';
import { lastResort } from './last-resort';
import { CommandError, run, runNow } from './proc';

const OWN_NAME = /^seahorse_dash_test_[a-z0-9_]{1,40}$/;

// To ask about the PostgreSQL server itself, connect to one of these. createdb
// and dropdb do the same.
const MAINTENANCE_DATABASES = ['postgres', 'template1'];

/** The four tables the dashboard reads. */
export const TABLES = ['threat_detections', 'ioc_matches', 'fim_events', 'security_events'] as const;
export type Table = (typeof TABLES)[number];

/** One array of rows per table, as support/seed.sql expects it. */
export type SeedDocument = Record<Table, object[]>;

const seedScript = path.join(__dirname, 'seed.sql');

function clientEnv(pg: PgTarget): NodeJS.ProcessEnv {
  return {
    ...process.env,
    PGHOST: pg.host,
    PGPORT: pg.port,
    PGUSER: pg.user,
    PGCLIENTENCODING: 'UTF8',
    PGCONNECT_TIMEOUT: '10',
    PGAPPNAME: 'seahorse-dashboard-tests',
  };
}

/**
 * Checks, before any test starts, that the PostgreSQL server answers and that
 * the role may create databases. Changes nothing.
 */
export async function checkPostgres(pg: PgTarget): Promise<void> {
  const question = 'SELECT rolcreatedb OR rolsuper FROM pg_roles WHERE rolname = current_user';
  const where = `PostgreSQL at ${pg.host}:${pg.port} as role ${pg.user}`;
  let answer = '';
  let lastError: unknown;
  for (const database of MAINTENANCE_DATABASES) {
    try {
      answer = await run('psql', ['-X', '-q', '-A', '-t', '-d', database, '-c', question], `Connecting to ${where}`, {
        env: clientEnv(pg),
        timeoutMs: 20_000,
      });
      lastError = undefined;
      break;
    } catch (error) {
      lastError = error;
    }
  }
  if (lastError) throw lastError;
  if (answer.trim() !== 't') {
    throw new Error(`The role ${pg.user} may not create databases. The suite creates one database of its own for each run.`);
  }
}

export class OwnDatabase {
  private created = false;
  private dropped = false;
  private withdrawLastResort = () => {};

  private constructor(
    readonly pg: PgTarget,
    readonly name: string,
  ) {}

  /** Creates a new, empty database with a name no other run has. */
  static async create(pg: PgTarget): Promise<OwnDatabase> {
    const name = `seahorse_dash_test_${Date.now().toString(36)}_${process.pid}_${randomBytes(4).toString('hex')}`;
    if (!OWN_NAME.test(name)) throw new Error('The test database name came out malformed.');
    const database = new OwnDatabase(pg, name);
    // Registered before createdb runs: the process may have to exit while the
    // PostgreSQL server is still at work on it.
    database.withdrawLastResort = lastResort(() => database.dropNow());
    try {
      // template0 with an explicit encoding: the rows hold text beyond ASCII and
      // column lengths count characters, whatever the cluster's default is.
      await run(
        'createdb',
        ['--template=template0', '--encoding=UTF8', '--locale=C', '--', name],
        `Creating the test database on ${pg.host}:${pg.port} as role ${pg.user}`,
        // The connection carries the name of the database, for dropNow().
        { env: { ...clientEnv(pg), PGAPPNAME: name } },
      );
    } catch (error) {
      // If createdb itself reports the failure there is no database to drop.
      // If it was cut off, that is not known and the last resort stays.
      if (error instanceof CommandError && error.ranToItsEnd) database.withdrawLastResort();
      throw error;
    }
    database.created = true;
    return database;
  }

  /**
   * The plain way first, then --force. --force ends connections a killed
   * server may have left behind. But if PostgreSQL happens to be vacuuming the
   * database it fails for a role without extra rights, and the plain way works.
   */
  private dropArguments(): string[][] {
    return [[], ['--force']].map((force) => ['--if-exists', ...force, '--', this.name]);
  }

  /** Drops the database. Safe to call more than once. */
  async drop(): Promise<void> {
    if (this.dropped) return;
    const [plain, forced] = this.dropArguments().map(
      (args) => () => run('dropdb', args, `Dropping the test database ${this.name}`, { env: clientEnv(this.pg) }),
    );
    await plain().catch(forced);
    this.dropped = true;
    this.withdrawLastResort();
  }

  /** The same without waiting, for when the process is already exiting. */
  private dropNow(): void {
    if (this.dropped) return;
    const env = clientEnv(this.pg);
    if (!this.created) {
      // createdb was cut off, but the PostgreSQL server goes on with its
      // command, and until that is done nobody can see the database. End the
      // command first; then the database is either there or never will be.
      const endCreation = `SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE application_name = '${this.name}'`;
      for (const database of MAINTENANCE_DATABASES) {
        runNow('psql', ['-X', '-q', '-d', database, '-c', endCreation], { env });
      }
    }
    // If the first one worked, the second finds nothing to do.
    for (const args of this.dropArguments()) runNow('dropdb', args, { env });
    this.dropped = true;
  }

  private psql(args: string[], what: string, input?: string): Promise<string> {
    return run('psql', ['-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-d', this.name, ...args], what, {
      env: clientEnv(this.pg),
      input,
    });
  }

  /** Empties the four tables the dashboard reads. */
  async empty(): Promise<void> {
    await this.psql(['-c', `TRUNCATE ${TABLES.join(', ')} RESTART IDENTITY`], 'Emptying the dashboard tables');
  }

  /** Inserts rows and checks that as many went in as were given. */
  async insert(doc: SeedDocument): Promise<void> {
    // One line of COPY text: JSON.stringify leaves no raw tab or line break,
    // so the backslash is the only character COPY would read as an escape.
    const line = JSON.stringify(doc).replace(/\\/g, '\\\\') + '\n';
    const printed = await this.psql(['-f', seedScript], 'Inserting test rows', line);
    const counts = new Map<string, number>();
    for (const row of printed.split('\n')) {
      const [table, count] = row.split('|');
      if (table && count !== undefined) counts.set(table, Number(count));
    }
    for (const table of TABLES) {
      if (counts.get(table) !== doc[table].length) {
        throw new Error(
          `Inserting test rows: ${table} took ${counts.get(table) ?? 'no'} rows, ${doc[table].length} were given.`,
        );
      }
    }
  }
}
