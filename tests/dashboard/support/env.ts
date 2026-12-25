// Where things are: the source tree this suite belongs to, the server binary
// under test and the PostgreSQL server to use. What a run can be told comes
// from environment variables; nothing here starts or changes anything.

import * as fs from 'node:fs';
import * as path from 'node:path';

/** Whether this is a run on a CI system, which sets CI. */
export const onCi = !!process.env.CI;

/** Root of the source tree (tests/dashboard/support is three levels down). */
export const sourceRoot = path.resolve(__dirname, '..', '..', '..');

/** The dashboard as the source tree has it. The server embeds this file. */
export const dashboardHeader = path.join(sourceRoot, 'server', 'src', 'dashboard_html.h');

/** Detection rules shipped with the server. The test server gets a copy. */
export const rulesFile = path.join(sourceRoot, 'server', 'config', 'rules.conf');

/**
 * The SeaHorseServer binary named by SIEM_SERVER_BIN. A relative path is
 * taken from the directory the tests were started in.
 */
export function serverBinary(): string {
  const value = process.env.SIEM_SERVER_BIN;
  if (!value) {
    throw new Error(
      'SIEM_SERVER_BIN is not set. Build the server and set SIEM_SERVER_BIN to the ' +
        'SeaHorseServer binary, for example SIEM_SERVER_BIN=$PWD/build/server/SeaHorseServer.',
    );
  }
  const file = path.resolve(value);
  let stat: fs.Stats;
  try {
    stat = fs.statSync(file);
  } catch {
    throw new Error(`SIEM_SERVER_BIN names ${file}, which does not exist. Build the server first.`);
  }
  if (!stat.isFile()) {
    throw new Error(`SIEM_SERVER_BIN names ${file}, which is not a file. It must be the SeaHorseServer binary.`);
  }
  try {
    fs.accessSync(file, fs.constants.X_OK);
  } catch {
    throw new Error(`SIEM_SERVER_BIN names ${file}, which is not executable.`);
  }
  return file;
}

/** The PostgreSQL server the suite creates its own database on. */
export interface PgTarget {
  host: string;
  port: string;
  user: string;
}

/**
 * Reads PGHOST, PGPORT and PGUSER (defaults 127.0.0.1, 5432, seahorse).
 * A password, if the server wants one, stays in PGPASSWORD: the PostgreSQL
 * clients and the server under test read it from the environment, so it is
 * never written to a file.
 *
 * The values also go into server.conf, whose lines end at a '#' and which
 * the server joins into a connection string, so only characters that pass
 * through both unchanged are accepted.
 */
export function pgTarget(): PgTarget {
  // The PostgreSQL clients would take these before PGHOST. The suite would then
  // create its databases on another server than the one that was named.
  for (const name of ['PGSERVICE', 'PGHOSTADDR']) {
    if (process.env[name]) {
      throw new Error(`${name} is set and would override PGHOST. Unset it for the tests: they use PGHOST, PGPORT and PGUSER.`);
    }
  }
  const host = process.env.PGHOST || '127.0.0.1';
  const port = process.env.PGPORT || '5432';
  const user = process.env.PGUSER || 'seahorse';
  if (!/^[A-Za-z0-9._:\/-]+$/.test(host)) {
    throw new Error('PGHOST must be a host name, an address or a socket directory without spaces or quotes.');
  }
  if (!/^[0-9]{1,5}$/.test(port)) {
    throw new Error('PGPORT must be a port number.');
  }
  if (!/^[A-Za-z0-9._-]+$/.test(user)) {
    throw new Error('PGUSER must be a plain role name (letters, digits, ".", "_" and "-").');
  }
  return { host, port, user };
}
