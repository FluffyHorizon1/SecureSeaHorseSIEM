// What one worker process owns for a run: a database of its own and the
// servers started on it. Opened once per worker, closed when the worker ends.

import { OwnDatabase } from './database';
import { pgTarget, serverBinary } from './env';
import { type AuthMode, type SiemServer, startServer } from './server';

export class Lab {
  private readonly servers = new Map<AuthMode, Promise<SiemServer>>();

  private constructor(
    private readonly binary: string,
    readonly database: OwnDatabase,
  ) {}

  /** Creates the run's database. Servers are started on first use. */
  static async open(): Promise<Lab> {
    return new Lab(serverBinary(), await OwnDatabase.create(pgTarget()));
  }

  /** The server for an auth mode, started the first time it is asked for. */
  server(auth: AuthMode): Promise<SiemServer> {
    let server = this.servers.get(auth);
    if (!server) {
      server = startServer({ binary: this.binary, pg: this.database.pg, database: this.database.name, auth });
      this.servers.set(auth, server);
    }
    return server;
  }

  /**
   * Stops every server that was started, then drops the database. Throws the
   * first problem met (a server that did not exit cleanly, for one) after
   * everything has been cleaned up.
   */
  close(): Promise<void> {
    return this.end((server) => server.stop());
  }

  /**
   * The same without the orderly shutdown: servers are killed. For a lab
   * that was only opened to see whether a server starts.
   */
  abandon(): Promise<void> {
    return this.end((server) => server.kill());
  }

  private async end(finish: (server: SiemServer) => Promise<void>): Promise<void> {
    const problems: unknown[] = [];
    // Side by side: a server takes a while to wind down.
    await Promise.all(
      [...this.servers.values()].map(async (starting) => {
        let server: SiemServer;
        try {
          server = await starting;
        } catch {
          return; // It never started; whoever asked for it got the error.
        }
        try {
          await finish(server);
        } catch (error) {
          problems.push(error);
        }
      }),
    );
    try {
      await this.database.drop();
    } catch (error) {
      problems.push(error);
    }
    if (problems.length) throw problems[0];
  }
}
