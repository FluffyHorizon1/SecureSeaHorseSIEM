// Running the command-line programs the suite leans on: openssl, psql,
// createdb, dropdb and the server's own one-shot commands.

import { spawn, spawnSync } from 'node:child_process';

import { lastResort } from './last-resort';
import { redact } from './secrets';

export interface CommandOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  /** Text for the program's standard input. */
  input?: string;
  /** Give up and kill the program after this long. Default 60 seconds. */
  timeoutMs?: number;
}

/** A program that did not end with status 0. */
export class CommandError extends Error {
  constructor(
    message: string,
    /** Whether the program ran to its end and reported the failure itself. */
    readonly ranToItsEnd: boolean,
  ) {
    super(message);
  }
}

/**
 * Runs a program to its end and returns what it printed on standard output.
 * `what` describes the step for the error message.
 *
 * The program gets a process group of its own, so that Ctrl-C at the terminal
 * reaches the test run and not the program: a createdb cut off half way could
 * leave a database nobody knows of.
 */
export function run(
  program: string,
  args: readonly string[],
  what: string,
  options: CommandOptions = {},
): Promise<string> {
  const timeoutMs = options.timeoutMs ?? 60_000;
  return new Promise((resolve, reject) => {
    const child = spawn(program, args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
      detached: true,
    });
    const withdrawLastResort = lastResort(() => child.kill('SIGKILL'));
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    const settled = () => {
      clearTimeout(timer);
      withdrawLastResort();
    };
    // The message says what was being done and what the program printed. It
    // never repeats the arguments: an argument can be a secret.
    const fail = (reason: string, ranToItsEnd = false) => {
      const detail = redact(stderr).trim();
      reject(new CommandError(`${what} failed: ${reason}${detail ? `\n${detail}` : ''}`, ranToItsEnd));
    };
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk));
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk));
    child.on('error', (error: NodeJS.ErrnoException) => {
      settled();
      if (error.code === 'ENOENT') fail(`the program "${program}" was not found on PATH.`);
      else fail(`could not run ${program} (${error.code ?? 'error'})`);
    });
    child.on('close', (code, signal) => {
      settled();
      if (timedOut) fail(`${program} did not finish in ${timeoutMs / 1000} s`);
      else if (code === 0) resolve(stdout);
      else if (signal) fail(`${program} was ended by ${signal}`);
      else fail(`${program} ended with status ${code}`, true);
    });
    // A program that exits early closes its input; that is reported above.
    child.stdin.on('error', () => {});
    child.stdin.end(options.input ?? '');
  });
}

/**
 * The same, but blocking and without a result. For the last-resort clean-up
 * that runs while the process is exiting, where nothing can be awaited.
 *
 * Here too the program gets a process group of its own, so that a second
 * Ctrl-C does not end it. A signal can still reach it before it has one; then
 * it is run again.
 */
export function runNow(program: string, args: readonly string[], options: CommandOptions = {}): void {
  const how = {
    cwd: options.cwd,
    env: options.env ?? process.env,
    stdio: 'ignore' as const,
    timeout: options.timeoutMs ?? 20_000,
    detached: true, // spawnSync() honours it, although Node's types do not say so.
  };
  for (let attempt = 0; attempt < 3; attempt++) {
    const result = spawnSync(program, args, how);
    if (!result.signal || result.error) return;
  }
}
