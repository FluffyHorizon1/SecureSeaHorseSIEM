// Secrets of one test run: the REST token, and for the RBAC server the JWT
// signing secret and the admin password. They are made here at run time,
// kept in memory and in files under the run's private temporary directory,
// and must never reach a log, a report, a trace or any other artifact.
//
// Every secret made here starts with the same mark, so that a leak can be
// found without knowing the secret: redact() and scanForSecrets() look for
// the mark, for a JWT and for a private key.

import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';

import type { Page } from '@playwright/test';

/**
 * What a trace may record. Not DOM snapshots: one of the sign-in box holds
 * the value of its field, and with them Playwright keeps a network log that
 * holds the Authorization header. And no pictures: scanForSecrets() cannot
 * tell what one shows.
 */
export const SAFE_TRACE = { snapshots: false, screenshots: false, sources: true };

const MARK = 'seahorse-dashboard-test-secret-';

/** A new secret: the mark followed by 32 random bytes in hex. */
export function newSecret(): string {
  return MARK + randomBytes(32).toString('hex');
}

function shapes(): RegExp[] {
  return [
    // A secret made by newSecret(), whole or cut short. The mark alone is no
    // secret: it stands in this file.
    new RegExp(MARK + '[0-9a-f]{8,}', 'g'),
    // A JWT as the server signs them: the header {"alg":"HS256",...} in base64url.
    /eyJhbGciOi[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g,
    // A private key in PEM form.
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  ];
}

/** Whether the text holds anything shaped like a secret of a run. */
export function looksSecret(text: string): boolean {
  return shapes().some((shape) => shape.test(text));
}

/** The text with anything that looks like a secret taken out. */
export function redact(text: string): string {
  // The colours of a printed difference can start in the middle of a value.
  let plain = text.replace(/\u001b\[[0-9;]*m/g, '');
  if (!looksSecret(plain)) return text;
  for (const shape of shapes()) plain = plain.replace(shape, '[secret removed]');
  return plain;
}

const ZIP_LOCAL_FILE = 0x04034b50;
const ZIP_CENTRAL_FILE = 0x02014b50;
const ZIP_END = Buffer.from([0x50, 0x4b, 0x05, 0x06]);

/**
 * The files inside a zip archive (a Playwright trace is one), unpacked.
 * Throws when the archive cannot be read to the end, so that the caller can
 * treat it as unchecked.
 */
function unzip(zip: Buffer): Buffer[] {
  const end = zip.lastIndexOf(ZIP_END);
  if (end < 0) throw new Error('no end record');
  const count = zip.readUInt16LE(end + 10);
  let at = zip.readUInt32LE(end + 16);
  const files: Buffer[] = [];
  for (let i = 0; i < count; i++) {
    if (zip.readUInt32LE(at) !== ZIP_CENTRAL_FILE) throw new Error('bad directory entry');
    const method = zip.readUInt16LE(at + 10);
    const packedSize = zip.readUInt32LE(at + 20);
    const nameLength = zip.readUInt16LE(at + 28);
    const extraLength = zip.readUInt16LE(at + 30);
    const commentLength = zip.readUInt16LE(at + 32);
    const local = zip.readUInt32LE(at + 42);
    if (zip.readUInt32LE(local) !== ZIP_LOCAL_FILE) throw new Error('bad file entry');
    const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    const packed = zip.subarray(start, start + packedSize);
    if (method === 0) files.push(packed);
    else if (method === 8) files.push(zlib.inflateRawSync(packed));
    else throw new Error('unknown compression');
    at += 46 + nameLength + extraLength + commentLength;
  }
  return files;
}

function holdsSecret(bytes: Buffer): boolean {
  // The shapes are plain ASCII, so a byte-for-byte reading is enough.
  if (looksSecret(bytes.toString('latin1'))) return true;
  if (bytes.length >= 4 && bytes.readUInt32LE(0) === ZIP_LOCAL_FILE) {
    let inner: Buffer[];
    try {
      inner = unzip(bytes);
    } catch {
      return true; // Cannot be checked, so it cannot be vouched for.
    }
    return inner.some(holdsSecret);
  }
  return false;
}

/**
 * Looks through every file under a directory, archives included, and returns
 * those that hold something shaped like a secret or could not be read.
 */
export function scanForSecrets(directory: string): string[] {
  const found: string[] = [];
  const visit = (entry: string): void => {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(entry);
    } catch {
      return;
    }
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(entry)) visit(path.join(entry, name));
    } else if (stat.isFile()) {
      let bad: boolean;
      try {
        bad = holdsSecret(fs.readFileSync(entry));
      } catch {
        bad = true;
      }
      if (bad) found.push(entry);
    }
  };
  visit(directory);
  return found;
}

/**
 * A credential for the server under test (the REST token, or a JWT). The
 * value cannot be read back: code outside this class can have it typed into
 * a page, or ask whether some text holds it, and nothing else. So a spec has
 * nothing to print, compare in an assertion or put in a title.
 */
export class Credential {
  readonly #value: string;

  constructor(value: string) {
    this.#value = value;
  }

  /** Whether the text holds the credential. */
  isIn(text: string): boolean {
    return text.includes(this.#value);
  }

  /** Whether this is exactly the Authorization header a signed-in page sends. */
  isBearerOf(header: string | undefined): boolean {
    return header === `Bearer ${this.#value}`;
  }

  /**
   * Types the credential into whatever has the focus in the page.
   *
   * It goes in as inserted text over a DevTools session and not through
   * fill() or type(): Playwright writes the arguments of those calls into
   * step titles, reports and traces, and does not do so for a DevTools
   * command.
   */
  async typeInto(page: Page): Promise<void> {
    const session = await page.context().newCDPSession(page);
    try {
      await session.send('Input.insertText', { text: this.#value });
    } finally {
      await session.detach().catch(() => {});
    }
  }
}
