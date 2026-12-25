// Things a healthy dashboard page never does. The recorder notes each one as
// a line of text. A test that expects a clean page ends with
//
//     expect(issues.list()).toEqual([]);
//
// and a test that provokes some says which, and goes on once they are in:
//
//     await issues.expectOnly(['HTTP 401: GET /api/stats', ...]);
//
// Recorded: console errors and warnings, uncaught exceptions, dialogs
// (alert, confirm, prompt), new pages and popups, requests that failed,
// answers with an HTTP error status, any request to another origin and any
// WebSocket. Requests to another origin are also stopped before they leave
// the browser.

import { expect, type Page } from '@playwright/test';

/** What the browser reports when the server refuses to sign the page in. */
export const REFUSED = [
  'HTTP 401: GET /api/stats',
  'console error: Failed to load resource: the server responded with a status of 401 (Unauthorized) [/api/stats]',
];

/** What it reports when these requests ("GET /api/stats", ...) cannot connect. */
export function unreachable(calls: string[]): string[] {
  return calls.flatMap((call) => {
    const address = call.replace('GET ', '');
    return [
      `console error: Failed to load resource: net::ERR_CONNECTION_REFUSED [${address}]`,
      `failed request: ${call} (net::ERR_CONNECTION_REFUSED)`,
    ];
  });
}

export class Issues {
  private readonly found: string[] = [];

  private constructor() {}

  /** Starts watching the page and everything else in its browser context. */
  static async watch(page: Page, origin: string): Promise<Issues> {
    const issues = new Issues();
    const note = (line: string) => issues.found.push(line);
    // Addresses on the server under test are shown without the origin: the
    // port changes from run to run.
    const local = (url: string) => (url.startsWith(`${origin}/`) ? url.slice(origin.length) : url);
    const foreign = (url: string) => !url.startsWith(`${origin}/`);
    const context = page.context();

    context.on('console', (message) => {
      const type = message.type();
      if (type !== 'error' && type !== 'warning') return;
      const from = message.location().url;
      note(`console ${type}: ${message.text()}${from ? ` [${local(from)}]` : ''}`);
    });
    context.on('weberror', (webError) => note(`uncaught exception: ${webError.error().message}`));
    context.on('dialog', (dialog) => {
      note(`dialog (${dialog.type()}): ${dialog.message()}`);
      void dialog.dismiss().catch(() => {});
    });
    context.on('page', (other) => note(`new page: ${local(other.url())}`));
    context.on('request', (request) => {
      if (foreign(request.url())) note(`request to another origin: ${request.method()} ${request.url()}`);
    });
    context.on('requestfailed', (request) => {
      note(`failed request: ${request.method()} ${local(request.url())} (${request.failure()?.errorText ?? 'no reason given'})`);
    });
    context.on('response', (response) => {
      if (response.status() >= 400) {
        note(`HTTP ${response.status()}: ${response.request().method()} ${local(response.url())}`);
      }
    });
    page.on('websocket', (webSocket) => note(`websocket: ${webSocket.url()}`));
    await context.route(
      (url) => foreign(url.href),
      (route) => route.abort('blockedbyclient'),
    );
    return issues;
  }

  /** Everything recorded so far, in a stable order. */
  list(): string[] {
    return [...this.found].sort();
  }

  /**
   * Waits until exactly these lines have been recorded, in whatever order,
   * and forgets them. It waits because the browser reports a failed request
   * on its own time, which can be after the page has reacted to it.
   */
  async expectOnly(lines: string[]): Promise<void> {
    await expect.poll(() => this.list(), 'what the browser reported').toEqual([...lines].sort());
    this.found.length = 0;
  }
}
