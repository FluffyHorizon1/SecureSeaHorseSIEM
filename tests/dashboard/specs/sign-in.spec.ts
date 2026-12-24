// Signing in at the dashboard with the REST token of rest_api_token.

import { REFRESH_CALLS, signedIn } from '../support/dashboard';
import { expect, test } from '../support/fixtures';
import { REFUSED, unreachable } from '../support/issues';

test('the page opens on the sign-in box and asks the API nothing', async ({ dashboard, issues }) => {
  await dashboard.open();

  await expect(dashboard.loginBox).toBeVisible();
  await expect(dashboard.signInButton).toBeVisible();
  await expect(dashboard.loginError).toBeHidden();
  await expect(dashboard.app).toBeHidden();
  await expect(dashboard.tokenField).toBeFocused();
  await expect(dashboard.tokenField).toHaveValue('');
  expect(dashboard.takeApiCalls()).toEqual([]);
  expect(issues.list()).toEqual([]);
});

test('the token field is a password field', async ({ dashboard, issues }) => {
  await dashboard.open();

  await expect(dashboard.tokenField).toHaveAttribute('type', 'password');
  expect(issues.list()).toEqual([]);
});

for (const [what, value] of [
  ['a wrong token', 'not-the-token-of-this-run'],
  ['an empty field', ''],
]) {
  test(`${what} shows "Invalid token" and leaves the app hidden`, async ({ dashboard, issues }) => {
    await dashboard.open();
    await dashboard.submit(value);

    await expect(dashboard.loginError).toBeVisible();
    await expect(dashboard.loginError).toHaveText('Invalid token');
    await expect(dashboard.loginBox).toBeVisible();
    await expect(dashboard.app).toBeHidden();
    // The server was asked once and refused. No data was asked for or drawn.
    expect(dashboard.takeApiCalls()).toEqual([{ call: 'GET /api/stats', credential: 'other' }]);
    await issues.expectOnly(REFUSED);
    await expect(dashboard.statsRow).toBeEmpty();
    for (const panel of Object.values(dashboard.panels)) await expect(panel.rows).toHaveCount(0);

    // And none is asked for later: no refresh was started.
    await dashboard.tick();
    await dashboard.tick();
    expect(dashboard.takeApiCalls()).toEqual([]);
    expect(issues.list()).toEqual([]);
  });
}

test('the right token shows the app', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.signIn();

  await expect(dashboard.loginBox).toBeHidden();
  await expect(dashboard.app).toBeVisible();
  await expect(dashboard.statusText).toHaveText('Connected');
  // One request to check the token, then the five of the first load, each
  // carrying the token in its Authorization header.
  expect(dashboard.takeApiCalls()).toEqual(signedIn(['GET /api/stats', ...REFRESH_CALLS]));
  expect(issues.list()).toEqual([]);
});

test('Enter in the token field signs in', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.signIn({ submit: 'enter' });

  await expect(dashboard.loginBox).toBeHidden();
  await expect(dashboard.app).toBeVisible();
  await expect(dashboard.statusText).toHaveText('Connected');
  expect(dashboard.takeApiCalls()).toEqual(signedIn(['GET /api/stats', ...REFRESH_CALLS]));
  expect(issues.list()).toEqual([]);
});

test('Enter with a wrong token is refused like the button', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.submit('not-the-token-of-this-run', { submit: 'enter' });

  await expect(dashboard.loginError).toBeVisible();
  await expect(dashboard.app).toBeHidden();
  expect(dashboard.takeApiCalls()).toEqual([{ call: 'GET /api/stats', credential: 'other' }]);
  await issues.expectOnly(REFUSED);
});

test('after a wrong token the right one still signs in', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.submit('not-the-token-of-this-run');
  await expect(dashboard.loginError).toBeVisible();
  await issues.expectOnly(REFUSED);

  await dashboard.signIn();

  await expect(dashboard.loginBox).toBeHidden();
  await expect(dashboard.loginError).toBeHidden();
  await expect(dashboard.app).toBeVisible();
  expect(issues.list()).toEqual([]);
});

test('the token is not in the text or markup, the address, storage or a cookie afterwards', async ({ dashboard, context, baseURL, issues }) => {
  await dashboard.open();
  await dashboard.signIn();
  await dashboard.refresh();

  // The page keeps the token in a script variable and sends it in a request
  // header, and the hidden sign-in field still holds it. It is nowhere else.
  expect(await dashboard.credentialPlaces()).toEqual([]);
  expect((await context.cookies()).length, 'cookies set').toBe(0);
  expect(dashboard.page.url()).toBe(`${baseURL}/`);
  expect(issues.list()).toEqual([]);

  // Nor does it turn up when the page reports a failed refresh.
  await dashboard.disconnect();
  await dashboard.tick();
  await expect(dashboard.statusText).toHaveText('Connection lost');
  expect(await dashboard.credentialPlaces()).toEqual([]);
  await issues.expectOnly(unreachable(REFRESH_CALLS));
});
