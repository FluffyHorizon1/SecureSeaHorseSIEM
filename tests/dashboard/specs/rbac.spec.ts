// The documented RBAC path: with rbac_enabled = true the static REST token is
// not used. An admin is created with --create-admin, POST /api/auth/login
// issues a JWT for it, and that JWT is what signs in at the dashboard.
//
// These tests run against a second server, started for this file only.

import { REFRESH_CALLS, signedIn } from '../support/dashboard';
import { expect, test } from '../support/fixtures';
import { REFUSED } from '../support/issues';

test.use({
  server: async ({ rbacServer }, use) => {
    await use(rbacServer);
  },
});

test('with RBAC on, a JWT from POST /api/auth/login signs in at the dashboard', async ({ dashboard, seed, issues }) => {
  const rows = await seed({ threats: [{}, {}], iocs: [{}], fims: [{}], events: [{}] });
  await dashboard.open();
  await dashboard.signIn();

  await expect(dashboard.loginBox).toBeHidden();
  await expect(dashboard.app).toBeVisible();
  await expect(dashboard.statusText).toHaveText('Connected');
  await dashboard.expectRows(rows);
  // Every request carried the JWT in its Authorization header.
  expect(dashboard.takeApiCalls()).toEqual(signedIn(['GET /api/stats', ...REFRESH_CALLS]));
  expect(await dashboard.credentialPlaces()).toEqual([]);
  expect(issues.list()).toEqual([]);
});

test('with RBAC on, a made-up token is refused', async ({ dashboard, issues }) => {
  await dashboard.open();
  await dashboard.submit('not-a-jwt-of-this-run');

  await expect(dashboard.loginError).toBeVisible();
  await expect(dashboard.loginError).toHaveText('Invalid token');
  await expect(dashboard.app).toBeHidden();
  await issues.expectOnly(REFUSED);
});
