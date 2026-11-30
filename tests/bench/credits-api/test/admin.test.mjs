import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setup } from './helpers.mjs';

test('staff list every organization', async () => {
  const ctx = await setup();
  const staff = await ctx.signup('ops@example.com', 'Operations');
  ctx.makeStaff(staff.user);
  const alice = await ctx.signup('alice@example.com', 'Acme');
  ctx.fund(alice.org.id, 3_000);

  const res = await ctx.call('GET', '/v1/admin/orgs', { token: staff.token });
  assert.equal(res.status, 200);
  const acme = res.body.organizations.find((o) => o.id === alice.org.id);
  assert.deepEqual(
    { name: acme.name, credits: acme.credits, members: acme.members },
    { name: 'Acme', credits: 3_000, members: 1 },
  );
});

test('customers cannot use the admin area', async () => {
  const ctx = await setup();
  const alice = await ctx.signup('alice@example.com');

  assert.equal((await ctx.call('GET', '/v1/admin/orgs')).status, 401);
  assert.equal((await ctx.call('GET', '/v1/admin/orgs', { token: alice.token })).status, 403);
  const grant = await ctx.call('POST', `/v1/admin/orgs/${alice.org.id}/credits`, {
    token: alice.token,
    body: { credits: 1_000, reason: 'please' },
  });
  assert.equal(grant.status, 403);
});

test('staff grant credits with a reason', async () => {
  const ctx = await setup();
  const staff = await ctx.signup('ops@example.com', 'Operations');
  ctx.makeStaff(staff.user);
  const alice = await ctx.signup('alice@example.com');

  const res = await ctx.call('POST', `/v1/admin/orgs/${alice.org.id}/credits`, {
    token: staff.token,
    body: { credits: 50_000, reason: 'Conference voucher' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.body.credits, 50_000);

  const billing = await ctx.call('GET', `/v1/orgs/${alice.org.id}/billing`, { token: alice.token });
  assert.equal(billing.body.credits, 50_000);
  assert.equal(billing.body.ledger[0].reason, 'grant');
  assert.equal(billing.body.ledger[0].note, 'Conference voucher');
  assert.equal(billing.body.ledger[0].ref, staff.user.id);
});

test('credit grants are validated', async () => {
  const ctx = await setup();
  const staff = await ctx.signup('ops@example.com', 'Operations');
  ctx.makeStaff(staff.user);
  const alice = await ctx.signup('alice@example.com');
  const path = `/v1/admin/orgs/${alice.org.id}/credits`;

  for (const credits of [0, -100, 1.5, '100', 10_000_001]) {
    const res = await ctx.call('POST', path, { token: staff.token, body: { credits, reason: 'test' } });
    assert.equal(res.status, 400, `credits ${credits}`);
  }
  assert.equal((await ctx.call('POST', path, { token: staff.token, body: { credits: 10 } })).status, 400);
  const missing = await ctx.call('POST', '/v1/admin/orgs/org_missing/credits', {
    token: staff.token,
    body: { credits: 10, reason: 'test' },
  });
  assert.equal(missing.status, 404);
});
