import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setup, signPaymentEvent } from './helpers.mjs';

async function startTopup(ctx, owner, amountCents = 2_500) {
  const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/billing/topups`, {
    token: owner.token,
    body: { amountCents },
  });
  assert.equal(res.status, 201);
  return res.body.topup;
}

function paymentEvent(topup, overrides = {}) {
  return {
    id: 'evt_1001',
    type: 'payment.succeeded',
    data: { topupId: topup.id, amountCents: topup.amountCents, currency: 'usd', paymentId: 'pay_1001', ...overrides },
  };
}

async function deliverEvent(ctx, event, { timestamp, secret = ctx.config.paymentsWebhookSecret } = {}) {
  const { raw, header } = signPaymentEvent(secret, event, timestamp);
  return ctx.call('POST', '/v1/billing/webhook', { body: raw, headers: { 'x-payments-signature': header } });
}

test('every member sees the plan and the balance', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const member = await ctx.join(owner, 'member@example.com', 'member');
  ctx.fund(owner.org.id, 12_000);

  const res = await ctx.call('GET', `/v1/orgs/${owner.org.id}/billing`, { token: member.token });
  assert.equal(res.status, 200);
  assert.equal(res.body.credits, 12_000);
  assert.equal(res.body.plan.id, 'starter');
  assert.equal(res.body.plan.maxOutputTokens, 1_024);
});

test('owners start a top-up and get a checkout link', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/billing/topups`, {
    token: owner.token,
    body: { amountCents: 2_500 },
  });
  assert.equal(res.status, 201);
  assert.equal(res.body.topup.status, 'pending');
  assert.equal(res.body.topup.credits, 25_000);
  assert.equal(res.body.checkoutUrl, `${ctx.config.checkoutBaseUrl}/${res.body.topup.id}`);
});

test('admins and members cannot start a top-up', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const admin = await ctx.join(owner, 'admin@example.com', 'admin');
  const member = await ctx.join(owner, 'member@example.com', 'member');
  for (const person of [admin, member]) {
    const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/billing/topups`, {
      token: person.token,
      body: { amountCents: 2_500 },
    });
    assert.equal(res.status, 403);
  }
});

test('top-up amounts are validated', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  for (const amountCents of [0, -500, 999, 500_001, 12.5, '2500']) {
    const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/billing/topups`, {
      token: owner.token,
      body: { amountCents },
    });
    assert.equal(res.status, 400, `amountCents ${amountCents}`);
  }
});

test('a signed payment event credits the organization once', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const topup = await startTopup(ctx, owner);

  const first = await deliverEvent(ctx, paymentEvent(topup));
  assert.equal(first.status, 200);
  assert.equal(first.body.result, 'credited');
  const again = await deliverEvent(ctx, paymentEvent(topup));
  assert.equal(again.body.result, 'duplicate');

  const billing = await ctx.call('GET', `/v1/orgs/${owner.org.id}/billing`, { token: owner.token });
  assert.equal(billing.body.credits, 25_000);
  assert.equal(billing.body.topups[0].status, 'paid');
  assert.equal(billing.body.ledger[0].reason, 'topup');
});

test('a payment event with a bad signature is refused', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const topup = await startTopup(ctx, owner);

  const res = await deliverEvent(ctx, paymentEvent(topup), { secret: 'not-the-provider-secret' });
  assert.equal(res.status, 401);
  const billing = await ctx.call('GET', `/v1/orgs/${owner.org.id}/billing`, { token: owner.token });
  assert.equal(billing.body.credits, 0);
});

test('a payment event signed too long ago is refused', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const topup = await startTopup(ctx, owner);
  const res = await deliverEvent(ctx, paymentEvent(topup), { timestamp: Math.floor(Date.now() / 1000) - 3_600 });
  assert.equal(res.status, 401);
});

test('a payment that does not match the top-up is refused', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const topup = await startTopup(ctx, owner);
  const res = await deliverEvent(ctx, paymentEvent(topup, { amountCents: 100 }));
  assert.equal(res.status, 400);
  const unknown = await deliverEvent(ctx, paymentEvent({ id: 'top_missing', amountCents: 2_500 }));
  assert.equal(unknown.status, 404);
});

test('a failed payment closes the top-up without credits', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const topup = await startTopup(ctx, owner);
  const res = await deliverEvent(ctx, { ...paymentEvent(topup), type: 'payment.failed' });
  assert.equal(res.body.result, 'failed');
  const late = await deliverEvent(ctx, paymentEvent(topup));
  assert.equal(late.body.result, 'duplicate');
  const billing = await ctx.call('GET', `/v1/orgs/${owner.org.id}/billing`, { token: owner.token });
  assert.equal(billing.body.credits, 0);
});

test('other provider events are acknowledged and ignored', async () => {
  const ctx = await setup();
  const res = await deliverEvent(ctx, { id: 'evt_2', type: 'customer.updated', data: {} });
  assert.equal(res.status, 200);
  assert.equal(res.body.result, 'ignored');
});

test('owners change the plan', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const res = await ctx.call('PUT', `/v1/orgs/${owner.org.id}/billing/plan`, {
    token: owner.token,
    body: { plan: 'team' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.body.plan, 'team');
  const billing = await ctx.call('GET', `/v1/orgs/${owner.org.id}/billing`, { token: owner.token });
  assert.equal(billing.body.plan.maxOutputTokens, 4_096);
});

test('unknown plans are refused', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  for (const plan of ['enterprise', '__proto__', 7]) {
    const res = await ctx.call('PUT', `/v1/orgs/${owner.org.id}/billing/plan`, { token: owner.token, body: { plan } });
    assert.equal(res.status, 400);
  }
});
