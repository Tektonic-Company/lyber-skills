import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import { fakeFetch, setup, signPaymentEvent } from './helpers.mjs';

const HOOK_URL = 'https://hooks.example.com/credits';

test('admins register a webhook and see its secret once', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const admin = await ctx.join(owner, 'admin@example.com', 'admin');

  const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, {
    token: admin.token,
    body: { url: HOOK_URL, events: ['credits.added', 'credits.added'] },
  });
  assert.equal(res.status, 201);
  assert.match(res.body.secret, /^[0-9a-f]{48}$/);
  assert.deepEqual(res.body.webhook.events, ['credits.added']);
  assert.equal('secret' in res.body.webhook, false);
});

test('webhook URLs and events are validated', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const bodies = [
    { url: 'ftp://files.example.com/drop' },
    { url: 'not a url' },
    { url: 'https://user:secret@hooks.example.com/' },
    { url: 42 },
    { url: HOOK_URL, events: [] },
    { url: HOOK_URL, events: ['everything'] },
  ];
  for (const body of bodies) {
    const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, { token: owner.token, body });
    assert.equal(res.status, 400, JSON.stringify(body));
  }
});

test('an organization registers at most 10 webhooks', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  for (let i = 0; i < 10; i += 1) {
    const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, {
      token: owner.token,
      body: { url: `${HOOK_URL}/${i}` },
    });
    assert.equal(res.status, 201);
  }
  const extra = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, { token: owner.token, body: { url: HOOK_URL } });
  assert.equal(extra.status, 409);
});

test('members cannot register webhooks', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  const member = await ctx.join(owner, 'member@example.com', 'member');
  const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, {
    token: member.token,
    body: { url: HOOK_URL },
  });
  assert.equal(res.status, 403);
});

test('a test delivery is signed with the endpoint secret', async () => {
  const fetch = fakeFetch(() => new Response('thanks', { status: 200 }));
  const ctx = await setup({ fetch });
  const owner = await ctx.signup('owner@example.com');
  const created = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, {
    token: owner.token,
    body: { url: HOOK_URL },
  });

  const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks/${created.body.webhook.id}/test`, {
    token: owner.token,
  });
  assert.equal(res.status, 200);
  assert.equal(res.body.delivery.ok, true);
  assert.equal(res.body.delivery.body, 'thanks');

  const [sent] = fetch.calls;
  assert.equal(sent.url, HOOK_URL);
  assert.equal(sent.init.method, 'POST');
  const [, timestamp, signature] = sent.init.headers['x-webhook-signature'].match(/^t=(\d+),sig=([0-9a-f]+)$/);
  const expected = createHmac('sha256', created.body.secret).update(`${timestamp}.${sent.init.body}`).digest('hex');
  assert.equal(signature, expected);
  assert.equal(JSON.parse(sent.init.body).type, 'webhook.test');
});

test('a paid top-up notifies credits.added subscribers', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, {
    token: owner.token,
    body: { url: HOOK_URL, events: ['credits.added'] },
  });
  const topup = await ctx.call('POST', `/v1/orgs/${owner.org.id}/billing/topups`, {
    token: owner.token,
    body: { amountCents: 1_000 },
  });
  const { raw, header } = signPaymentEvent(ctx.config.paymentsWebhookSecret, {
    id: 'evt_77',
    type: 'payment.succeeded',
    data: { topupId: topup.body.topup.id, amountCents: 1_000, currency: 'usd' },
  });
  await ctx.call('POST', '/v1/billing/webhook', { body: raw, headers: { 'x-payments-signature': header } });

  assert.equal(ctx.fetch.calls.length, 1);
  const event = JSON.parse(ctx.fetch.calls[0].init.body);
  assert.equal(event.type, 'credits.added');
  assert.equal(event.data.credits, 10_000);
});

test('webhooks of another organization cannot be tested', async () => {
  const ctx = await setup();
  const alice = await ctx.signup('alice@example.com');
  const bob = await ctx.signup('bob@example.com');
  const created = await ctx.call('POST', `/v1/orgs/${alice.org.id}/webhooks`, {
    token: alice.token,
    body: { url: HOOK_URL },
  });
  const res = await ctx.call('POST', `/v1/orgs/${bob.org.id}/webhooks/${created.body.webhook.id}/test`, {
    token: bob.token,
  });
  assert.equal(res.status, 404);
  assert.equal(ctx.fetch.calls.length, 0);
});

test('an unreachable endpoint is reported as a failed delivery', async () => {
  const fetch = fakeFetch(() => {
    throw new TypeError('fetch failed');
  });
  const ctx = await setup({ fetch });
  const owner = await ctx.signup('owner@example.com');
  const created = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, {
    token: owner.token,
    body: { url: HOOK_URL },
  });
  const res = await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks/${created.body.webhook.id}/test`, {
    token: owner.token,
  });
  assert.equal(res.status, 502);
  assert.deepEqual(res.body.delivery, { ok: false, error: 'request failed' });
});
