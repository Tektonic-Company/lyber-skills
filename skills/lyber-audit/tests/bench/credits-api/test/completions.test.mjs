import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fakeFetch, fakeModel, setup } from './helpers.mjs';

const HELLO = { messages: [{ role: 'user', content: 'Hello' }] };

test('a completion returns the model reply and charges credits', async () => {
  const model = fakeModel({ content: 'Hi there', outputTokens: 30 });
  const ctx = await setup({ model });
  const owner = await ctx.signup('owner@example.com');
  ctx.fund(owner.org.id, 10_000);
  const key = await ctx.createKey(owner);

  const res = await ctx.call('POST', '/v1/completions', { token: key, body: HELLO });
  assert.equal(res.status, 200);
  assert.equal(res.body.model, 'swift-1');
  assert.deepEqual(res.body.message, { role: 'assistant', content: 'Hi there' });
  assert.deepEqual(res.body.usage, { inputTokens: 6, outputTokens: 30 });
  assert.equal(res.body.credits.charged, 1);
  assert.equal(res.body.credits.remaining, 9_999);

  assert.equal(model.calls.length, 1);
  assert.equal(model.calls[0].model, 'swift-1-2026-09');
  assert.equal(model.calls[0].maxTokens, 1_024);

  const billing = await ctx.call('GET', `/v1/orgs/${owner.org.id}/billing`, { token: owner.token });
  assert.equal(billing.body.credits, 9_999);
  assert.equal(billing.body.ledger[0].reason, 'completion');
});

test('a completion is refused before the model runs when credits are short', async () => {
  const model = fakeModel();
  const ctx = await setup({ model });
  const owner = await ctx.signup('owner@example.com');
  ctx.fund(owner.org.id, 4);
  const key = await ctx.createKey(owner);

  const res = await ctx.call('POST', '/v1/completions', { token: key, body: HELLO });
  assert.equal(res.status, 402);
  assert.equal(model.calls.length, 0);
});

test('models outside the plan are refused', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  ctx.fund(owner.org.id, 10_000);
  const key = await ctx.createKey(owner);

  const premium = await ctx.call('POST', '/v1/completions', { token: key, body: { ...HELLO, model: 'deep-1' } });
  assert.equal(premium.status, 400);
  const unknown = await ctx.call('POST', '/v1/completions', { token: key, body: { ...HELLO, model: 'gpt-x' } });
  assert.equal(unknown.status, 400);
});

test('a project key sends the project system prompt and default model', async () => {
  const model = fakeModel();
  const ctx = await setup({ model });
  const owner = await ctx.signup('owner@example.com');
  await ctx.call('PUT', `/v1/orgs/${owner.org.id}/billing/plan`, { token: owner.token, body: { plan: 'team' } });
  ctx.fund(owner.org.id, 10_000);
  const project = await ctx.call('POST', `/v1/orgs/${owner.org.id}/projects`, {
    token: owner.token,
    body: { name: 'Summaries', systemPrompt: 'Answer in one sentence.', defaultModel: 'deep-1' },
  });
  const key = await ctx.createKey(owner, { name: 'summaries', projectId: project.body.project.id });

  const res = await ctx.call('POST', '/v1/completions', { token: key, body: HELLO });
  assert.equal(res.status, 200);
  assert.equal(res.body.model, 'deep-1');
  assert.equal(model.calls[0].model, 'deep-1-2026-10');
  assert.deepEqual(model.calls[0].messages[0], { role: 'system', content: 'Answer in one sentence.' });
  assert.equal(model.calls[0].maxTokens, 4_096);

  const usage = ctx.app.store.usage.all();
  assert.equal(usage.length, 1);
  assert.equal(usage[0].projectId, project.body.project.id);
});

test('prompts longer than the plan allows are refused', async () => {
  const model = fakeModel();
  const ctx = await setup({ model });
  const owner = await ctx.signup('owner@example.com');
  ctx.fund(owner.org.id, 100_000);
  const key = await ctx.createKey(owner);

  const res = await ctx.call('POST', '/v1/completions', {
    token: key,
    body: { messages: [{ role: 'user', content: 'x'.repeat(40_000) }] },
  });
  assert.equal(res.status, 400);
  assert.equal(model.calls.length, 0);
});

test('malformed requests are refused', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  ctx.fund(owner.org.id, 10_000);
  const key = await ctx.createKey(owner);

  const bodies = [
    {},
    { messages: [] },
    { messages: [{ role: 'robot', content: 'beep' }] },
    { messages: [{ role: 'user', content: 42 }] },
    { ...HELLO, max_tokens: 0 },
    { ...HELLO, max_tokens: 'lots' },
    { ...HELLO, max_tokens: 2.5 },
  ];
  for (const body of bodies) {
    const res = await ctx.call('POST', '/v1/completions', { token: key, body });
    assert.equal(res.status, 400, JSON.stringify(body));
  }
  const notJson = await ctx.call('POST', '/v1/completions', { token: key, body: '{"messages":' });
  assert.equal(notJson.status, 400);
});

test('unknown keys and session tokens cannot call completions', async () => {
  const ctx = await setup();
  const owner = await ctx.signup('owner@example.com');
  assert.equal((await ctx.call('POST', '/v1/completions', { body: HELLO })).status, 401);
  assert.equal((await ctx.call('POST', '/v1/completions', { token: 'crk_unknown', body: HELLO })).status, 401);
  assert.equal((await ctx.call('POST', '/v1/completions', { token: owner.token, body: HELLO })).status, 401);
});

test('a model provider failure costs nothing', async () => {
  const ctx = await setup({ model: fakeModel({ fail: true }) });
  const owner = await ctx.signup('owner@example.com');
  ctx.fund(owner.org.id, 10_000);
  const key = await ctx.createKey(owner);

  const res = await ctx.call('POST', '/v1/completions', { token: key, body: HELLO });
  assert.equal(res.status, 502);
  const billing = await ctx.call('GET', `/v1/orgs/${owner.org.id}/billing`, { token: owner.token });
  assert.equal(billing.body.credits, 10_000);
});

test('crossing the low-balance threshold notifies the organization once', async () => {
  const ctx = await setup({ model: fakeModel({ outputTokens: 1_024 }) });
  const owner = await ctx.signup('owner@example.com');
  await ctx.call('POST', `/v1/orgs/${owner.org.id}/webhooks`, {
    token: owner.token,
    body: { url: 'https://hooks.example.com/credits', events: ['credits.low'] },
  });
  ctx.fund(owner.org.id, ctx.config.lowBalanceCredits + 3);
  const key = await ctx.createKey(owner);

  const first = await ctx.call('POST', '/v1/completions', { token: key, body: HELLO });
  assert.equal(first.status, 200);
  assert.equal(first.body.credits.charged, 5);
  assert.equal(ctx.fetch.calls.length, 1);
  assert.equal(ctx.fetch.calls[0].url, 'https://hooks.example.com/credits');
  assert.equal(JSON.parse(ctx.fetch.calls[0].init.body).type, 'credits.low');

  await ctx.call('POST', '/v1/completions', { token: key, body: HELLO });
  assert.equal(ctx.fetch.calls.length, 1);
});

test('the model list shows the plan models and the upstream status', async () => {
  const fetch = fakeFetch(() => new Response(JSON.stringify({ status: 'degraded' }), { status: 200 }));
  const ctx = await setup({ fetch });
  const owner = await ctx.signup('owner@example.com');
  const key = await ctx.createKey(owner);

  const res = await ctx.call('GET', '/v1/models', { token: key });
  assert.equal(res.status, 200);
  assert.deepEqual(res.body.models.map((m) => m.id), ['swift-1']);
  assert.equal(res.body.models[0].maxOutputTokens, 1_024);
  assert.equal(res.body.upstream, 'degraded');
  assert.match(fetch.calls[0].url, /^https:\/\/status\.models\.example\.net\//);

  await ctx.call('GET', '/v1/models', { token: key });
  assert.equal(fetch.calls.length, 1);
});
