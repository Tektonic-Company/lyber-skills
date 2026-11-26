import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setup } from './helpers.mjs';

test('admins create projects and every member sees them', async () => {
  const { call, signup, join } = await setup();
  const owner = await signup('owner@example.com');
  const member = await join(owner, 'member@example.com', 'member');

  const created = await call('POST', `/v1/orgs/${owner.org.id}/projects`, {
    token: owner.token,
    body: { name: 'Support bot', systemPrompt: 'You answer support tickets.', defaultModel: 'swift-1' },
  });
  assert.equal(created.status, 201);
  assert.equal(created.body.project.defaultModel, 'swift-1');

  const list = await call('GET', `/v1/orgs/${owner.org.id}/projects`, { token: member.token });
  assert.deepEqual(list.body.projects.map((p) => p.name), ['Support bot']);

  const one = await call('GET', `/v1/orgs/${owner.org.id}/projects/${created.body.project.id}`, { token: member.token });
  assert.equal(one.status, 200);
  assert.equal(one.body.project.systemPrompt, 'You answer support tickets.');
});

test('members cannot create or edit projects', async () => {
  const { call, signup, join } = await setup();
  const owner = await signup('owner@example.com');
  const member = await join(owner, 'member@example.com', 'member');
  const project = await call('POST', `/v1/orgs/${owner.org.id}/projects`, { token: owner.token, body: { name: 'Docs' } });

  const create = await call('POST', `/v1/orgs/${owner.org.id}/projects`, { token: member.token, body: { name: 'Mine' } });
  assert.equal(create.status, 403);
  const edit = await call('PATCH', `/v1/orgs/${owner.org.id}/projects/${project.body.project.id}`, {
    token: member.token,
    body: { name: 'Renamed' },
  });
  assert.equal(edit.status, 403);
});

test('a project is edited in place and its fields are validated', async () => {
  const { call, signup } = await setup();
  const owner = await signup('owner@example.com');
  const created = await call('POST', `/v1/orgs/${owner.org.id}/projects`, { token: owner.token, body: { name: 'Docs' } });
  const path = `/v1/orgs/${owner.org.id}/projects/${created.body.project.id}`;

  const renamed = await call('PATCH', path, { token: owner.token, body: { name: 'Docs search', description: 'Search' } });
  assert.equal(renamed.status, 200);
  assert.equal(renamed.body.project.name, 'Docs search');
  assert.equal(renamed.body.project.description, 'Search');

  assert.equal((await call('PATCH', path, { token: owner.token, body: { name: '' } })).status, 400);
  assert.equal((await call('PATCH', path, { token: owner.token, body: { defaultModel: 'gpt-x' } })).status, 400);
  assert.equal((await call('PATCH', path, { token: owner.token, body: { systemPrompt: 'x'.repeat(8_001) } })).status, 400);
});

test('a project of another organization cannot be edited', async () => {
  const { call, signup } = await setup();
  const alice = await signup('alice@example.com');
  const bob = await signup('bob@example.com');
  const project = await call('POST', `/v1/orgs/${alice.org.id}/projects`, { token: alice.token, body: { name: 'Private' } });

  const res = await call('PATCH', `/v1/orgs/${bob.org.id}/projects/${project.body.project.id}`, {
    token: bob.token,
    body: { name: 'Mine now' },
  });
  assert.equal(res.status, 404);
  const list = await call('GET', `/v1/orgs/${bob.org.id}/projects`, { token: bob.token });
  assert.deepEqual(list.body.projects, []);
});

test('API keys are shown once and then listed by prefix', async () => {
  const { call, signup } = await setup();
  const owner = await signup('owner@example.com');
  const created = await call('POST', `/v1/orgs/${owner.org.id}/keys`, { token: owner.token, body: { name: 'CI' } });
  assert.equal(created.status, 201);
  assert.match(created.body.secret, /^crk_/);

  const list = await call('GET', `/v1/orgs/${owner.org.id}/keys`, { token: owner.token });
  assert.equal(list.body.keys.length, 1);
  assert.equal(list.body.keys[0].prefix, created.body.secret.slice(0, 10));
  assert.equal(JSON.stringify(list.body).includes(created.body.secret), false);
});

test('members cannot manage API keys', async () => {
  const { call, signup, join } = await setup();
  const owner = await signup('owner@example.com');
  const member = await join(owner, 'member@example.com', 'member');
  assert.equal((await call('GET', `/v1/orgs/${owner.org.id}/keys`, { token: member.token })).status, 403);
  const create = await call('POST', `/v1/orgs/${owner.org.id}/keys`, { token: member.token, body: { name: 'x' } });
  assert.equal(create.status, 403);
});

test('a key cannot be scoped to a project of another organization', async () => {
  const { call, signup } = await setup();
  const alice = await signup('alice@example.com');
  const bob = await signup('bob@example.com');
  const project = await call('POST', `/v1/orgs/${alice.org.id}/projects`, { token: alice.token, body: { name: 'Private' } });

  const res = await call('POST', `/v1/orgs/${bob.org.id}/keys`, {
    token: bob.token,
    body: { name: 'sneaky', projectId: project.body.project.id },
  });
  assert.equal(res.status, 404);
});

test('a revoked key can no longer call the API', async () => {
  const { call, signup, fund } = await setup();
  const owner = await signup('owner@example.com');
  fund(owner.org.id, 1_000);
  const created = await call('POST', `/v1/orgs/${owner.org.id}/keys`, { token: owner.token, body: { name: 'CI' } });
  const body = { messages: [{ role: 'user', content: 'ping' }] };
  assert.equal((await call('POST', '/v1/completions', { token: created.body.secret, body })).status, 200);

  const revoked = await call('DELETE', `/v1/orgs/${owner.org.id}/keys/${created.body.key.id}`, { token: owner.token });
  assert.equal(revoked.status, 200);
  assert.ok(revoked.body.key.revokedAt);
  assert.equal((await call('POST', '/v1/completions', { token: created.body.secret, body })).status, 401);
});

test('a key of another organization cannot be revoked', async () => {
  const { call, signup } = await setup();
  const alice = await signup('alice@example.com');
  const bob = await signup('bob@example.com');
  const key = await call('POST', `/v1/orgs/${alice.org.id}/keys`, { token: alice.token, body: { name: 'prod' } });

  const res = await call('DELETE', `/v1/orgs/${bob.org.id}/keys/${key.body.key.id}`, { token: bob.token });
  assert.equal(res.status, 404);
  const list = await call('GET', `/v1/orgs/${alice.org.id}/keys`, { token: alice.token });
  assert.equal(list.body.keys[0].revokedAt, null);
});
