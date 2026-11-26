import { test } from 'node:test';
import assert from 'node:assert/strict';
import { call, twoUsers } from './helpers.mjs';

test('a user reads their own note', async () => {
  const app = twoUsers();
  const created = await call(app, 'POST', '/notes', { session: 'alice-session', body: { text: 'groceries' } });
  assert.equal(created.status, 201);
  const read = await call(app, 'GET', `/notes/${created.body.id}`, { session: 'alice-session' });
  assert.equal(read.status, 200);
  assert.equal(read.body.text, 'groceries');
});

test('a user deletes their own note, and another user cannot', async () => {
  const app = twoUsers();
  const created = await call(app, 'POST', '/notes', { session: 'alice-session', body: { text: 'draft' } });
  const refused = await call(app, 'DELETE', `/notes/${created.body.id}`, { session: 'bob-session' });
  assert.equal(refused.status, 404);
  const deleted = await call(app, 'DELETE', `/notes/${created.body.id}`, { session: 'alice-session' });
  assert.equal(deleted.status, 204);
});

test('signing in is required', async () => {
  const app = twoUsers();
  const anonymous = await call(app, 'POST', '/notes', { body: { text: 'spam' } });
  assert.equal(anonymous.status, 401);
});
