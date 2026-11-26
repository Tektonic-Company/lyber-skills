import assert from 'node:assert/strict';
import { test } from 'node:test';
import { manualClock, PASSWORD, setup } from './helpers.mjs';

test('signing up creates the user, an organization and an owner membership', async () => {
  const { call, signup } = await setup();
  const alice = await signup('Alice@Example.com', 'Acme');
  assert.equal(alice.user.email, 'alice@example.com');
  assert.equal(alice.user.isStaff, false);
  assert.equal(alice.org.plan, 'starter');

  const me = await call('GET', '/v1/me', { token: alice.token });
  assert.equal(me.status, 200);
  assert.deepEqual(
    me.body.organizations.map((o) => [o.name, o.role]),
    [['Acme', 'owner']],
  );
});

test('sign-up validates the email, the password and duplicates', async () => {
  const { call, signup } = await setup();
  await signup('alice@example.com');
  const base = { password: PASSWORD, name: 'Someone', organization: 'Org' };

  const duplicate = await call('POST', '/v1/signup', { body: { ...base, email: 'ALICE@example.com' } });
  assert.equal(duplicate.status, 409);
  const badEmail = await call('POST', '/v1/signup', { body: { ...base, email: 'not-an-email' } });
  assert.equal(badEmail.status, 400);
  const shortPassword = await call('POST', '/v1/signup', {
    body: { ...base, email: 'bob@example.com', password: 'short' },
  });
  assert.equal(shortPassword.status, 400);
  const noOrganization = await call('POST', '/v1/signup', {
    body: { ...base, email: 'bob@example.com', organization: '' },
  });
  assert.equal(noOrganization.status, 400);
});

test('signing in returns a session that works on the API', async () => {
  const { call, signup } = await setup();
  await signup('alice@example.com');
  const session = await call('POST', '/v1/sessions', { body: { email: 'alice@example.com', password: PASSWORD } });
  assert.equal(session.status, 201);
  const me = await call('GET', '/v1/me', { token: session.body.token });
  assert.equal(me.status, 200);
  assert.equal(me.body.user.email, 'alice@example.com');
});

test('a wrong password is refused and repeated attempts are throttled', async () => {
  const { call, config, signup } = await setup();
  await signup('alice@example.com');
  for (let i = 0; i < config.loginMaxAttempts; i += 1) {
    const res = await call('POST', '/v1/sessions', { body: { email: 'alice@example.com', password: 'wrong password!' } });
    assert.equal(res.status, 401);
  }
  const blocked = await call('POST', '/v1/sessions', { body: { email: 'alice@example.com', password: PASSWORD } });
  assert.equal(blocked.status, 429);
});

test('unknown accounts get the same answer as wrong passwords', async () => {
  const { call } = await setup();
  const res = await call('POST', '/v1/sessions', { body: { email: 'nobody@example.com', password: PASSWORD } });
  assert.equal(res.status, 401);
  assert.equal(res.body.error.message, 'invalid email or password');
});

test('sessions expire', async () => {
  const clock = manualClock();
  const { call, config, signup } = await setup({ clock });
  const alice = await signup('alice@example.com');
  clock.advance((config.sessionTtlSeconds + 1) * 1000);
  const res = await call('GET', '/v1/me', { token: alice.token });
  assert.equal(res.status, 401);
});

test('requests without a valid session are refused', async () => {
  const { call, signup } = await setup();
  const alice = await signup('alice@example.com');
  assert.equal((await call('GET', '/v1/me')).status, 401);
  assert.equal((await call('GET', '/v1/me', { token: 'abc.def' })).status, 401);
  const [payload] = alice.token.split('.');
  assert.equal((await call('GET', '/v1/me', { token: `${payload}.forged` })).status, 401);
});

test('users rename themselves', async () => {
  const { call, signup } = await setup();
  const alice = await signup('alice@example.com');
  const res = await call('PATCH', '/v1/me', { token: alice.token, body: { name: '  Alice Liddell ' } });
  assert.equal(res.status, 200);
  assert.equal(res.body.user.name, 'Alice Liddell');
  const empty = await call('PATCH', '/v1/me', { token: alice.token, body: { name: '   ' } });
  assert.equal(empty.status, 400);
});

test('an invited teammate joins with the role of the invitation', async () => {
  const { call, signup } = await setup();
  const owner = await signup('owner@example.com', 'Acme');
  const invite = await call('POST', `/v1/orgs/${owner.org.id}/invitations`, {
    token: owner.token,
    body: { email: 'bob@example.com', role: 'admin' },
  });
  assert.equal(invite.status, 201);
  assert.equal(invite.body.invitation.role, 'admin');

  const bob = await signup('bob@example.com', 'Bob personal');
  const accepted = await call('POST', '/v1/invitations/accept', { token: bob.token, body: { token: invite.body.token } });
  assert.equal(accepted.status, 200);
  assert.equal(accepted.body.role, 'admin');

  const members = await call('GET', `/v1/orgs/${owner.org.id}/members`, { token: bob.token });
  assert.deepEqual(
    members.body.members.map((m) => [m.email, m.role]).sort(),
    [['bob@example.com', 'admin'], ['owner@example.com', 'owner']],
  );
});

test('an invitation is single-use and bound to its email address', async () => {
  const { call, signup } = await setup();
  const owner = await signup('owner@example.com');
  const invite = await call('POST', `/v1/orgs/${owner.org.id}/invitations`, {
    token: owner.token,
    body: { email: 'bob@example.com', role: 'member' },
  });

  const mallory = await signup('mallory@example.com');
  const wrongEmail = await call('POST', '/v1/invitations/accept', { token: mallory.token, body: { token: invite.body.token } });
  assert.equal(wrongEmail.status, 403);

  const bob = await signup('bob@example.com');
  const first = await call('POST', '/v1/invitations/accept', { token: bob.token, body: { token: invite.body.token } });
  assert.equal(first.status, 200);
  const second = await call('POST', '/v1/invitations/accept', { token: bob.token, body: { token: invite.body.token } });
  assert.equal(second.status, 404);
});

test('invitations expire after a week', async () => {
  const clock = manualClock();
  const { call, signup } = await setup({ clock });
  const owner = await signup('owner@example.com');
  const invite = await call('POST', `/v1/orgs/${owner.org.id}/invitations`, {
    token: owner.token,
    body: { email: 'bob@example.com', role: 'member' },
  });
  clock.advance(8 * 24 * 60 * 60 * 1000);
  const bob = await signup('bob@example.com');
  const res = await call('POST', '/v1/invitations/accept', { token: bob.token, body: { token: invite.body.token } });
  assert.equal(res.status, 404);
});

test('members cannot invite, and nobody is invited as an owner', async () => {
  const { call, signup, join } = await setup();
  const owner = await signup('owner@example.com');
  const member = await join(owner, 'member@example.com', 'member');

  const byMember = await call('POST', `/v1/orgs/${owner.org.id}/invitations`, {
    token: member.token,
    body: { email: 'x@example.com', role: 'member' },
  });
  assert.equal(byMember.status, 403);
  const asOwner = await call('POST', `/v1/orgs/${owner.org.id}/invitations`, {
    token: owner.token,
    body: { email: 'x@example.com', role: 'owner' },
  });
  assert.equal(asOwner.status, 400);
});

test('owners change roles and an organization keeps at least one owner', async () => {
  const { call, signup, join } = await setup();
  const owner = await signup('owner@example.com');
  const admin = await join(owner, 'admin@example.com', 'admin');

  const byAdmin = await call('PATCH', `/v1/orgs/${owner.org.id}/members/${owner.user.id}`, {
    token: admin.token,
    body: { role: 'member' },
  });
  assert.equal(byAdmin.status, 403);

  const lastOwner = await call('PATCH', `/v1/orgs/${owner.org.id}/members/${owner.user.id}`, {
    token: owner.token,
    body: { role: 'admin' },
  });
  assert.equal(lastOwner.status, 409);

  const promoted = await call('PATCH', `/v1/orgs/${owner.org.id}/members/${admin.user.id}`, {
    token: owner.token,
    body: { role: 'owner' },
  });
  assert.equal(promoted.status, 200);
  assert.equal(promoted.body.member.role, 'owner');
});

test('organizations the caller does not belong to look like they do not exist', async () => {
  const { call, signup } = await setup();
  const alice = await signup('alice@example.com');
  const bob = await signup('bob@example.com');
  const res = await call('GET', `/v1/orgs/${alice.org.id}/members`, { token: bob.token });
  assert.equal(res.status, 404);
});
