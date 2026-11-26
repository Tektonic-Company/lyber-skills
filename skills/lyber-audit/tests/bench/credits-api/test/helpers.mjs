import { createHmac } from 'node:crypto';
import { createApp } from '../src/app.mjs';
import { loadConfig } from '../src/config/index.mjs';

export const PASSWORD = 'correct horse battery staple';

export function manualClock(start = Date.UTC(2026, 10, 2, 9, 0, 0)) {
  let now = start;
  return {
    now: () => now,
    advance(ms) {
      now += ms;
    },
  };
}

export function fakeModel({ content = 'Hello!', outputTokens = 20, fail = false } = {}) {
  const calls = [];
  return {
    calls,
    async countTokens({ messages }) {
      return messages.reduce((n, m) => n + 4 + Math.ceil(m.content.length / 4), 0);
    },
    async complete(request) {
      calls.push(request);
      if (fail) throw new Error('upstream unavailable');
      return { content, usage: { outputTokens: Math.min(outputTokens, request.maxTokens) } };
    },
  };
}

export function fakeFetch(respond = () => new Response('ok', { status: 200 })) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return respond(String(url), init);
  };
  fetch.calls = calls;
  return fetch;
}

export function signPaymentEvent(secret, event, timestamp = Math.floor(Date.now() / 1000)) {
  const raw = JSON.stringify(event);
  const sig = createHmac('sha256', secret).update(`${timestamp}.${raw}`).digest('hex');
  return { raw, header: `t=${timestamp},sig=${sig}` };
}

export async function setup({ model = fakeModel(), fetch = fakeFetch(), clock } = {}) {
  const config = loadConfig({ NODE_ENV: 'test' });
  const app = await createApp({ config, modelClient: model, fetch, clock, onError: (error) => console.error(error) });

  async function call(method, url, { token, body, headers = {} } = {}) {
    const raw = body === undefined ? '' : typeof body === 'string' ? body : JSON.stringify(body);
    const response = await app.handle({
      method,
      url,
      headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(raw ? { 'content-type': 'application/json' } : {}),
        ...headers,
      },
      body: raw,
    });
    return {
      status: response.status,
      headers: response.headers,
      body: response.body ? JSON.parse(response.body) : null,
    };
  }

  async function signup(email, organization = 'Acme') {
    const res = await call('POST', '/v1/signup', {
      body: { email, password: PASSWORD, name: email.split('@')[0], organization },
    });
    if (res.status !== 201) throw new Error(`signup failed: ${JSON.stringify(res.body)}`);
    return { token: res.body.token, user: res.body.user, org: res.body.organization };
  }

  async function join(owner, email, role = 'member') {
    const invite = await call('POST', `/v1/orgs/${owner.org.id}/invitations`, {
      token: owner.token,
      body: { email, role },
    });
    const person = await signup(email, 'Personal');
    const accepted = await call('POST', '/v1/invitations/accept', {
      token: person.token,
      body: { token: invite.body.token },
    });
    if (accepted.status !== 200) throw new Error(`join failed: ${JSON.stringify(accepted.body)}`);
    return { ...person, personalOrg: person.org, org: owner.org };
  }

  async function createKey(owner, body = { name: 'default' }) {
    const res = await call('POST', `/v1/orgs/${owner.org.id}/keys`, { token: owner.token, body });
    if (res.status !== 201) throw new Error(`key creation failed: ${JSON.stringify(res.body)}`);
    return res.body.secret;
  }

  function fund(orgId, credits) {
    return app.services.billing.credit(orgId, credits, { reason: 'test' });
  }

  function makeStaff(user) {
    app.store.users.get(user.id).isStaff = true;
  }

  return { app, config, model, fetch, call, signup, join, createKey, fund, makeStaff };
}
