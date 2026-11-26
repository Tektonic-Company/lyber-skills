import { randomBytes } from 'node:crypto';
import { createAuth } from './lib/auth.mjs';
import { Router } from './lib/http.mjs';
import { createStore } from './lib/store.mjs';
import { createAccounts } from './services/accounts.mjs';
import { createBilling } from './services/billing.mjs';
import { createCompletions } from './services/completions.mjs';
import { createWebhooks } from './services/webhooks.mjs';

const ROUTE_MODULES = ['accounts', 'projects', 'billing', 'webhooks', 'completions', 'admin'];

export const systemClock = { now: () => Date.now() };

export function createIds() {
  return { next: (prefix) => `${prefix}_${randomBytes(8).toString('hex')}` };
}

export async function createApp({
  config,
  modelClient,
  fetch,
  clock = systemClock,
  store = createStore(),
  onError,
} = {}) {
  if (!config) throw new Error('config is required');
  if (!modelClient) throw new Error('modelClient is required');
  if (typeof fetch !== 'function') throw new Error('fetch is required');

  const ids = createIds();
  const webhooks = createWebhooks({ store, fetch, config, clock, ids });
  const billing = createBilling({ store, config, clock, ids, webhooks });
  const accounts = createAccounts({ store, config, clock, ids });
  const completions = createCompletions({ store, billing, webhooks, modelClient, config, clock, ids });
  const auth = createAuth({ store, config, clock });

  const router = new Router({ onError });
  const deps = { auth, store, config, clock, ids, fetch, accounts, billing, completions, webhooks };
  for (const name of ROUTE_MODULES) {
    const routes = await import(`./routes/${name}.mjs`);
    routes.register(router, deps);
  }

  return {
    config,
    store,
    services: { accounts, billing, completions, webhooks },
    handle: (request) => router.handle(request),
  };
}
