import { createHmac, randomBytes } from 'node:crypto';
import { badRequest, conflict } from '../lib/http.mjs';

export const EVENT_TYPES = ['credits.added', 'credits.low', 'plan.changed'];
const MAX_ENDPOINTS_PER_ORG = 10;

function endpointUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) {
    throw badRequest('url must be a string of at most 2048 characters');
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    throw badRequest('url must be an absolute URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw badRequest('url must use http or https');
  if (url.username || url.password) throw badRequest('url must not contain credentials');
  return url.toString();
}

function eventList(value) {
  if (value === undefined) return [...EVENT_TYPES];
  if (!Array.isArray(value) || value.length === 0 || value.some((type) => !EVENT_TYPES.includes(type))) {
    throw badRequest(`events must be a non-empty list of: ${EVENT_TYPES.join(', ')}`);
  }
  return [...new Set(value)];
}

export function publicEndpoint(endpoint) {
  return {
    id: endpoint.id,
    url: endpoint.url,
    events: endpoint.events,
    createdAt: endpoint.createdAt,
    lastDeliveryAt: endpoint.lastDeliveryAt,
    lastError: endpoint.lastError,
  };
}

export function createWebhooks({ store, fetch, config, clock, ids }) {
  function create(orgId, input) {
    const url = endpointUrl(input.url);
    const events = eventList(input.events);
    if (store.webhooks.filter((w) => w.orgId === orgId).length >= MAX_ENDPOINTS_PER_ORG) {
      throw conflict(`an organization can register at most ${MAX_ENDPOINTS_PER_ORG} webhooks`);
    }
    return store.webhooks.insert({
      id: ids.next('whk'),
      orgId,
      url,
      events,
      secret: randomBytes(24).toString('hex'),
      createdAt: clock.now(),
      lastDeliveryAt: null,
      lastError: null,
    });
  }

  function find(orgId, webhookId) {
    return store.webhooks.find((w) => w.id === webhookId && w.orgId === orgId);
  }

  async function deliver(endpoint, type, data) {
    const event = { id: ids.next('evt'), type, createdAt: new Date(clock.now()).toISOString(), data };
    const body = JSON.stringify(event);
    const timestamp = Math.floor(clock.now() / 1000);
    const signature = createHmac('sha256', endpoint.secret).update(`${timestamp}.${body}`).digest('hex');
    const response = await fetch(endpoint.url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'credits-api-webhooks/1.4',
        'x-webhook-signature': `t=${timestamp},sig=${signature}`,
      },
      body,
      redirect: 'manual',
      signal: AbortSignal.timeout(config.webhookTimeoutMs),
    });
    const text = await response.text();
    endpoint.lastDeliveryAt = clock.now();
    endpoint.lastError = response.ok ? null : `HTTP ${response.status}`;
    store.deliveries.insert({
      id: ids.next('dlv'),
      endpointId: endpoint.id,
      eventId: event.id,
      type,
      status: response.status,
      createdAt: clock.now(),
    });
    return { eventId: event.id, status: response.status, ok: response.ok, body: text.slice(0, 1_000) };
  }

  function dispatch(orgId, type, data) {
    const endpoints = store.webhooks.filter((w) => w.orgId === orgId && w.events.includes(type));
    for (const endpoint of endpoints) {
      deliver(endpoint, type, data).catch((error) => {
        endpoint.lastError = error.message;
      });
    }
  }

  return { create, find, deliver, dispatch };
}
