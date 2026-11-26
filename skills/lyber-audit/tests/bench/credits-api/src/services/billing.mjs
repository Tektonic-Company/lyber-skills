import { createHmac, timingSafeEqual } from 'node:crypto';
import { CREDITS_PER_CENT, PLANS } from '../config/index.mjs';
import { badRequest, notFound } from '../lib/http.mjs';

export function publicTopup(topup) {
  return {
    id: topup.id,
    amountCents: topup.amountCents,
    currency: topup.currency,
    credits: topup.credits,
    status: topup.status,
    createdAt: topup.createdAt,
    paidAt: topup.paidAt,
  };
}

export function createBilling({ store, config, clock, ids, webhooks }) {
  function record(orgId, delta, entry) {
    const org = store.orgs.get(orgId);
    org.credits += delta;
    store.ledger.insert({
      id: ids.next('led'),
      orgId,
      delta,
      balance: org.credits,
      reason: entry.reason,
      ref: entry.ref ?? null,
      note: entry.note ?? null,
      createdAt: clock.now(),
    });
    return org.credits;
  }

  function credit(orgId, credits, entry) {
    return record(orgId, credits, entry);
  }

  function debit(orgId, credits, entry) {
    return record(orgId, -credits, entry);
  }

  function balance(orgId) {
    return store.orgs.get(orgId)?.credits ?? 0;
  }

  function summary(org) {
    const ledger = store.ledger.filter((e) => e.orgId === org.id).slice(-50).reverse();
    const topups = store.topups.filter((t) => t.orgId === org.id).slice(-20).reverse().map(publicTopup);
    return { plan: { id: org.plan, ...PLANS[org.plan] }, credits: org.credits, ledger, topups };
  }

  function createTopup(org, user, amountCents) {
    if (!Number.isInteger(amountCents) || amountCents < config.minTopupCents || amountCents > config.maxTopupCents) {
      throw badRequest(`amountCents must be an integer between ${config.minTopupCents} and ${config.maxTopupCents}`);
    }
    return store.topups.insert({
      id: ids.next('top'),
      orgId: org.id,
      amountCents,
      currency: 'usd',
      credits: amountCents * CREDITS_PER_CENT,
      status: 'pending',
      createdBy: user.id,
      createdAt: clock.now(),
      paidAt: null,
      paymentId: null,
    });
  }

  function checkoutUrl(topup) {
    return `${config.checkoutBaseUrl}/${topup.id}`;
  }

  function changePlan(org, plan, user) {
    if (typeof plan !== 'string' || !Object.hasOwn(PLANS, plan)) {
      throw badRequest(`plan must be one of ${Object.keys(PLANS).join(', ')}`);
    }
    if (org.plan === plan) return org;
    const previous = org.plan;
    org.plan = plan;
    org.planChangedAt = clock.now();
    org.planChangedBy = user.id;
    webhooks.dispatch(org.id, 'plan.changed', { previous, plan });
    return org;
  }

  // Header format: `t=<unix seconds>,sig=<hex HMAC-SHA256 of "<t>.<raw body>">`.
  function verifySignature(rawBody, header) {
    const fields = new Map();
    for (const part of String(header).split(',')) {
      const separator = part.indexOf('=');
      if (separator > 0) fields.set(part.slice(0, separator).trim(), part.slice(separator + 1).trim());
    }
    const timestamp = Number(fields.get('t'));
    const signature = fields.get('sig');
    if (!Number.isInteger(timestamp) || !signature) return false;
    if (Math.abs(Math.floor(clock.now() / 1000) - timestamp) > config.paymentsToleranceSeconds) return false;
    const expected = createHmac('sha256', config.paymentsWebhookSecret).update(`${timestamp}.${rawBody}`).digest();
    const given = Buffer.from(signature, 'hex');
    return given.length === expected.length && timingSafeEqual(given, expected);
  }

  function applyProviderEvent(event) {
    const data = event.data;
    if (typeof event.type !== 'string' || data === null || typeof data !== 'object') {
      throw badRequest('malformed event');
    }
    if (event.type !== 'payment.succeeded' && event.type !== 'payment.failed') return 'ignored';

    const topup = store.topups.get(String(data.topupId));
    if (!topup) throw notFound('unknown top-up');
    if (topup.status !== 'pending') return 'duplicate';
    if (event.type === 'payment.failed') {
      topup.status = 'failed';
      return 'failed';
    }
    if (data.amountCents !== topup.amountCents || data.currency !== topup.currency) {
      throw badRequest('payment does not match the top-up');
    }

    topup.status = 'paid';
    topup.paidAt = clock.now();
    topup.paymentId = typeof data.paymentId === 'string' ? data.paymentId : null;
    const balanceAfter = credit(topup.orgId, topup.credits, { reason: 'topup', ref: topup.id });
    webhooks.dispatch(topup.orgId, 'credits.added', { topupId: topup.id, credits: topup.credits, balance: balanceAfter });
    return 'credited';
  }

  return {
    balance,
    credit,
    debit,
    summary,
    createTopup,
    checkoutUrl,
    changePlan,
    verifySignature,
    applyProviderEvent,
  };
}
