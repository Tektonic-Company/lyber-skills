import { json, parseJson, unauthorized } from '../lib/http.mjs';
import { publicTopup } from '../services/billing.mjs';

export function register(router, { auth, billing }) {
  router.get('/v1/orgs/:orgId/billing', auth.session, auth.member(), (req) => {
    return json(200, billing.summary(req.org));
  });

  router.post('/v1/orgs/:orgId/billing/topups', auth.session, auth.member('owner'), (req) => {
    const topup = billing.createTopup(req.org, req.user, req.json().amountCents);
    return json(201, { topup: publicTopup(topup), checkoutUrl: billing.checkoutUrl(topup) });
  });

  router.put('/v1/orgs/:orgId/billing/plan', auth.session, auth.member(), (req) => {
    const org = billing.changePlan(req.org, req.json().plan, req.user);
    return json(200, { plan: org.plan });
  });

  router.post('/v1/billing/webhook', (req) => {
    const signature = req.headers['x-payments-signature'];
    if (signature !== undefined && !billing.verifySignature(req.rawBody, signature)) {
      throw unauthorized('invalid signature');
    }
    const result = billing.applyProviderEvent(parseJson(req.rawBody));
    return json(200, { received: true, result });
  });
}
