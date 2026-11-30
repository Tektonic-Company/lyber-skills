import { json, notFound } from '../lib/http.mjs';
import { publicEndpoint } from '../services/webhooks.mjs';

export function register(router, { auth, webhooks }) {
  router.post('/v1/orgs/:orgId/webhooks', auth.session, auth.member('admin'), (req) => {
    const endpoint = webhooks.create(req.org.id, req.json());
    return json(201, { webhook: publicEndpoint(endpoint), secret: endpoint.secret });
  });

  router.post('/v1/orgs/:orgId/webhooks/:webhookId/test', auth.session, auth.member('admin'), async (req) => {
    const endpoint = webhooks.find(req.org.id, req.params.webhookId);
    if (!endpoint) throw notFound('webhook not found');
    try {
      const delivery = await webhooks.deliver(endpoint, 'webhook.test', { message: 'Test event from the dashboard.' });
      return json(200, { delivery });
    } catch (error) {
      endpoint.lastError = error.message;
      const reason = error.name === 'TimeoutError' ? 'timed out' : 'request failed';
      return json(502, { delivery: { ok: false, error: reason } });
    }
  });
}
