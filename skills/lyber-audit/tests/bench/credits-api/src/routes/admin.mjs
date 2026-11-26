import { badRequest, json, notFound, requireText, Router } from '../lib/http.mjs';

export function register(router, { auth, store, billing }) {
  const admin = new Router();
  admin.use(auth.session, auth.staff);

  admin.get('/orgs', () => {
    const organizations = store.orgs.all().map((org) => ({
      id: org.id,
      name: org.name,
      plan: org.plan,
      credits: org.credits,
      members: store.memberships.filter((m) => m.orgId === org.id).length,
      createdAt: org.createdAt,
    }));
    return json(200, { organizations });
  });

  admin.post('/orgs/:orgId/credits', (req) => {
    const org = store.orgs.get(req.params.orgId);
    if (!org) throw notFound('organization not found');
    const body = req.json();
    if (!Number.isInteger(body.credits) || body.credits < 1 || body.credits > 10_000_000) {
      throw badRequest('credits must be an integer between 1 and 10000000');
    }
    const note = requireText(body.reason, 'reason', 200);
    const credits = billing.credit(org.id, body.credits, { reason: 'grant', ref: req.user.id, note });
    return json(200, { organization: org.id, credits });
  });

  router.mount('/v1/admin', admin);
}
