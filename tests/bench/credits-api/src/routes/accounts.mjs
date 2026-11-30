import { json, requireText } from '../lib/http.mjs';
import { publicOrg, publicUser } from '../services/accounts.mjs';

function publicInvitation(invitation) {
  return {
    id: invitation.id,
    email: invitation.email,
    role: invitation.role,
    expiresAt: new Date(invitation.expiresAt).toISOString(),
  };
}

export function register(router, { auth, accounts }) {
  router.post('/v1/signup', async (req) => {
    const { user, org, token } = await accounts.signUp(req.json());
    return json(201, { user: publicUser(user), organization: publicOrg(org), token });
  });

  router.post('/v1/sessions', async (req) => {
    const { user, token } = await accounts.signIn(req.json());
    return json(201, { user: publicUser(user), token });
  });

  router.get('/v1/me', auth.session, (req) => {
    return json(200, { user: publicUser(req.user), organizations: accounts.organizationsOf(req.user.id) });
  });

  router.patch('/v1/me', auth.session, (req) => {
    const changes = req.json();
    if (changes.name !== undefined) changes.name = requireText(changes.name, 'name', 80);
    const user = accounts.updateProfile(req.user.id, changes);
    return json(200, { user: publicUser(user) });
  });

  router.get('/v1/orgs/:orgId/members', auth.session, auth.member(), (req) => {
    return json(200, { members: accounts.listMembers(req.org.id) });
  });

  router.patch('/v1/orgs/:orgId/members/:userId', auth.session, auth.member('owner'), (req) => {
    const membership = accounts.changeRole(req.org.id, req.params.userId, req.json().role);
    return json(200, { member: { userId: membership.userId, role: membership.role } });
  });

  router.post('/v1/orgs/:orgId/invitations', auth.session, auth.member('admin'), (req) => {
    const { invitation, token } = accounts.invite(req.org, req.user, req.json());
    return json(201, { invitation: publicInvitation(invitation), token });
  });

  router.post('/v1/invitations/accept', auth.session, (req) => {
    const { org, membership } = accounts.acceptInvitation(req.user, req.json().token);
    return json(200, { organization: publicOrg(org), role: membership.role });
  });
}
