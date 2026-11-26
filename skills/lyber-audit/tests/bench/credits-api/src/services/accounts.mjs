import { randomBytes } from 'node:crypto';
import { hashPassword, hashSecret, ROLES, signSession, verifyPassword } from '../lib/auth.mjs';
import {
  badRequest,
  conflict,
  forbidden,
  notFound,
  requireText,
  tooManyRequests,
  unauthorized,
} from '../lib/http.mjs';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const INVITABLE_ROLES = ['admin', 'member'];

export function normalizeEmail(value) {
  if (typeof value !== 'string' || value.length > 254) return null;
  const email = value.trim().toLowerCase();
  return EMAIL_PATTERN.test(email) ? email : null;
}

export function publicUser(user) {
  return { id: user.id, email: user.email, name: user.name, isStaff: user.isStaff, createdAt: user.createdAt };
}

export function publicOrg(org) {
  return { id: org.id, name: org.name, plan: org.plan, createdAt: org.createdAt };
}

export function createAccounts({ store, config, clock, ids }) {
  const signInAttempts = new Map();

  function issueSession(user) {
    const now = Math.floor(clock.now() / 1000);
    return signSession(config.sessionSigningKey, { sub: user.id, iat: now, exp: now + config.sessionTtlSeconds });
  }

  function membershipOf(orgId, userId) {
    return store.memberships.find((m) => m.orgId === orgId && m.userId === userId);
  }

  function addMember(orgId, userId, role) {
    return store.memberships.insert({ id: ids.next('mem'), orgId, userId, role, createdAt: clock.now() });
  }

  async function signUp(input) {
    const email = normalizeEmail(input.email);
    if (!email) throw badRequest('a valid email is required');
    if (typeof input.password !== 'string' || input.password.length < 10 || input.password.length > 200) {
      throw badRequest('password must be 10-200 characters');
    }
    const name = requireText(input.name, 'name', 80);
    const orgName = requireText(input.organization, 'organization', 80);
    const passwordHash = await hashPassword(input.password);
    if (store.users.find((u) => u.email === email)) throw conflict('an account with this email already exists');

    const now = clock.now();
    const user = store.users.insert({
      id: ids.next('usr'),
      email,
      name,
      passwordHash,
      isStaff: false,
      createdAt: now,
      updatedAt: now,
    });
    const org = store.orgs.insert({ id: ids.next('org'), name: orgName, plan: 'starter', credits: 0, createdAt: now });
    addMember(org.id, user.id, 'owner');
    return { user, org, token: issueSession(user) };
  }

  async function signIn(input) {
    const email = normalizeEmail(input.email) ?? '';
    const windowStart = clock.now() - config.loginWindowSeconds * 1000;
    const attempts = (signInAttempts.get(email) ?? []).filter((at) => at > windowStart);
    if (attempts.length >= config.loginMaxAttempts) {
      throw tooManyRequests('too many sign-in attempts, try again later');
    }
    attempts.push(clock.now());
    signInAttempts.set(email, attempts);

    const user = store.users.find((u) => u.email === email);
    const valid = await verifyPassword(String(input.password ?? ''), user?.passwordHash ?? '');
    if (!user || !valid) throw unauthorized('invalid email or password');
    signInAttempts.delete(email);
    return { user, token: issueSession(user) };
  }

  function updateProfile(userId, changes) {
    const user = store.users.get(userId);
    const updated = { ...user, ...changes, updatedAt: clock.now() };
    store.users.set(userId, updated);
    return updated;
  }

  function organizationsOf(userId) {
    return store.memberships
      .filter((m) => m.userId === userId)
      .map((m) => ({ ...publicOrg(store.orgs.get(m.orgId)), role: m.role }));
  }

  function listMembers(orgId) {
    return store.memberships
      .filter((m) => m.orgId === orgId)
      .map((m) => {
        const user = store.users.get(m.userId);
        return { userId: m.userId, email: user.email, name: user.name, role: m.role, joinedAt: m.createdAt };
      });
  }

  function changeRole(orgId, userId, role) {
    if (!ROLES.includes(role)) throw badRequest(`role must be one of ${ROLES.join(', ')}`);
    const membership = membershipOf(orgId, userId);
    if (!membership) throw notFound('member not found');
    if (membership.role === 'owner' && role !== 'owner') {
      const owners = store.memberships.filter((m) => m.orgId === orgId && m.role === 'owner');
      if (owners.length === 1) throw conflict('an organization needs at least one owner');
    }
    membership.role = role;
    return membership;
  }

  function invite(org, inviter, input) {
    const email = normalizeEmail(input.email);
    if (!email) throw badRequest('a valid email is required');
    if (!INVITABLE_ROLES.includes(input.role)) throw badRequest('role must be admin or member');
    const existing = store.users.find((u) => u.email === email);
    if (existing && membershipOf(org.id, existing.id)) throw conflict('this person is already a member');

    const token = randomBytes(24).toString('base64url');
    const now = clock.now();
    const invitation = store.invitations.insert({
      id: ids.next('inv'),
      orgId: org.id,
      email,
      role: input.role,
      tokenHash: hashSecret(token),
      invitedBy: inviter.id,
      createdAt: now,
      expiresAt: now + config.invitationTtlSeconds * 1000,
      acceptedAt: null,
    });
    return { invitation, token };
  }

  function acceptInvitation(user, token) {
    if (typeof token !== 'string' || token === '') throw badRequest('token is required');
    const tokenHash = hashSecret(token);
    const invitation = store.invitations.find((i) => i.tokenHash === tokenHash);
    if (!invitation || invitation.acceptedAt || invitation.expiresAt <= clock.now()) {
      throw notFound('invitation not found or expired');
    }
    if (invitation.email !== user.email) throw forbidden('this invitation was sent to another email address');
    if (membershipOf(invitation.orgId, user.id)) throw conflict('you are already a member');
    invitation.acceptedAt = clock.now();
    const membership = addMember(invitation.orgId, user.id, invitation.role);
    return { membership, org: store.orgs.get(invitation.orgId) };
  }

  return {
    signUp,
    signIn,
    updateProfile,
    organizationsOf,
    listMembers,
    changeRole,
    invite,
    acceptInvitation,
  };
}
