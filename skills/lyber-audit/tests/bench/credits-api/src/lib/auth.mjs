import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { forbidden, notFound, unauthorized } from './http.mjs';

const scryptAsync = promisify(scrypt);
const HASH_BYTES = 32;
const ROLE_RANK = { member: 1, admin: 2, owner: 3 };

export const ROLES = Object.keys(ROLE_RANK);

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = await scryptAsync(password, salt, HASH_BYTES);
  return `scrypt$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

export async function verifyPassword(password, stored) {
  const [scheme, salt, hash] = String(stored).split('$');
  const expected = Buffer.from(hash ?? '', 'base64url');
  const actual = await scryptAsync(password, Buffer.from(salt ?? '', 'base64url'), HASH_BYTES);
  return scheme === 'scrypt' && expected.length === HASH_BYTES && timingSafeEqual(actual, expected);
}

export function hashSecret(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function newApiKey() {
  const secret = `crk_${randomBytes(24).toString('base64url')}`;
  return { secret, prefix: secret.slice(0, 10), hash: hashSecret(secret) };
}

// Session tokens are `<payload>.<mac>`: base64url JSON claims and an HMAC-SHA256 of the payload.
export function signSession(key, claims) {
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const mac = createHmac('sha256', key).update(payload).digest('base64url');
  return `${payload}.${mac}`;
}

export function verifySession(key, token, nowSeconds) {
  const [payload, mac, extra] = token.split('.');
  if (!payload || !mac || extra !== undefined) return null;
  const expected = createHmac('sha256', key).update(payload).digest();
  const given = Buffer.from(mac, 'base64url');
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  let claims;
  try {
    claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (typeof claims?.sub !== 'string' || typeof claims.exp !== 'number' || claims.exp <= nowSeconds) return null;
  return claims;
}

function bearerToken(req) {
  const header = req.headers.authorization;
  if (typeof header !== 'string') return null;
  const [scheme, token] = header.split(' ');
  return scheme === 'Bearer' && token ? token : null;
}

export function createAuth({ store, config, clock }) {
  return {
    session(req) {
      const token = bearerToken(req);
      const claims = token && verifySession(config.sessionSigningKey, token, Math.floor(clock.now() / 1000));
      const user = claims && store.users.get(claims.sub);
      if (!user) throw unauthorized('invalid or expired session');
      req.user = user;
    },

    apiKey(req) {
      const token = bearerToken(req);
      const hash = token && hashSecret(token);
      const key = hash && store.apiKeys.find((candidate) => candidate.hash === hash);
      if (!key || key.revokedAt) throw unauthorized('invalid API key');
      key.lastUsedAt = clock.now();
      req.apiKey = key;
      req.org = store.orgs.get(key.orgId);
    },

    member(minimumRole = 'member') {
      return (req) => {
        const membership = store.memberships.find(
          (m) => m.orgId === req.params.orgId && m.userId === req.user.id,
        );
        if (!membership) throw notFound('organization not found');
        if (ROLE_RANK[membership.role] < ROLE_RANK[minimumRole]) {
          throw forbidden(`this action requires the ${minimumRole} role`);
        }
        req.membership = membership;
        req.org = store.orgs.get(membership.orgId);
      };
    },

    staff(req) {
      if (req.user?.isStaff !== true) throw forbidden('staff only');
    },
  };
}
