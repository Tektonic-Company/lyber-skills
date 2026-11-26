export class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const badRequest = (message) => new HttpError(400, 'invalid_request', message);
export const unauthorized = (message = 'authentication required') => new HttpError(401, 'unauthorized', message);
export const paymentRequired = (message) => new HttpError(402, 'insufficient_credits', message);
export const forbidden = (message = 'not allowed') => new HttpError(403, 'forbidden', message);
export const notFound = (message = 'not found') => new HttpError(404, 'not_found', message);
export const conflict = (message) => new HttpError(409, 'conflict', message);
export const tooManyRequests = (message) => new HttpError(429, 'rate_limited', message);
export const badGateway = (message) => new HttpError(502, 'upstream_error', message);

const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
};

export function json(status, body) {
  return { status, headers: { ...JSON_HEADERS }, body: JSON.stringify(body) };
}

export function parseJson(raw) {
  if (raw === undefined || raw === null || raw === '') return {};
  let value;
  try {
    value = JSON.parse(raw);
  } catch {
    throw badRequest('body must be valid JSON');
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw badRequest('body must be a JSON object');
  }
  return value;
}

export function requireText(value, field, maxLength) {
  if (typeof value !== 'string' || value.trim() === '' || value.trim().length > maxLength) {
    throw badRequest(`${field} must be a string of 1-${maxLength} characters`);
  }
  return value.trim();
}

export function optionalText(value, field, maxLength) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string' || value.length > maxLength) {
    throw badRequest(`${field} must be a string of at most ${maxLength} characters`);
  }
  return value;
}

function segments(path) {
  return path.split('/').filter(Boolean);
}

function matchPattern(pattern, parts) {
  if (pattern.length !== parts.length) return null;
  const params = {};
  for (let i = 0; i < pattern.length; i += 1) {
    if (pattern[i].startsWith(':')) {
      params[pattern[i].slice(1)] = parts[i];
    } else if (pattern[i] !== parts[i]) {
      return null;
    }
  }
  return params;
}

function decodeParams(params) {
  const decoded = {};
  for (const [name, value] of Object.entries(params)) {
    try {
      decoded[name] = decodeURIComponent(value);
    } catch {
      throw badRequest(`invalid path parameter ${name}`);
    }
  }
  return decoded;
}

function lowerCaseHeaders(headers = {}) {
  const result = {};
  for (const [name, value] of Object.entries(headers)) result[name.toLowerCase()] = value;
  return result;
}

export class Router {
  constructor({ onError } = {}) {
    this.stack = [];
    this.routes = [];
    this.mounts = [];
    this.onError = onError;
  }

  use(...handlers) {
    this.stack.push(...handlers);
    return this;
  }

  add(method, path, ...handlers) {
    this.routes.push({ method, pattern: segments(path), handlers });
    return this;
  }

  get(path, ...handlers) {
    return this.add('GET', path, ...handlers);
  }

  post(path, ...handlers) {
    return this.add('POST', path, ...handlers);
  }

  put(path, ...handlers) {
    return this.add('PUT', path, ...handlers);
  }

  patch(path, ...handlers) {
    return this.add('PATCH', path, ...handlers);
  }

  delete(path, ...handlers) {
    return this.add('DELETE', path, ...handlers);
  }

  mount(prefix, router) {
    this.mounts.push({ prefix: segments(prefix), router });
    return this;
  }

  resolve(method, parts) {
    for (const route of this.routes) {
      if (route.method !== method) continue;
      const params = matchPattern(route.pattern, parts);
      if (params) return { params, handlers: [...this.stack, ...route.handlers] };
    }
    for (const { prefix, router } of this.mounts) {
      if (!prefix.every((segment, i) => parts[i] === segment)) continue;
      const found = router.resolve(method, parts.slice(prefix.length));
      if (found) return { params: found.params, handlers: [...this.stack, ...found.handlers] };
    }
    return null;
  }

  async handle(request) {
    try {
      const url = new URL(request.url ?? '/', 'http://localhost');
      const found = this.resolve(request.method, segments(url.pathname));
      if (!found) throw notFound('route not found');

      let parsed;
      const req = {
        method: request.method,
        path: url.pathname,
        query: url.searchParams,
        headers: lowerCaseHeaders(request.headers),
        params: decodeParams(found.params),
        rawBody: request.body ?? '',
        json() {
          parsed ??= parseJson(this.rawBody);
          return parsed;
        },
      };

      for (const handler of found.handlers) {
        const response = await handler(req);
        if (response) return response;
      }
      return { status: 204, headers: {}, body: '' };
    } catch (error) {
      if (error instanceof HttpError) {
        return json(error.status, { error: { code: error.code, message: error.message } });
      }
      this.onError?.(error);
      return json(500, { error: { code: 'internal_error', message: 'internal error' } });
    }
  }
}
