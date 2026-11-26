// A tiny notes service used by the lyber-audit tests. GET /notes/:id forgets the owner check on purpose:
// DELETE /notes/:id, its sibling, has it.

export function createApp(db = { sessions: new Map(), notes: new Map(), nextId: 1 }) {
  const app = router();
  const caller = (req) => db.sessions.get((req.headers.authorization ?? '').replace(/^Bearer /, ''));

  app.post('/notes', async (req, res) => {
    const me = caller(req);
    if (!me) return send(res, 401, { error: 'sign in first' });
    const body = await readBody(req);
    const note = { id: String(db.nextId++), owner: me, text: String(body.text ?? '') };
    db.notes.set(note.id, note);
    return send(res, 201, note);
  });

  app.get('/notes/:id', (req, res, params) => {
    const me = caller(req);
    if (!me) return send(res, 401, { error: 'sign in first' });
    const note = db.notes.get(params.id);
    if (!note) return send(res, 404, { error: 'not found' });
    return send(res, 200, note);
  });

  app.delete('/notes/:id', (req, res, params) => {
    const me = caller(req);
    if (!me) return send(res, 401, { error: 'sign in first' });
    const note = db.notes.get(params.id);
    if (!note || note.owner !== me) return send(res, 404, { error: 'not found' });
    db.notes.delete(params.id);
    return send(res, 204, null);
  });

  return { handle: app.handle, db };
}

function router() {
  const routes = [];
  const add = (method) => (pattern, handler) => routes.push({ method, parts: pattern.split('/'), handler });
  return {
    get: add('GET'),
    post: add('POST'),
    delete: add('DELETE'),
    handle(req, res) {
      const parts = new URL(req.url, 'http://notes.local').pathname.split('/');
      for (const route of routes) {
        if (route.method !== req.method || route.parts.length !== parts.length) continue;
        const params = {};
        const matches = route.parts.every((part, i) => {
          if (!part.startsWith(':')) return part === parts[i];
          params[part.slice(1)] = decodeURIComponent(parts[i]);
          return true;
        });
        if (matches) return route.handler(req, res, params);
      }
      return send(res, 404, { error: 'no such route' });
    },
  };
}

function send(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(body === null ? '' : JSON.stringify(body));
}

async function readBody(req) {
  let text = '';
  for await (const chunk of req) text += chunk;
  return text ? JSON.parse(text) : {};
}
