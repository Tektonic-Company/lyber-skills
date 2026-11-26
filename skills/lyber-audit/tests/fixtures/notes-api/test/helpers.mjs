import { Readable } from 'node:stream';
import { createApp } from '../server.mjs';

// Calls the app's real router in the test process: no server, no port.
export function call(app, method, url, { session, body } = {}) {
  return new Promise((resolve) => {
    const req = Readable.from(body === undefined ? [] : [JSON.stringify(body)]);
    Object.assign(req, { method, url, headers: session ? { authorization: `Bearer ${session}` } : {} });
    const res = {
      status: 0,
      writeHead(status) {
        this.status = status;
        return this;
      },
      end(text) {
        resolve({ status: this.status, body: text ? JSON.parse(text) : null });
      },
    };
    app.handle(req, res);
  });
}

// Two users, each with a session.
export function twoUsers() {
  const app = createApp();
  app.db.sessions.set('alice-session', 'alice');
  app.db.sessions.set('bob-session', 'bob');
  return app;
}
