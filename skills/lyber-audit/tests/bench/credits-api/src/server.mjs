import { createServer } from 'node:http';
import { createApp } from './app.mjs';
import { loadConfig } from './config/index.mjs';
import { createUpstreamModelClient } from './services/completions.mjs';

const MAX_BODY_BYTES = 1024 * 1024;

const config = loadConfig();
const app = await createApp({
  config,
  fetch: globalThis.fetch,
  modelClient: createUpstreamModelClient({
    fetch: globalThis.fetch,
    baseUrl: config.modelBaseUrl,
    apiKey: config.modelApiKey,
    timeoutMs: config.modelTimeoutMs,
  }),
  onError: (error) => console.error(error),
});

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.pause();
        resolve(null);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function send(res, response) {
  res.writeHead(response.status, response.headers);
  res.end(response.body);
}

const server = createServer(async (req, res) => {
  try {
    const body = await readBody(req);
    if (body === null) {
      send(res, {
        status: 413,
        headers: { 'content-type': 'application/json; charset=utf-8', connection: 'close' },
        body: JSON.stringify({ error: { code: 'payload_too_large', message: 'request body is larger than 1 MB' } }),
      });
      return;
    }
    send(res, await app.handle({ method: req.method, url: req.url, headers: req.headers, body }));
  } catch (error) {
    console.error(error);
    if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: { code: 'internal_error', message: 'internal error' } }));
  }
});

server.listen(config.port, () => {
  console.log(`credits-api listening on port ${config.port} (${config.env})`);
});
