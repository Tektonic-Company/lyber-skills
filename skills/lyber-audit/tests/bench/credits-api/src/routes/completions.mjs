import { MODELS, PLANS } from '../config/index.mjs';
import { json } from '../lib/http.mjs';

const UPSTREAM_STATUS_URL = 'https://status.models.example.net/api/v2/status.json';
const STATUS_TTL_MS = 60_000;
const STATUS_VALUES = ['operational', 'degraded', 'outage'];

export function register(router, { auth, completions, fetch, clock }) {
  let cached = { value: 'unknown', checkedAt: -Infinity };
  let pending = null;

  async function fetchStatus() {
    let value = 'unknown';
    try {
      const response = await fetch(UPSTREAM_STATUS_URL, { signal: AbortSignal.timeout(2_000) });
      const data = response.ok ? await response.json() : null;
      if (STATUS_VALUES.includes(data?.status)) value = data.status;
    } catch {
      value = 'unknown';
    }
    cached = { value, checkedAt: clock.now() };
    return value;
  }

  function upstreamStatus() {
    if (clock.now() - cached.checkedAt < STATUS_TTL_MS) return cached.value;
    pending ??= fetchStatus().finally(() => {
      pending = null;
    });
    return pending;
  }

  router.get('/v1/models', auth.apiKey, async (req) => {
    const plan = PLANS[req.org.plan];
    const models = plan.models.map((id) => ({
      id,
      inputCreditsPer1k: MODELS[id].inputCreditsPer1k,
      outputCreditsPer1k: MODELS[id].outputCreditsPer1k,
      maxOutputTokens: plan.maxOutputTokens,
    }));
    return json(200, { models, upstream: await upstreamStatus() });
  });

  router.post('/v1/completions', auth.apiKey, async (req) => {
    const result = await completions.create(req.apiKey, req.org, req.json());
    return json(200, result);
  });
}
