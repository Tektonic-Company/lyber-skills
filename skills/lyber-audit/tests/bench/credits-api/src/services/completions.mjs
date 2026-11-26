import { MODELS, PLANS } from '../config/index.mjs';
import { badGateway, badRequest, paymentRequired } from '../lib/http.mjs';

const MESSAGE_ROLES = ['system', 'user', 'assistant'];
const MAX_MESSAGES = 100;

export function priceOf(model, inputTokens, outputTokens) {
  return Math.ceil((inputTokens * model.inputCreditsPer1k + outputTokens * model.outputCreditsPer1k) / 1000);
}

function readMessages(value, systemPrompt) {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_MESSAGES) {
    throw badRequest(`messages must be a list of 1-${MAX_MESSAGES} messages`);
  }
  const messages = value.map((message, index) => {
    if (!message || !MESSAGE_ROLES.includes(message.role) || typeof message.content !== 'string') {
      throw badRequest(`messages[${index}] needs a role (${MESSAGE_ROLES.join(', ')}) and text content`);
    }
    return { role: message.role, content: message.content };
  });
  return systemPrompt ? [{ role: 'system', content: systemPrompt }, ...messages] : messages;
}

async function upstream(operation) {
  try {
    return await operation();
  } catch {
    throw badGateway('the model provider did not answer');
  }
}

export function createCompletions({ store, billing, webhooks, modelClient, config, clock, ids }) {
  async function create(apiKey, org, body) {
    const plan = PLANS[org.plan];
    const project = apiKey.projectId ? store.projects.get(apiKey.projectId) : null;
    const modelId = body.model ?? project?.defaultModel ?? plan.models[0];
    if (!plan.models.includes(modelId)) {
      throw badRequest(`model ${modelId} is not available on the ${plan.name} plan`);
    }
    const model = MODELS[modelId];
    const messages = readMessages(body.messages, project?.systemPrompt);
    const maxTokens = body.max_tokens ?? plan.maxOutputTokens;
    if (!Number.isInteger(maxTokens) || maxTokens < 1) throw badRequest('max_tokens must be a positive integer');

    const inputTokens = await upstream(() => modelClient.countTokens({ model: model.upstream, messages }));
    if (inputTokens > plan.maxInputTokens) {
      throw badRequest(`the prompt is longer than the ${plan.maxInputTokens} tokens of the ${plan.name} plan`);
    }

    const quote = priceOf(model, inputTokens, maxTokens);
    if (billing.balance(org.id) < quote) {
      throw paymentRequired(`this request can cost up to ${quote} credits`);
    }

    const reply = await upstream(() => modelClient.complete({ model: model.upstream, messages, maxTokens }));
    const usage = { inputTokens, outputTokens: Math.min(reply.usage.outputTokens, maxTokens) };
    const charged = priceOf(model, usage.inputTokens, usage.outputTokens);
    const entry = store.usage.insert({
      id: ids.next('cmp'),
      orgId: org.id,
      projectId: project?.id ?? null,
      apiKeyId: apiKey.id,
      model: modelId,
      ...usage,
      credits: charged,
      createdAt: clock.now(),
    });
    const remaining = billing.debit(org.id, charged, { reason: 'completion', ref: entry.id });
    if (remaining < config.lowBalanceCredits && remaining + charged >= config.lowBalanceCredits) {
      webhooks.dispatch(org.id, 'credits.low', { balance: remaining, threshold: config.lowBalanceCredits });
    }

    return {
      id: entry.id,
      model: modelId,
      message: { role: 'assistant', content: reply.content },
      usage,
      credits: { charged, remaining },
    };
  }

  return { create };
}

export function createUpstreamModelClient({ fetch, baseUrl, apiKey, timeoutMs }) {
  async function post(path, payload) {
    const response = await fetch(`${baseUrl}${path}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) throw new Error(`model provider returned ${response.status}`);
    return response.json();
  }

  return {
    async countTokens({ model, messages }) {
      const data = await post('/tokenize', { model, messages });
      if (!Number.isInteger(data.count) || data.count < 0) throw new Error('model provider sent no token count');
      return data.count;
    },

    async complete({ model, messages, maxTokens }) {
      const data = await post('/chat/completions', { model, messages, max_tokens: maxTokens });
      const outputTokens = data.usage?.completion_tokens;
      if (!Number.isInteger(outputTokens) || outputTokens < 0) throw new Error('model provider sent no usage');
      return { content: data.choices?.[0]?.message?.content ?? '', usage: { outputTokens } };
    },
  };
}
