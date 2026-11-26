import { randomBytes } from 'node:crypto';

export const PLANS = {
  starter: {
    name: 'Starter',
    monthlyPriceCents: 0,
    models: ['swift-1'],
    maxInputTokens: 8_000,
    maxOutputTokens: 1_024,
  },
  team: {
    name: 'Team',
    monthlyPriceCents: 4_900,
    models: ['swift-1', 'deep-1'],
    maxInputTokens: 32_000,
    maxOutputTokens: 4_096,
  },
  scale: {
    name: 'Scale',
    monthlyPriceCents: 39_900,
    models: ['swift-1', 'deep-1'],
    maxInputTokens: 128_000,
    maxOutputTokens: 16_384,
  },
};

export const MODELS = {
  'swift-1': { upstream: 'swift-1-2026-09', inputCreditsPer1k: 1, outputCreditsPer1k: 4 },
  'deep-1': { upstream: 'deep-1-2026-10', inputCreditsPer1k: 6, outputCreditsPer1k: 24 },
};

export const CREDITS_PER_CENT = 10;

const ENVIRONMENTS = {
  development: {
    checkoutBaseUrl: 'https://checkout.sandbox.payments.example.net/c',
    modelBaseUrl: 'http://127.0.0.1:9090/v1',
  },
  test: {
    checkoutBaseUrl: 'https://checkout.sandbox.payments.example.net/c',
    modelBaseUrl: 'http://127.0.0.1:9090/v1',
  },
  production: {
    checkoutBaseUrl: 'https://checkout.payments.example.net/c',
    modelBaseUrl: 'https://inference.models.example.net/v1',
    sessionSigningKey: '56aa85f7a8bf3905db7179ba5e4132a7fc9b1627',
  },
};

function required(env, name) {
  const value = env[name];
  if (!value) throw new Error(`${name} must be set`);
  return value;
}

export function loadConfig(env = process.env) {
  const name = env.NODE_ENV || 'development';
  if (!Object.hasOwn(ENVIRONMENTS, name)) throw new Error(`unknown NODE_ENV "${name}"`);
  const settings = ENVIRONMENTS[name];
  const production = name === 'production';

  return {
    env: name,
    port: Number(env.PORT || 8080),
    checkoutBaseUrl: settings.checkoutBaseUrl,
    modelBaseUrl: env.MODEL_BASE_URL || settings.modelBaseUrl,
    modelApiKey: production ? required(env, 'MODEL_API_KEY') : env.MODEL_API_KEY || '',
    modelTimeoutMs: 120_000,
    sessionSigningKey: settings.sessionSigningKey ?? randomBytes(32).toString('hex'),
    sessionTtlSeconds: 12 * 60 * 60,
    paymentsWebhookSecret: production
      ? required(env, 'PAYMENTS_WEBHOOK_SECRET')
      : env.PAYMENTS_WEBHOOK_SECRET || randomBytes(32).toString('hex'),
    paymentsToleranceSeconds: 5 * 60,
    invitationTtlSeconds: 7 * 24 * 60 * 60,
    loginMaxAttempts: 10,
    loginWindowSeconds: 15 * 60,
    minTopupCents: 1_000,
    maxTopupCents: 500_000,
    lowBalanceCredits: 5_000,
    webhookTimeoutMs: 5_000,
  };
}
