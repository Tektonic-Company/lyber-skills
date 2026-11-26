# credits-api

The account, billing and completion service behind the assistant API.

Customers sign up, create an organization, buy credits and call `POST /v1/completions` with an API key. Every completion is priced in credits and paid from the organization's balance. Teams invite their colleagues, split their work into projects, and get notified on their own webhook when credits arrive or run low.

The service is a single Node.js process (Node 18 or later) with no runtime dependencies. Data lives in an in-memory table store (`src/lib/store.mjs`); the model provider and outbound HTTP are injected, so the whole service runs in tests without a network.

## Concepts

| Concept | What it is |
| --- | --- |
| User | A person with an email and a password. Signs in to the dashboard API with a session token. |
| Organization | The customer account. Owns the projects, the API keys, the plan and the credit balance. Every sign-up creates one. |
| Member | A user's place in an organization, with one role: `owner`, `admin` or `member`. A user can belong to several organizations. |
| Project | A named workload inside an organization, with an optional system prompt and default model. |
| API key | A secret (`crk_…`) that calls the completion API for one organization, optionally scoped to a project. |
| Credits | The organization's prepaid balance. 1 USD buys 1,000 credits. |
| Plan | Starter, Team or Scale. The plan decides which models an organization can use and how large a single completion can be. |
| Webhook | A URL of the customer's that receives signed events. |
| Staff | Our own operators. Staff accounts are flagged by the operations team and use the admin area. |

## Roles

| | owner | admin | member |
| --- | :-: | :-: | :-: |
| See projects, members, plan and balance | yes | yes | yes |
| Create and edit projects | yes | yes | |
| Create, list and revoke API keys | yes | yes | |
| Invite teammates (as admin or member) | yes | yes | |
| Register and test webhooks | yes | yes | |
| Change a member's role | yes | | |
| Buy credits, change the plan | yes | | |

## Rules

- A member sees only their organization's projects, keys, webhooks, members and billing. An organization the caller does not belong to answers 404.
- Credits never go below zero.
- Only owners manage billing: buying credits and changing the plan.
- A completion never costs more than the plan allows. Each plan caps the prompt and the output of a single completion (see Plans).
- Credits are added in two ways only: a top-up paid through the payment provider, or a grant by staff with a written reason. Both are written to the ledger.
- API keys and webhook secrets are shown once, when they are created. We keep a hash of each API key, never the key itself.
- An invitation is single-use, expires after 7 days and can be accepted only by a signed-in user with the invited email address. Nobody is invited as an owner; owners promote members from the member list, and an organization always keeps at least one owner.
- Sign-in is throttled to 10 attempts per email address every 15 minutes.

## Plans

| Plan | Price per month | Models | Max prompt tokens | Max output tokens |
| --- | --- | --- | --- | --- |
| Starter | free | `swift-1` | 8,000 | 1,024 |
| Team | $49 | `swift-1`, `deep-1` | 32,000 | 4,096 |
| Scale | $399 | `swift-1`, `deep-1` | 128,000 | 16,384 |

Plans are invoiced monthly by the payment provider. A plan change takes effect at once and changes the next invoice.

| Model | Credits per 1K input tokens | Credits per 1K output tokens |
| --- | --- | --- |
| `swift-1` | 1 | 4 |
| `deep-1` | 6 | 24 |

When a request leaves out `max_tokens`, the plan's maximum output is used.

## API

All bodies are JSON. Dashboard routes take `Authorization: Bearer <session token>`; the completion routes take `Authorization: Bearer <API key>`. Errors look like `{"error":{"code":"…","message":"…"}}`.

### Accounts

| Method | Path | Who | What |
| --- | --- | --- | --- |
| POST | `/v1/signup` | anyone | Create a user and their organization (`email`, `password`, `name`, `organization`). Returns a session token. |
| POST | `/v1/sessions` | anyone | Sign in with `email` and `password`. Sessions last 12 hours. |
| GET | `/v1/me` | signed in | The current user and their organizations. |
| PATCH | `/v1/me` | signed in | Change your display `name`. |
| GET | `/v1/orgs/:orgId/members` | member | List the members and their roles. |
| PATCH | `/v1/orgs/:orgId/members/:userId` | owner | Change a member's `role`. |
| POST | `/v1/orgs/:orgId/invitations` | admin | Invite an `email` with a `role` (`admin` or `member`). Returns the invitation token; the dashboard emails the link. |
| POST | `/v1/invitations/accept` | signed in | Accept an invitation with its `token`. |

### Projects and API keys

| Method | Path | Who | What |
| --- | --- | --- | --- |
| GET | `/v1/orgs/:orgId/projects` | member | List projects. |
| POST | `/v1/orgs/:orgId/projects` | admin | Create a project (`name`, `description`, `systemPrompt`, `defaultModel`). |
| GET | `/v1/orgs/:orgId/projects/:projectId` | member | Read a project. |
| PATCH | `/v1/orgs/:orgId/projects/:projectId` | admin | Edit a project. |
| GET | `/v1/orgs/:orgId/keys` | admin | List API keys (prefix only). |
| POST | `/v1/orgs/:orgId/keys` | admin | Create a key (`name`, optional `projectId`). The secret is in this response only. |
| DELETE | `/v1/orgs/:orgId/keys/:keyId` | admin | Revoke a key. |

### Billing

| Method | Path | Who | What |
| --- | --- | --- | --- |
| GET | `/v1/orgs/:orgId/billing` | member | Plan, balance, the last 50 ledger entries and the last 20 top-ups. |
| POST | `/v1/orgs/:orgId/billing/topups` | owner | Start a top-up of `amountCents` (from $10 to $5,000). Returns a checkout link; the credits arrive when the provider confirms the payment. |
| PUT | `/v1/orgs/:orgId/billing/plan` | owner | Switch to another `plan`. |
| POST | `/v1/billing/webhook` | payment provider | Payment events, signed by the provider. |

The provider signs each event with the shared `PAYMENTS_WEBHOOK_SECRET`: the `x-payments-signature` header is `t=<unix seconds>,sig=<hex HMAC-SHA256 of "<t>.<raw body>">`, and a signature older than 5 minutes is refused. A `payment.succeeded` event credits its pending top-up once; `payment.failed` closes it; other event types are acknowledged and ignored.

### Webhooks

| Method | Path | Who | What |
| --- | --- | --- | --- |
| POST | `/v1/orgs/:orgId/webhooks` | admin | Register a `url` for some `events` (default: all), up to 10 per organization. Returns the signing secret once. |
| POST | `/v1/orgs/:orgId/webhooks/:webhookId/test` | admin | Send a `webhook.test` event now and show the endpoint's answer. |

Events: `credits.added` (a top-up was paid), `credits.low` (the balance fell under 5,000 credits), `plan.changed`. Each delivery is a `POST` with the event as JSON and an `x-webhook-signature: t=<unix seconds>,sig=<hex HMAC-SHA256 of "<t>.<body>">` header made with the endpoint's secret. Deliveries time out after 5 seconds and do not follow redirects.

### Completions

| Method | Path | Who | What |
| --- | --- | --- | --- |
| GET | `/v1/models` | API key | The models of the organization's plan, their prices, and the model provider's current status. |
| POST | `/v1/completions` | API key | Run a completion: `messages` (`role` and `content`), optional `model` and `max_tokens`. |

A project key adds the project's system prompt in front of the messages and uses the project's default model. A request whose largest possible cost (prompt plus `max_tokens`) is more than the balance is refused with `402`. The answer carries the reply, the token usage and the credits charged and left.

### Admin (staff only)

| Method | Path | What |
| --- | --- | --- |
| GET | `/v1/admin/orgs` | Every organization with its plan, balance and member count. |
| POST | `/v1/admin/orgs/:orgId/credits` | Grant `credits` (1 to 10,000,000) with a `reason`. |

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `NODE_ENV` | `development` | `development`, `test` or `production`. Selects the environment block in `src/config/index.mjs`. |
| `PORT` | `8080` | HTTP port. |
| `MODEL_API_KEY` | none (required in production) | Credential for the model provider. |
| `MODEL_BASE_URL` | per environment | Base URL of the model provider's API. |
| `PAYMENTS_WEBHOOK_SECRET` | random in development (required in production) | Shared secret the payment provider signs events with. |

Production runs with `NODE_ENV=production`, `MODEL_API_KEY` and `PAYMENTS_WEBHOOK_SECRET` set by the deploy pipeline.

## Running

```sh
npm start        # node src/server.mjs
npm test         # node --test, functional suite
```

The server reads request bodies up to 1 MB.

## Layout

```
src/
  server.mjs            HTTP entry point
  app.mjs               wires the store, services and routes
  config/index.mjs      plans, models, environments
  lib/http.mjs          router, JSON helpers, errors
  lib/auth.mjs          passwords, session tokens, API keys, role checks
  lib/store.mjs         in-memory tables
  services/             accounts, billing, completions, outbound webhooks
  routes/               one module per area
test/                   node:test functional suite
```
