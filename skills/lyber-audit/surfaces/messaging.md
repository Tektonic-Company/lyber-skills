# Messaging, webhooks and RPC

Read this page when components talk through messages rather than plain page requests. Signals: inbound webhooks, queues and workers, pub/sub, event buses, jobs that consume events, gRPC or other RPC, GraphQL, WebSocket protocols and custom wire formats. Follow each message from its producer to its side effect.

## What counts

- "Internal" is not authentication. A finding is a call accepted from a peer the code never verified, or one naming an account the peer does not own.
- A schema proves shape, not origin, authority, order or safe values. Follow decoded fields to the side effect before trusting them.
- Broker guarantees are not application guarantees. Duplicate, late or reordered delivery is a finding when it breaks a stated rule, such as one credit per payment.
- A parser disagreement needs two real consumers that decode the same bytes differently, with a security-relevant value in between.
- If the proof needs broker ACLs, service-mesh identity or topic wiring the repository does not hold, record a lead.

## Webhooks and callbacks

- Check every inbound webhook for signature verification over the raw body bytes, with a constant-time comparison, before any side effect.
- Check the timestamp window and dedup by event id. A valid old event replayed must not apply twice.
- Check which body fields decide the effect: account, amount, currency, status. Confirm they are signed or re-fetched, and matched to the stored order.
- Check callback and reply correlation ids. Predictable, reused or global ids let one caller's reply complete another caller's operation.
- Check outbound webhook URLs that users set. Internal addresses must be refused, or the server probes its own network; [infrastructure.md](infrastructure.md) lists the bypasses.

## Queues, events and workers

- For each consumer, find where the caller's identity comes from: an authenticated producer, or a field in the body. A body that claims "admin" or "system" proves nothing.
- Check topic, queue, partition and reply-queue names built from input. A producer or subscriber must not reach another tenant's channel or a wildcard.
- Check dead-letter queues, error topics and retry logs for secrets and other tenants' payloads that a lower-trust reader can see.
- Check deserialization. A format that builds arbitrary objects, such as pickle, Java serialization or YAML tags, must not read untrusted message content.

## Delivery, order and transactions

- For every side effect (charge, credit, email, state change), find the dedup key. Is it checked before the effect, in the same transaction, and scoped per tenant and operation?
- Check what happens when a message arrives twice, late or out of order. An older event must not overwrite newer state or revive revoked access.
- Who may renew a job's lease, save the result and acknowledge it? After a lease expires or a visibility timeout passes, which worker owns completion?
- Check acknowledgment order. A crash before commit can lose work already acknowledged. A crash after commit can cause redelivery. Look for an inbox or outbox and the rule that keeps the effect from repeating.
- Check flows split across consumers. If step two fails, step one must roll back or be compensated under current rights.

## RPC, GraphQL and streams

- Check that auth middleware or interceptors cover every method: unary and streaming, reflection, health, gateway-transcoded routes and compatibility services.
- Check that the channel identity, such as mTLS or a service token, is bound to the user or tenant the call names. A caller-supplied field must not choose the account.
- For streams, subscriptions and batches, check each item's authorization, and that access ends when the role or token is revoked.
- GraphQL: check authorization in nested resolvers, not only on the top query. Aliases and batched operations reach the same resolver many times.
- Check unknown enum values, missing discriminators and zero defaults. A default branch must deny, not grant. In proto3 a missing enum field reads as its first value, so that value must grant nothing.
- Check that envelope fields used for authorization match the body the handler acts on. Compare how gateway and handler decode duplicate and unknown fields.

## Proving it

- Assert the rule itself, so the test fails on today's code and passes after the fix.
- Build the message in the test. For webhooks, sign it with a test secret, then tamper: change the amount, drop the signature, use an old timestamp, resend the event id.
- Send it to the real webhook route with the raw body, through the real middleware. Freeze the clock for timestamp checks.
- For queues, call the real consumer with an in-memory message or the suite's fake broker. Deliver twice, out of order, and with a forged sender field.
- For RPC and GraphQL, use the framework's in-process client, or execute the schema with the real context builder. Call as one user for another user's object.
- Stub the payment provider, the mailer and any outside API, and record their calls. Use no real secrets.
- Assert the message is refused or ignored, the side effect ran at most once, and no stub received a forbidden call.
- Use no network and start no app server. A local database the repository already defines is allowed; ask the user first when anything must be downloaded.

## Categories

- CWE-940: improper verification of the source of a communication channel
- CWE-349: acceptance of extraneous untrusted data with trusted data
- CWE-347: improper verification of a cryptographic signature
- CWE-294: authentication bypass by capture-replay
- CWE-208: observable timing discrepancy
- CWE-306: missing authentication for a critical function
- CWE-639: authorization bypass through a user-controlled key
- CWE-863: incorrect authorization
- CWE-837: improper enforcement of a single, unique action
- CWE-696: incorrect behavior order
- CWE-362: race condition on a shared resource
- CWE-841: improper enforcement of behavioral workflow
- CWE-436: interpretation conflict
- CWE-502: deserialization of untrusted data
- CWE-918: server-side request forgery

Adapted from Cloudflare's security-audit skill (MIT). See ../NOTICE.
