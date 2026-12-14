# Paid AI APIs, credits and billing

Read this page when the repository sells or meters something per use: model calls, credits, plans, trials, referrals or top-ups. Signals: balance or ledger tables, usage records, price tables, payment webhooks, promo codes, referral links, key budgets and credit-grant tools. Here the attacker is often a signed-up user, and the loss is money.

## What counts

- A finding is a path that yields credit or service nobody paid for, charges the wrong account, or spends another account's balance.
- Farming counts when it breaks a rule the repository states: one bonus per mailbox, one reward per paying referral, a cap per recipient.
- A limit enforced only in the interface, or only after the provider call, is a finding when a direct API call gets past it.
- Prices and trial sizes are business choices. A trial the same mailbox or account can claim twice, against the stated rule, is a flaw.
- If the rule lives only in a payment dashboard, on a chain or in another system outside the repository, record a lead.

## Bonuses, trials and referrals

- Check how the code tells that two sign-ups share a mailbox. The key must be lowercase and drop any plus tag; for gmail.com and googlemail.com, it also drops dots and joins the two domains.
- Check that the bonus waits for a verified email. A domain blocklist, if the code keeps one, must run at bonus time on every sign-up door.
- Check that the bonus is granted once, under a unique key on the normalized address, not by a check-then-insert that parallel sign-ups both pass.
- Check other doors to a fresh identity: social sign-in, phone numbers, deleted and re-created accounts. A second door must not mean a second bonus.
- Referrals: check self-referral through a second mailbox or the same payment method, and rewards paid before the referred user pays.
- Check caps per referrer, and that rewards are reversed when the referred payment is refunded or charged back.
- Promo codes: one redemption per account under a unique key, codes nobody can guess, and expiry and caps checked in one statement.

## Credits and the balance

- Find every function that changes a balance: top-up, grant, refund, adjustment, promo, referral, usage charge. Check who may call each one.
- Check which account pays for each call. It must come from the key's stored record; a header or body field naming an account counts only after a membership check.
- Check amounts for negative, zero, huge, fractional, string and wrong-currency values. A negative charge is a free grant. In JavaScript `NaN` fails every comparison, so `balance < cost` lets it through. Postgres ranks `'NaN'` above every number, so `balance >= 0` holds.
- Check that replaying a grant, refund or webhook cannot add credit twice. Look for a unique key on the ledger row. Key it on the payment, not only the event id: `checkout.session.completed` and `payment_intent.succeeded` describe one payment.
- Check balance updates for races. A read, a check and a separate write let parallel requests overspend; look for one conditional update or a row lock.
- Check rounding. A per-call cost that rounds down to zero makes the call free, and floats drift. Check units: cents against dollars, zero-decimal currencies such as JPY, prices per million tokens.
- Check every database function and trigger that changes a balance: who can execute it, and who can insert the row that fires it. Each must take the caller from the session, such as `auth.uid()`, never from an argument. For grants and `search_path`, see [data.md](data.md).
- Check what a refund or chargeback does to credit already spent. Promo credit must never be refunded as money. Expired credit must not be spent, and spending must follow the stated order.

## Budgets and model spend

- Check that per-key and per-account budgets are enforced on the server before the provider call, with the worst-case cost reserved first. Each reservation must be settled once on every path: success, provider error, timeout, client abort.
- Check that the charge uses the provider's reported usage, priced for the model actually served. A model missing from the price table must be refused, never priced at zero; pricing and routing must use one model name.
- Check what the client controls: `max_tokens`, model, tool rounds, loop count, number of choices, image size. Each needs a server cap tied to the plan.
- Check which request fields reach the provider. Forwarding the body whole lets a caller set options the price does not cover, such as a priority tier.
- On a client disconnect mid-stream, the provider call must stop, and the caller still pays for tokens already produced. A charge read only from the final usage chunk makes an aborted stream free.
- Check retries. If the provider fails after partial output or a gateway retries, the user pays once, deduplicated by request id.
- Check plan limits on the server: models, rates, context size, seats, features. After an upgrade, downgrade, cancel or failed renewal, the account keeps only what the stated rule gives.

## Keys, payments and messages

- Provider keys must never reach the browser. Provider errors passed back raw can carry the upstream key, account id or internal URL.
- For key revocation and scope, see [identity-and-http.md](identity-and-http.md).
- Payment webhooks: see [messaging.md](messaging.md). A Next.js route must verify the signature over `await request.text()`, never over re-serialized JSON.
- Check that credit follows a payment the server confirmed: a verified webhook or a fetch from the provider. A success redirect, metadata the browser chose, or a `checkout.session.completed` whose `payment_status` is `unpaid` credits nothing.
- For crypto payments, credit waits for the required confirmations and matches the amount, chain, asset and recipient on the order. A token symbol proves nothing. One transaction can hold several transfers. Count each payment once. See [web3-and-payments.md](web3-and-payments.md) for settlement and event identity.
- Check every route that sends mail or SMS: verification, invites, resends, receipts. Without a cap per recipient and per account, a script drains the quota and blocks sign-in mail for everyone. Mail the auth service sends itself is capped in its settings, outside the repository: record a lead.

## Proving it

- Assert the rule itself, so the test fails on today's code and passes after the fix.
- Write the money rules as guarantees first: one welcome credit per mailbox, a balance never below zero, one credit per payment.
- Stub the model provider, the payment provider and the mailer, and record what they receive. Use keys made up in the test; stripe-node's `webhooks.generateTestHeaderString` signs a webhook offline.
- Drive the real handler through its real auth and middleware: sign-up, referral claim, grant, completion route, webhook or database function.
- Build the abuse in the test: an aliased second sign-up, a self-referral, a negative grant, a replayed webhook, or `max_tokens` above the plan.
- Assert the call is refused or clamped to the plan, and the balance and ledger are unchanged. The model stub never receives more than the plan allows.
- For races, fire two charges at once against a balance that covers one. Assert one succeeds and the balance stays at or above zero. Make each database stand-in call yield, so both requests read before either writes.
- Against Postgres, hold the row with `SELECT ... FOR UPDATE` from a third connection. Release it once `pg_stat_activity` shows both calls waiting.
- For metering, have the model stub stream three chunks with no usage record, then abort. Assert the caller is charged for those chunks.
- For mail caps, call the route once past the cap and assert the mailer stub got no extra message.
- For database functions, call them in the suite's database tests as the anonymous and signed-in roles. Assert a permission error, or that no other account's balance changed. Without a local database, it stays a lead whose `settle` names this test.
- When a hosted auth service creates users, insert the user row in the local database so the repository's own trigger runs.
- Use no network and start no app server. A local database the repository already defines is allowed; ask the user first when anything must be downloaded.

## Categories

- CWE-639: authorization bypass through a user-controlled key
- CWE-837: improper enforcement of a single, unique action
- CWE-1289: improper validation of unsafe equivalence in input
- CWE-1470: improper external identity verification
- CWE-841: improper enforcement of behavioral workflow
- CWE-799: improper control of interaction frequency
- CWE-1284: improper validation of specified quantity in input
- CWE-362: race condition on a shared resource
- CWE-367: time-of-check time-of-use race condition
- CWE-1339: insufficient precision of a real number
- CWE-602: client-side enforcement of server-side security
- CWE-770: allocation of resources without limits or throttling
- CWE-347: improper verification of a cryptographic signature
- CWE-294: authentication bypass by capture-replay
- CWE-349: acceptance of extraneous untrusted data with trusted data
- CWE-250: execution with unnecessary privileges
- CWE-807: reliance on untrusted inputs in a security decision
- CWE-522: insufficiently protected credentials
- CWE-672: operation on a resource after expiration or release
