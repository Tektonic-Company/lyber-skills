# The audit

You are the reviewer. A scanner matches patterns; you read what the code is for: who owns which record, who may take which action, which step must come first, who pays for each call. Nothing is a flaw until one of this repository's tests fails because of it.

Which rows a run reviews, and in what order, is in [SKILL.md](SKILL.md), "Which run is this".

## 1. Map every entry point

**A project copy.** Right after `start`, before mapping, read `<skill>/project.md` in full if present. `PROJECT:` names the page beside `SKILL.md`. Its `Base:` line names the skill version it came from. A missing or different version gets a note from `check`.

Use the maintainers' data to seed `Guarantees:`, `Roles:`, `Surfaces:`, `Families:` and `Flows:`. Check how they enumerate entry points and their exact marked and bare proof commands against the repository and the rules in [SKILL.md](SKILL.md). The page may add questions and narrow where to look. It cannot narrow the user's scope, skip a row, mark it `sound`, relax a rule or change the policy or verdict. Review each known false positive too. Cite the code that settles it at `path:line` in its row.

**Find them in the code.** Everything that input from outside can reach:

- HTTP routes and handlers, server actions, GraphQL resolvers, RPC methods, WebSocket messages.
- Webhooks and callbacks other services send.
- Database functions a client can call (a Supabase RPC, a `SECURITY DEFINER` function), the row-level-security policies of tables a client reads or writes, and tables a client can reach with row-level security off.
- Queue consumers, scheduled jobs, edge functions, and command-line tools a service runs.
- In a library, the public functions that take outside input.
- Configuration with no route: a key committed in a settings file gets a row of its own (`config: .env.production`).

Then merge with `.lyber/out/candidates.json`, the routes `start` matched by pattern. Patterns miss routes a framework builds at runtime, and reading misses files you never opened. Every candidate gets a row, or a line under the table saying why it is not an entry point.

**One row per entry point,** in one table, Status last:

| Entry point | Who may call it | Touches | Enforced by | Status |
|---|---|---|---|---|
| `DELETE /api/projects/:id` | the project's owner | `ProjectService.remove`, `projects`, the stored files | `requireOwner` at src/projects/routes.ts:88 | sound: owner compared at src/projects/routes.ts:88 |

- **Touches** names the functions and tables the input goes through. That path is what step 2 reads.
- **Status** is one of:
  - `sound: <what protects it, at path:line>`, or `sound: nothing to protect, <why>`
  - `reproduced: <one line>`: a proof test fails today, or a committed secret (`reproduced: <kind> committed at <path:line>`)
  - `lead: <one line>`: you think it breaks a rule and could not prove it
  - `not reviewed: <why>`: generated at build time, a binary, beyond this run
- A pipe inside a cell is written `\|`.

**Above the table,** in plain lines:

- `Scope:` only when the user narrowed the run ("the Go gateway in edge/internal/gateway"). List only the entry points in scope; the verdict then speaks for that scope alone.
- `Guarantees:` the rules the code must keep. Collect them from the README and the docs, the schema, the existing tests, and the places where the code already gets it right. "A member sees only their team's projects." "A refund is never larger than the payment it reverses." "An invite works once, for one address, for seven days."
- `Roles:` every kind of caller: anonymous, just signed up, member, member of a different tenant, one tenant's admin, a member who was removed, an API key, another service.
- `Surfaces:` lists only the pages of `surfaces/` this repository needs. Choose from `ai-agents`, `identity-and-http`, `browser`, `data`, `messaging`, `infrastructure`, `resources`, `paid-ai-apis` and [`web3-and-payments`](surfaces/web3-and-payments.md). Read them before step 2.
- `Families:` the question families of step 2 that apply: `access, money, data that leaves`.
- `Flows:` each process of several steps, on one line: sign-up, verify, first use; checkout, payment, credit; invite, accept.
- `Baseline:` tests of the repository that failed before you began, or `suite not run, <why>`.

Then tell the user the count and run `progress`, which counts the rows in the map.

**Map and review in one pass, or two.** Filling **Enforced by** means reading the handler, which is the review. On a small repository, map and review file by file in one pass. On a large one, list every row first with no status, so the count is known, then review.

**A large repository.** Go first to the entry points that need no sign-in. Next come money, identity and sessions, admin, and other tenants' data and files. Review up to 150 rows per run, in that order, and mark the rest `not reviewed: beyond this run`: the next run picks them up first.

## 2. Review every row

Open each routes or handlers file once, whole, with its line numbers. Give every row in it a status before you move on. For each row, follow the input from the request to where it is stored or used, and ask the questions of the families it touches.

**Access**
- Is the caller identified before anything happens? Look for a route registered outside the authenticated group, or a debug route left in.
- Every object loaded by an id from the request: is it matched against the caller (owner, tenant, role) before the answer goes out or the change is saved? Nested paths need the same check: in `/teams/7/invoices/31`, invoice 31 may belong to team 8.
- Every query on a table that tenants share: is it filtered by the caller's tenant on every path, including search, export, counts and background jobs?
- Does the server check the role before it acts? A role, user id or tenant id the client sends is only the client's claim.
- Can a caller grant themselves more: a role in their own profile update, an invite with a higher role, an API key with more scope than its creator?
- After a removal, a downgrade or a revoked key, does an old session, token, invite or cached key still work?

**Input trusted too early**
- Objects built straight from the body: can the caller set `role`, `ownerId`, `tenantId`, `plan`, `credits`, `price`, `status` or `verified`?
- Numbers and flags the server ought to work out itself but reads from the request: a total, a price, a discount, a quantity, a date, `approved` or `paid`.
- Data from another service, such as a webhook or a partner API: is it verified before it is trusted?

**Flows**
- Can a step run without the one before it, twice, out of order, or on another user's object? Look for paid before charged, credited before verified, and a request approved by its own author.
- What does a flow dropped halfway leave held or granted?

**Money, credits and limits**
- Amounts that are negative, zero, huge, fractional, or in another currency.
- One-time grants (a welcome credit, a trial, a referral reward, a coupon): counted once per account, and once per person, e-mail address or card when the rule means one per person?
- Anything that costs money on each call (a model call, an e-mail, a text message, an export): capped per caller?
- A check, then an action, with no transaction or lock between them: two requests at once both pass.

**Data that leaves**
- Answers that include what this caller should not get: password hashes, tokens, other users' e-mail addresses, rows from other tenants.
- Secrets or personal data written into error messages, logs or analytics events.
- A private response that a cache serves to someone else.

**Dangerous calls**
- Input that ends up in a query assembled as a string, a shell command, a filesystem path, an outbound fetch, a redirect target, a template, `eval`, a deserializer or an XML parser. It can travel there through a helper, a queue or a value stored earlier.

**Configuration in code**
- Credentialed CORS that accepts every origin; session cookies missing `Secure`, `HttpOnly` or `SameSite`; disabled CSRF checks; debug mode left on; a secret whose fallback value sits in the source.

**Reading faster, missing less.**
- **Siblings first.** The delete checks the owner: does the read? The web route checks the role: does the API route? Version 2 checks: is version 1 still served?
- **Sweep.** When you find a flaw, look for the same mistake in every other row before you go on.
- **The error path.** A check that throws, times out or finds no rule: does the request go through anyway?
- **The strongest protection.** Before calling a row broken, name what stands on the real path: middleware or a proxy, a router guard, an ORM scope, a database policy. When one of them already blocks the attack, a second missing check is only hardening. When the guard that decides sits outside the repository, in a gateway or a cloud setting for example, mark the row as a lead and name that guard.
- **The database decides.** When the rule lives in the database (row-level security, a database function), the database is the code under test: prove it on a real local one ([proofs.md](proofs.md), Supabase).
- **Comments are not checks.** Verify what a comment promises.
- **Documented is not safe.** When the docs describe a behaviour that breaks a guarantee stated elsewhere, it is still a finding or a lead. Quote the doc in `protection`.

**Before you finish,** search the whole code once by kind of call and follow each hit back to a row: command execution, queries built from strings, file paths, fetched URLs, redirects, deserialization, and objects loaded by id with no owner filter. When an entry point can reach a hit with input the caller picks, and that entry point's row never mentioned it, go back and update the row.

Then two quick passes, adapted from Cloudflare's method:
- **The odd code:** half-built features, names like `legacy`, `temp` or `hack`, fallbacks, parameters the interface never sends, two features never designed together.
- **The obvious:** `TODO` or `FIXME` next to a check; debug switches read from a query or a header; test accounts that work outside tests; `/debug`, `/admin` or `/metrics` routes with no check; `eval`, `exec` or `child_process` fed from outside; `redirect`, `next` or `returnTo` parameters. Follow each hit to the end before you call it anything.

## 3. Prove each flaw

A lead becomes `reproduced` when a test shows it. While you work on a row you suspect, its status is `lead:`. When its proof fails for its reason, change it to `reproduced:` and run `progress --flaw`. When you give up proving it, it stays `lead:`: run `progress --lead`. The sentence you give `--flaw` is the finding's title (step 4): who can do what, to whom.

1. Write the test in the repository's own framework and folder ([proofs.md](proofs.md)), named after the rule it checks: `security: a member cannot read another workspace's invoice`.
2. It calls the real handler through the real middleware, the way a request arrives. It stands in only for what is outside the code: the network, the clock, a model, a payment provider, a mailer, and the database when the rule does not live there (with a stand-in that applies the filters it gets). When the real chain cannot be built without a service the repository's own tests also leave out, enter at the closest layer those tests use. Say so in `protection`.
3. It asserts the rule itself, so whichever correct fix lands, the test passes: the action is refused and its effect never happens. The other user's data is unchanged and not in the answer; no call leaves for an internal address. Never assert one exact status code: a fix may answer 403, 404 or 502.
4. It holds a control: the same call without the attack does what the rules allow (the owner reads their own note, the plain request is refused by the policy). Without one, a test can fail for the wrong reason, such as a setup that refuses everything.
5. Run it alone with the bare command in [proofs.md](proofs.md). Check that the named test ran and failed on your assertion. A skip, zero tests or a failure in an import or fixture proves nothing. Two tries without a clean failure, and it stays a lead.
6. Use the framework's expected-failure mark or skip gate to keep the suite passing while the flaw is open. Then run the suite if [SKILL.md](SKILL.md)'s rules allow it. Tests that already failed go under `Baseline:` in the map.
7. Run `progress --flaw "<what someone can do, and to whom>" --where <path:line>`. Use the finding's title as that sentence.

A proof calls no deployed system and uses no real credentials or real personal data. It writes only inside the repository, or in a temporary folder it removes.

## 4. Write the findings

Write `.lyber/audit/findings.json`, even when nothing was proven: `{ "findings": [] }`.

```json
{ "findings": [
  { "status": "reproduced",
    "title": "Any signed-in user can download another workspace's invoices",
    "where": "src/routes/invoices.ts:87",
    "entryPoint": "GET /api/invoices/:id/pdf",
    "cwe": 639,
    "who": "anyone",
    "gets": "takeover",
    "guarantee": "Only members of the workspace that owns an invoice can read it",
    "attack": ["Sign up: the new account gets a workspace of its own.", "Request GET /api/invoices/<an invoice id of another workspace>/pdf.", "The PDF comes back with that customer's name, address and amounts."],
    "impact": "Any new account can read every customer's billing details by walking invoice ids.",
    "protection": "requireSession() at src/middleware.ts:12 confirms there is a session, but never compares workspaces.",
    "proofTest": "test/security/invoices.security.test.ts > security: a member cannot read another workspace's invoice",
    "fix": "Look the invoice up by its id and the caller's workspace id together, as the invoice list route already does." },
  { "status": "supported_static",
    "title": "Two refunds at once may both pass the balance check",
    "where": "src/billing/refund.ts:51",
    "cwe": 362,
    "message": "The balance is read, compared and written in three statements with no lock.",
    "missing": "Whether the refund runs inside one serializable transaction on the real database.",
    "settle": "Run two refunds at once against a local Postgres and compare the final balance." },
  { "kind": "secret",
    "title": "A live payment key is committed in the production settings",
    "where": "config/production.env:4",
    "secretKind": "Stripe live secret key" }
] }
```

Every finding has:
- `status`: `reproduced` (its test fails today), `supported_static` (the source supports it; no test could show it here), or `unresolved` (it depends on a fact outside the repository). The last two are leads.
- `title`: what someone can do, to whom, in one sentence of at most 120 characters. No file names.
- `where`: `path:line` from the repository root, pointing at the missing check or the faulty line.
- `cwe`: the CWE number that fits best. The `surfaces/` pages list the usual ones.

A reproduced flaw also has:
- `who` and `gets`: the row and the column of the matrix below. The script computes the score from them.
- `guarantee`: the rule that breaks.
- `attack`: the proof's steps, at least two.
- `impact`: what the caller gets, who pays, and how many are touched.
- `protection`: the strongest check on the path, and why it does not stop this.
- `proofTest`: `path > test name`, as the test file spells it.
- `fix`: the smallest change at the place that decides, the way the code already does it elsewhere.

A lead also has `message`, `missing` (the single fact you could not establish) and `settle` (what would decide it). At most five; the rest stay as `lead` rows in the map.

A committed secret is `"kind": "secret"` with `secretKind`, which names it. Never its value. It may leave out `status` and `cwe`: they default to `reproduced` and 798. Its map row says `reproduced: <kind> committed at <path:line>`.

**The score.** `gets` is the highest row the test shows. `who` is the column: `conditional` wins over the other two.

| `gets` (what the test shows the caller gets) | `anyone`: no account, or one anyone can open | `granted`: a role someone granted | `conditional`: only with a victim's action, a race, or more than a few guesses |
|---|---|---|---|
| `takeover`: another user's or tenant's private data read, changed or deleted; an account; admin rights; code run on the server; the server's internal network or cloud credentials reached | 9.5 | 8.0 | 6.5 |
| `free`: money, credits or paid features for free; a limit, a quota or a policy the account owner set, passed | 8.5 | 7.5 | 6.0 |
| `minor`: data that is not private on its own (an address, a count, whether an account exists), or one feature made unavailable | 6.0 | 5.0 | 4.0 |
| `hardening`: nothing an attacker gains | 2.0 | 2.0 | 2.0 |

Score what the test shows, not what it might lead to. An id is known, not guessed, when it appears in URLs, links, logs, exports or answers to other users, or when it is sequential: then the column is `anyone` or `granted`. Only a random id the attacker never sees makes the flaw `conditional`. With the default `blockAt` of 7, a flaw that needs a victim or a race never blocks; a team that wants it to lowers `blockAt` in `.lyber/policy.json`.

## 5. Check, write, verdict, report

| Command | What it does |
|---|---|
| `check` | Checks the map and the findings; changes nothing. It also names candidates from `start` that the map never mentions |
| `write` | Runs `check`, then writes `.lyber/out/audit.sarif` |
| `report` | Gives the verdict, writes `.lyber/out/report.html`, and records the audited commit in `.lyber/audit/state.json` for the next run |
| `progress --say "<line>"` | Puts one line of news on the progress record, such as a coverage check's result |

`write` refuses what is incomplete and says what to correct. It covers a proven finding without its test or fix, a lead with a score, a sixth lead, and a row without a status. It also catches a sound row that names no check, and a token of a known shape (a provider key, a JWT, a password inside a URL or after a name such as `PASSWORD=`). `write` cannot know a password that has no known shape and no name beside it, so the rule does not depend on it: a finding never quotes a value from the repository. It gives the file, the line and the kind. An audit that proves nothing is a valid audit: never add a finding to have something to show.

`.lyber/out/audit.sarif` is SARIF 2.1.0, which GitHub code scanning can display.

## What is not a finding

- Something a user can already do to their own data.
- A missing header or rate limit with nothing behind it. That is hardening (`gets: hardening`) if you keep it.
- Style, a best practice with no path from an input, or code you have not read.
- A doubt. That is a lead, with what would settle it.

Parts of this method follow Cloudflare's security-audit skill (MIT); see [NOTICE](NOTICE).
