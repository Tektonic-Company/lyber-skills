# Proof tests

Six rules, whatever the stack:

- **The suite stays green while the flaw is open.** Give each proof the framework's expected-failure marker, or skip it unless `LYBER_RAW=1` is set.
- **You watched it fail for its reason.** Run it once bare: `LYBER_RAW=1`, or the framework's own flag (`--runxfail` for pytest). Read the message: it is your assertion, not an import error or a missing fixture.
- **It touches nothing outside.** A proof calls no deployed system and uses no real credentials or real personal data. It writes only inside the repository, or in a temporary folder it removes.
- **It passes after any right repair.** Assert only what must hold then: the balance is not below zero, the flag is not set, nothing was sent there. A repair may refuse the attack, or answer 200 and ignore it, so never assert the attack's status or that it got through.
- **It always ends.** Of two requests at once, a repair may refuse one before it reaches your stand-in. Let the stand-in wait 50 ms, never for the second request.
- **It needs no real server.** For an address the caller picks, a made-up `fetch` that notes each address is the proof: the flaw is that the code asks at all. What production's network can reach is no reason for a lead.

Put both commands at the top of each proof file, run from the repository root: the marked run and the bare one. The developer who fixes the flaw uses them. Write each proof file whole, in one go: `sed -i` differs between macOS and Linux.

**When the flaw is fixed,** an expected-failure mark turns the suite red, and the bare run passes: then the mark comes off. A skipped proof (Go, JUnit, pgTAP `todo`) stays green. Its top comment tells the fixer to run the bare command.

**Most marks accept any error.** Vitest, Jest, unittest and RSpec count a broken import or a typo as the expected failure. The `node:test` wrapper below and pytest's `raises=AssertionError` count only a failed assertion. With the others, run the bare command again whenever the code around the proof changes.

**Where proofs go.** Next to the repository's tests, in a `security` folder (`tests/security/`, `test/security/`, `__tests__/security/`), or with the repository's own naming: `test_security_*.py`, `*.security.test.ts`, `*_security_test.go`, `*_security_spec.rb`. Then check that the suite's command finds the file. When it names its files one by one, leave it alone: the report gives the one-line change that adds the proofs, and the command that runs them now.

**Nothing new in the project.** Add no dependency to a manifest, and change no config file. With no runner in the repository, use one that needs no install: `node --test`, Python's `unittest`, `go test`. A pinned runner is a download, so it needs the user's yes ([SKILL.md](SKILL.md)). Pin an exact version, such as `npx --yes vitest@<exact version> run <file>`, and put that command in the file's header comment.

**Run the app in-process,** through its test client, with no port.

## JavaScript and TypeScript

Vitest: run the repository's own copy, from `node_modules/.bin/` (the root's, in a monorepo). A bare `npx vitest` downloads the latest one, without asking, when the project lacks it.

```ts
import { it, expect } from 'vitest';
// ./node_modules/.bin/vitest run tests/security/invoices.security.test.ts                green while the flaw is open
// LYBER_RAW=1 ./node_modules/.bin/vitest run tests/security/invoices.security.test.ts    fails on its assertion until the fix
const proof = process.env.LYBER_RAW ? it : it.fails;

proof("security: a member cannot read another workspace's invoice", async () => {
  // ...
});
```

Jest 28 or later: `it.failing` in place of `it.fails`, with Jest's own `it`. Older Jest has no such mark: use `it.skip` unless `LYBER_RAW` is set.

`node:test`, when the repository has no runner. Only a failed assertion counts as the expected failure; any other error turns the run red:

```js
import { test } from 'node:test';
import assert from 'node:assert/strict';

// node --test tests/security/notes.security.test.mjs                green while the flaw is open
// LYBER_RAW=1 node --test tests/security/notes.security.test.mjs    fails on its assertion until the fix
const proof = (title, body) =>
  test(title, async (t) => {
    const outcome = await Promise.resolve().then(() => body(t)).then(() => 'passed', (error) => error);
    if (outcome !== 'passed' && (process.env.LYBER_RAW || !(outcome instanceof assert.AssertionError))) throw outcome;
    if (process.env.LYBER_RAW) return;
    assert.notEqual(outcome, 'passed', `${title}: the flaw is fixed. Replace proof( with test( and keep it.`);
  });
```

- Name one file, or quote a glob: `node --test 'tests/security/*.test.mjs'`. On Node 22 and 24, a folder argument fails with "Cannot find module".
- Run one proof of a file alone with `--test-name-pattern "<part of its name>"` (Vitest and Jest: `-t "<part of its name>"`).
- TypeScript under `node:test`: use the loader the repository already uses, such as `tsx`. Node's own type stripping is on by default from Node 22.18 and 23.6. From 22.6 it sits behind `--experimental-strip-types`.
- Type stripping needs `.ts` in every import path and `import type` for types, and it ignores tsconfig `paths`. An `enum` needs `--experimental-transform-types`. Most application code breaks one of these rules.
- Generated modules, or packages nobody installed: stand in for them from the proof file itself. Use `vi.mock` in Vitest, and `jest.mock` in Jest (`{ virtual: true }` for a module that does not exist).
- Under `node:test`, register a hook before a dynamic `import()` of the code under test. It needs Node 22.15 or later:

```js
import { registerHooks } from 'node:module';

const standIns = { '@acme/session': 'export const getSession = async () => ({ user: { id: "bob" } });' };
registerHooks({
  resolve: (specifier, context, next) => (specifier in standIns ? { url: `stand-in:${specifier}`, shortCircuit: true } : next(specifier, context)),
  load: (url, context, next) => (url.startsWith('stand-in:') ? { format: 'module', source: standIns[url.slice(9)], shortCircuit: true } : next(url, context)),
});
const { handler } = await import('../../src/handlers/notes.js');
```

- Never stand in for the code under test. A database stand-in must apply the filters it receives (`where`, `eq`, `match`). One that ignores them proves nothing.
- A route mounted without its guard: check the framework's route table, or send the request with the framework's test client.

## Next.js

- Call the route's `GET` or `POST` export with a `Request` and `{ params: Promise.resolve({ id }) }`. From Next 15, `params` is a Promise.
- First send the same request through the app's `proxy.ts` export (`middleware.ts` before Next 16). A route the proxy stops is not open.
- `unstable_doesMiddlewareMatch` from `next/experimental/testing/server` says whether the proxy runs for a URL (Next 15.1 and later).
- With `output: 'export'`, the proxy never runs, so it protects nothing.
- When the handler calls `cookies()` or `headers()`, mock `next/headers` in the proof file. The caller's session goes there.
- A server action: call the exported function, with the session stubbed the same way.

## Supabase

Row-level security and database functions are code under test. Prove them on the local database, never on a stand-in.

```sql
-- supabase test db    marked run: "not ok ... # TODO" while the flaw is open, "ok ... # TODO" once it is fixed
begin;
select plan(1);
-- Insert the rows here, before the role changes.
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"<bob-id>","role":"authenticated"}', true);
select todo('lyber-audit: open finding', 1);
select is_empty($$ select id from public.notes where owner_id = '<alice-id>' $$, 'bob must not read alice''s notes');
select * from finish();
rollback;
```

- Put the file in `supabase/tests/`. `supabase test db` runs it on the local stack.
- A failing `todo` test still prints its diagnostics. Read them: they are the bare check.
- `set local role anon` tests the caller with no account.
- Starting the stack takes the Supabase CLI and Docker: ask first. Stop it after with `supabase stop`.
- Never pass `--linked` or `--db-url`: both reach a hosted database.
- No local stack: write the test anyway. Keep the finding `unresolved`, with the command in `settle`.

## Python

pytest, run as `python -m pytest`, which puts the repository root on the import path:

```python
import pytest
# python -m pytest tests/security/test_security_exports.py                green while the flaw is open
# python -m pytest --runxfail tests/security/test_security_exports.py     fails on its assertion until the fix

@pytest.mark.xfail(strict=True, raises=AssertionError, reason="lyber-audit: CWE-639, open finding")
def test_security_viewer_cannot_download_another_teams_export(client):
    ...
```

`strict=True` turns the suite red the day the fix lands: that is when the mark goes. `raises=AssertionError` turns any other error red at once.

unittest:

```python
import os
import unittest

# python -m unittest tests/security/test_security_coupons.py               green while the flaw is open
# LYBER_RAW=1 python -m unittest tests/security/test_security_coupons.py   fails on its assertion until the fix
open_flaw = unittest.expectedFailure if not os.environ.get("LYBER_RAW") else (lambda fn: fn)


class CouponRules(unittest.TestCase):
    @open_flaw
    def test_security_coupon_redeems_once_per_account(self):
        ...
```

- Flask, Django and FastAPI: use the framework's test client, with the app built the way its entry point builds it. Files it writes go in a temporary folder.
- Use FastAPI dependency overrides only for what is outside the code under test. Overriding the session to sign in is fine, unless the flaw is there.
- A pinned pytest (`uvx --from pytest==<exact version> pytest <file>`) cannot see the project's packages. Use it only for code that imports nothing beyond the standard library.

## Go

```go
// go test ./internal/api -run TestSecurity_ -count=1                  skipped, and still green after the fix
// LYBER_RAW=1 go test ./internal/api -run TestSecurity_ -count=1      fails on its assertion until the fix
func TestSecurity_MemberCannotDeleteOtherWorkspace(t *testing.T) {
	if os.Getenv("LYBER_RAW") == "" {
		t.Skip("lyber-audit: open flaw; LYBER_RAW=1 runs this proof")
	}
	// ...
}
```

- Build the router the way `main` does, with the real middleware chain, and call it through `httptest`.
- No mock for the store? Embed the interface in a test struct and implement just the methods this handler uses.
- A race: a test that runs both calls at once and asserts the balance. When only the race detector shows it, the comment above the test gives the `-race` command.

## Ruby

RSpec: make the first line of the example `pending("lyber-audit: open finding") unless ENV["LYBER_RAW"] == "1"`. A pending example that starts passing turns red.

## Other stacks

- JUnit 5: annotate the proof `@EnabledIfEnvironmentVariable(named = "LYBER_RAW", matches = "1")`. The suite skips it; `LYBER_RAW=1` runs it bare.
- A stack with neither a mark nor a skip: put the proof under `.lyber/audit/tests/` and write next to it how to run it.

## Before the first proof

Run the suite once, when the rules in [SKILL.md](SKILL.md) allow it. What fails already goes under `Baseline:` in the map and the report. When they do not, write `Baseline: suite not run, <why>` and run only your proof files.
