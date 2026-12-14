# Proof tests

Three rules, whatever the stack:

- **The suite stays green while the flaw is open.** Give each proof the framework's expected-failure marker, or skip it unless `LYBER_RAW=1` is set.
- **You watched it fail for its reason.** Run it once bare: `LYBER_RAW=1`, or the framework's own flag (`--runxfail` for pytest). Read the message: it is your assertion, not an import error or a missing fixture.
- **It touches nothing outside.** A proof calls no deployed system and uses no real credentials or real personal data. It writes only inside the repository, or in a temporary folder it removes.

Put both commands at the top of each proof file, run from the repository root: the marked run and the bare one. The developer who fixes the flaw uses them. Write each proof file whole, in one go: `sed -i` differs between macOS and Linux.

**When the flaw is fixed,** the bare run passes. A strict expected-failure mark turns the suite red. A skipped proof stays skipped, and pgTAP's `todo` still lets the suite pass. Run the bare command in the file's top comment before removing the mark or gate.

**Most marks accept any error in the test.** Vitest, Jest, unittest and RSpec can count a typo as the expected failure. Even the `node:test` wrapper below and pytest's `raises=AssertionError` accept the wrong assertion. Run the bare command again whenever the code around the proof changes.

**Where proofs go.** Next to the repository's tests, in a `security` folder (`tests/security/`, `test/security/`, `__tests__/security/`), or with the repository's own naming: `test_security_*.py`, `*.security.test.ts`, `*_security_test.go`, `*_security_spec.rb`. Then check that the suite's command finds the file. When the command names its files one by one, the proofs never run in CI, and no fix can turn the suite red. Do not change the command: give the user, in the report, the one-line change that adds the proofs, and the command that runs them now.

**Nothing new in the project.** Add no dependency to a manifest, and change no config file. With no runner in the repository, use one that needs no install: `node --test`, Python's `unittest`, `go test`. A pinned runner is a download, so it needs the user's yes ([SKILL.md](SKILL.md)). Pin an exact version, such as `npx --yes vitest@<exact version> run <file>`, and put that command in the file's header comment.

**Run the app in-process,** through its test client, with no port. Stop any server or container you start before the report.

## JavaScript and TypeScript

Vitest: run the repository's own copy, from `node_modules/.bin/` (the root's, in a monorepo). A bare `npx vitest` downloads the latest one, without asking, when the project lacks it.

```ts
import { it, expect } from 'vitest';
// ./node_modules/.bin/vitest run tests/security/invoices.security.test.ts                green while the flaw is open
// LYBER_RAW=1 ./node_modules/.bin/vitest run tests/security/invoices.security.test.ts    fails on its assertion until the fix
const proof = process.env.LYBER_RAW === '1' ? it : it.fails;

proof("security: a member cannot read another workspace's invoice", async () => {
  // ...
});
```

Jest 28 or later: `it.failing` in place of `it.fails`, with Jest's own `it`. Older Jest has no such mark: use `it.skip` unless `LYBER_RAW=1`.

`node:test`, when the repository has no runner. Only a failed assertion counts as the expected failure; any other error turns the run red:

```js
import { test } from 'node:test';
import assert from 'node:assert/strict';

// node --test tests/security/notes.security.test.mjs                green while the flaw is open
// LYBER_RAW=1 node --test tests/security/notes.security.test.mjs    fails on its assertion until the fix
const raw = process.env.LYBER_RAW === '1';
const proof = (title, body) =>
  test(title, async (t) => {
    const outcome = await Promise.resolve().then(() => body(t)).then(() => 'passed', (error) => error);
    if (outcome !== 'passed' && (raw || !(outcome instanceof assert.AssertionError))) throw outcome;
    if (raw) return;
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

- First check whether the request matches `proxy.ts` (`middleware.ts` before Next 16). From Next 15.1, `next/experimental/testing/server` exports `unstable_doesMiddlewareMatch`. Pass the app's `config` and `nextConfig`, the URL, headers and cookies.
- Only on a match, run the export with a `NextRequest`. Stop on a redirect or final response. Honor rewrites and forwarded request headers before calling the handler.
- Call the App Router's method export with the resulting request. For a dynamic route pass `{ params: Promise.resolve({ id }) }` from Next 15, `{ params: { id } }` before it.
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

Run `python -m pytest` from the repository root. It adds the current directory to the import path. Give `--runxfail` just this test's node id, since it lifts every selected test's mark.

```python
import pytest
# python -m pytest tests/security/test_security_exports.py
# python -m pytest --runxfail tests/security/test_security_exports.py::test_security_viewer_cannot_download_another_teams_export

@pytest.mark.xfail(strict=True, raises=AssertionError, reason="lyber-audit: CWE-639, open finding")
def test_security_viewer_cannot_download_another_teams_export(client):
    ...
```

`strict=True` turns an unexpected pass red. A fixture's assertion can also satisfy `raises=AssertionError`. In the bare run, check the failing line in the test itself.

unittest:

```python
import os
import unittest

# python -m unittest tests/security/test_security_coupons.py               green while the flaw is open
# LYBER_RAW=1 python -m unittest tests/security/test_security_coupons.py   fails on its assertion until the fix
open_flaw = (lambda fn: fn) if os.environ.get("LYBER_RAW") == "1" else unittest.expectedFailure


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
// go test ./internal/api -run '^TestSecurity_MemberCannotDeleteOtherWorkspace$' -count=1
// LYBER_RAW=1 go test ./internal/api -run '^TestSecurity_MemberCannotDeleteOtherWorkspace$' -count=1
func TestSecurity_MemberCannotDeleteOtherWorkspace(t *testing.T) {
	if os.Getenv("LYBER_RAW") != "1" {
		t.Skip("lyber-audit: open flaw; LYBER_RAW=1 runs this proof")
	}
	// ...
}
```

- Build the router the way `main` does, with the real middleware chain, and call it through `httptest`.
- No mock for the store? Embed the interface in a test struct and implement just the methods this handler uses.
- A race still needs a failing assertion on the rule. A `-race` diagnostic alone leaves a lead.

## Rust

Use the crate's own tests. Add no new crates. In `tests/security.rs`, give `totals` both `#[test]` and `#[ignore]`. Start it with `if std::env::var("LYBER_RAW").as_deref() != Ok("1") { return; }` so a suite that runs ignored tests still needs the gate.

```rust
// cargo test --frozen --test security -- --exact totals
// LYBER_RAW=1 cargo test --frozen --test security -- --ignored --exact totals
```

Use the full name, including any module path. Check that the bare run ran one test.

## Solidity with Foundry

Use the suite's local EVM. Keep `setUp()` local too, with no RPC fork or broadcast. Put the skip first inside the test.

```solidity
// forge test --offline --match-path test/Totals.t.sol --match-test test_Totals
// LYBER_RAW=1 forge test --offline --match-path test/Totals.t.sol --match-test test_Totals
vm.skip(vm.envOr("LYBER_RAW", uint256(0)) != 1);
```

## Solana program tests

- With `solana-program-test`, keep the suite's async test attribute and in-process bank. Use the Rust gate and commands above with the suite's test target and name.
- With Anchor and Mocha, use `const proof = process.env.LYBER_RAW === '1' ? it : it.skip`. Take the local Mocha command from `Anchor.toml` and select one test. Run it once normally and once with `LYBER_RAW=1`.
- Use only an in-process harness or local validator and throwaway test keys. Check the provider, wallet and setup first. If the suite needs a public cluster, remote account clones or a real wallet, leave a lead.

## Ruby

RSpec: make the first line of the example `pending("lyber-audit: open finding") unless ENV["LYBER_RAW"] == "1"`. A pending example that starts passing turns red.

## Other stacks

- JUnit 5: annotate the proof `@EnabledIfEnvironmentVariable(named = "LYBER_RAW", matches = "1")`. The suite skips it; `LYBER_RAW=1` runs it bare.
- A stack with neither a mark nor a skip: put the proof under `.lyber/audit/tests/` and write next to it how to run it.

## Before the first proof

Run the suite once before your first proof, when the rules in [SKILL.md](SKILL.md) allow it. Tests that fail before you add anything belong to the repository. List them under `Baseline:` in the map, and in the report. When the rules do not allow a run, write `Baseline: suite not run, <why>`. Then run only your proof files.
