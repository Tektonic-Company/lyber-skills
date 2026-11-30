// Proof for .lyber/audit/findings.json: a user reads another user's note.
//   node --test tests/security/notes.security.test.mjs                 passes while the flaw is open (expected failure)
//   LYBER_RAW=1 node --test tests/security/notes.security.test.mjs     fails on its own assertion until the fix
//   npm test                                                            runs it with the rest of the suite
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { call, twoUsers } from '../../test/helpers.mjs';

// An expected failure: green while the flaw is open, red once it is fixed. LYBER_RAW=1 runs it bare.
// Only a failed assertion counts as the expected failure: any other error turns the run red.
const proof = (name, fn) =>
  test(name, async (t) => {
    const outcome = await Promise.resolve().then(() => fn(t)).then(() => 'passed', (error) => error);
    if (outcome !== 'passed' && (process.env.LYBER_RAW || !(outcome instanceof assert.AssertionError))) throw outcome;
    if (process.env.LYBER_RAW) return;
    assert.notEqual(outcome, 'passed', `${name}: the flaw is fixed. Replace proof( with test( and keep it.`);
  });

proof("a user cannot read another user's note", async () => {
  const app = twoUsers();
  const created = await call(app, 'POST', '/notes', { session: 'alice-session', body: { text: 'alice only' } });
  const read = await call(app, 'GET', `/notes/${created.body.id}`, { session: 'bob-session' });
  // The rule, not one status code: the request is refused, and the note is nowhere in the answer.
  assert.ok(read.status >= 400 && read.status < 500, "bob must not see alice's note");
  assert.ok(!JSON.stringify(read.body ?? null).includes('alice only'), "alice's note is not in bob's answer");
});
