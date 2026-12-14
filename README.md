# lyber-skills

Skills for coding agents, from Lyber.

| Skill | What it does |
|---|---|
| [`lyber-audit`](skills/lyber-audit/) 0.3.0 | A security audit of the repository open in your agent. A flaw counts only when a test in the repository's own suite fails because of it. A local policy gives the verdict: SHIP, SHIP with N to fix, NOT YET or INCOMPLETE. |

## Install

```
npx skills add Tektonic-Company/lyber-skills
```

Then type `/lyber-audit` in the repository to audit. Add `-g` to install it for every project instead of the current one.

Without the skills CLI, link the skill's folder where your agent looks for skills. For Claude Code:

```
mkdir -p ~/.claude/skills && ln -s "$PWD/skills/lyber-audit" ~/.claude/skills/lyber-audit
```

## One copy per project

Copy the whole [skill folder](skills/lyber-audit/) into each project's skills directory. Add `project.md` beside `SKILL.md` in that copy. Leave the shared base alone.

Start the file with `Base: 0.3.0`. Give the map's `Guarantees:`, `Roles:`, `Surfaces:`, `Families:` and `Flows:`, how to enumerate the entry points, the exact marked and bare proof commands, and known false positives. Keep credentials out.

`start` names the page when present. Its data guides the review. Every row still needs review, even a known false positive, with the code cited at `path:line`. Only the script and policy give the verdict. When updating a copy, keep `project.md` and review it against the new base. `check` warns if the version is missing or differs.

The [Web3 and payments](skills/lyber-audit/surfaces/web3-and-payments.md) page covers wallet sign-in, Solana programs, EVM approvals, payouts, on-chain events and pay-per-call APIs such as x402. See [what changed in 0.3.0](CHANGES-0.3.md).

## Tests

```
npm test
```

Node 20 or later, no dependencies. The tests live in `tests/`, outside the skill's folder, so an install carries only the skill.

## Benchmark

`tests/bench/credits-api/` is a small multi-tenant credits API with 8 planted flaws and 4 safe decoys. Its answer key sits outside it, in `tests/bench/credits-api.answers.json`. The app is vulnerable on purpose: never deploy it. To measure a version of the skill:

1. Copy `credits-api/` to a scratch folder, `git init` and commit it there.
2. Run `/lyber-audit` on that copy with an agent that cannot see this repository.
3. Score it: `node tests/bench/score.mjs <the copy> tests/bench/credits-api.answers.json`.

One blind run on 2026-11-26 (version 0.2 of the skill's pages, Claude Opus 5.5): 8 of 8 planted flaws proven by a failing test, 0 of 4 decoys flagged, 3 extra leads, about 19 minutes. One run is one sample: repeated runs can find more, or less.

## License

MIT: see `LICENSE`. Each skill's `NOTICE` names the third-party material it adapts.
