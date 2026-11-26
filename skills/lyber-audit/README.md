# lyber-audit

A security audit skill for coding agents. The agent maps every entry point of a repository and reviews each one against the rules the code must keep. It proves each flaw with a test in the repository's own suite that fails today. A local policy turns what is proven into a verdict. The run also gives a CI exit code, a SARIF file and one report page that opens offline. The script sends nothing anywhere; the code goes only where your coding agent already sends it.

Version 0.1: the method and the verdict. No scanners yet, and no second opinion.

## Try it

Make the folder visible to your agent, then type `/lyber-audit` in the repository to audit. Run these from the folder that holds `skills/`:

- Claude Code, one project: `mkdir -p <project>/.claude/skills && ln -s "$PWD/skills/lyber-audit" <project>/.claude/skills/lyber-audit`
- Claude Code, every project: `mkdir -p ~/.claude/skills && ln -s "$PWD/skills/lyber-audit" ~/.claude/skills/lyber-audit`
- Any agent that reads `SKILL.md` folders: link the same folder where that agent looks for skills.

The run writes `.lyber/` in the audited repository. `.lyber/audit/` holds the map and the findings, meant for git. `.lyber/out/` holds the SARIF file, the verdict and `report.html`; the `.gitignore` in `.lyber/` keeps it out of git.

## Verdicts

| Verdict | When | Exit |
|---|---|---|
| `NOT YET` | A proven flaw scored at the policy's `blockAt` or above, or a committed secret | 1 |
| `INCOMPLETE` | Nothing blocks, but fewer entry points were reviewed than the policy's `minCoverage` asks | 2 |
| `SHIP, N TO FIX` | Only proven flaws below `blockAt` | 0, or 1 with `"failOn": "any"` |
| `SHIP` | Nothing proven, and enough entry points reviewed (all of them, by default) | 0 |

The policy is `.lyber/policy.json` in the audited repository; `SKILL.md` lists its defaults. In CI, `node <skill>/scripts/lyber-audit.mjs verdict` rereads the committed map and findings. It gates on the last audit, not on new code.

## Layout

| Path | What it is |
|---|---|
| `SKILL.md` | What the agent reads first: the run, the rules, the commands |
| `audit.md` | The method: map, review, prove, write the findings, score |
| `proofs.md` | Expected-failure proof tests, stack by stack |
| `report.md` | The final message to the user |
| `surfaces/` | Questions per kind of attack surface |
| `scripts/lyber-audit.mjs` | `start`, `progress`, `show`, `check`, `write`, `verdict`, `report`. Node 20 or later (tested on 20, 22, 24 and 25), no dependencies, no network |
| `tests/` | Tests for the script, a small fixture app with a flaw on purpose, and the benchmark |

## Tests

```
node --test skills/lyber-audit/tests/lyber-audit.test.mjs
```

## Benchmark

`tests/bench/credits-api/` is a small multi-tenant credits API with 8 planted flaws and 4 safe decoys. Its answer key sits outside it, in `tests/bench/credits-api.answers.json`. To measure a version of the skill:

1. Copy `credits-api/` to a scratch folder, `git init` and commit it there.
2. Run `/lyber-audit` on that copy with an agent that cannot see this folder.
3. Score it: `node skills/lyber-audit/tests/bench/score.mjs <the copy> skills/lyber-audit/tests/bench/credits-api.answers.json`.

One blind run on 2026-11-26 (version 0.2 of these pages, Claude Opus 5.5): 8 of 8 planted flaws proven by a failing test, 0 of 4 decoys flagged, 3 extra leads, about 19 minutes. One run is one sample: repeated runs can find more, or less.

## License

MIT: see `LICENSE`. The surface pages and parts of the method are adapted from Cloudflare's security-audit skill (MIT): see `NOTICE`.
