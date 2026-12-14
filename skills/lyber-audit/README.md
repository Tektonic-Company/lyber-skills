# lyber-audit

A security audit skill for coding agents. The agent maps every entry point of a repository and reviews each one against the rules the code must keep. It proves each flaw with a test in the repository's own suite that fails today. A local policy turns what is proven into a verdict. The run also gives a CI exit code, a SARIF file and one report page that opens offline. The script sends nothing anywhere; the code goes only where your coding agent already sends it.

Version 0.3.0 adds project profiles and [Web3 and payments](surfaces/web3-and-payments.md). No scanners yet, and no second opinion.

## Try it

Install it with the skills CLI, then type `/lyber-audit` in the repository to audit:

```
npx skills add Tektonic-Company/lyber-skills
```

Or link the folder yourself, from a clone of the repository (run these from the folder that holds `skills/`):

- Claude Code, one project: `mkdir -p <project>/.claude/skills && ln -s "$PWD/skills/lyber-audit" <project>/.claude/skills/lyber-audit`
- Claude Code, every project: `mkdir -p ~/.claude/skills && ln -s "$PWD/skills/lyber-audit" ~/.claude/skills/lyber-audit`
- Any agent that reads `SKILL.md` folders: link the same folder where that agent looks for skills.

The run writes `.lyber/` in the audited repository. `.lyber/audit/` holds the map and the findings, meant for git. `.lyber/out/` holds the SARIF file, the verdict and `report.html`; the `.gitignore` in `.lyber/` keeps it out of git.

## A project copy

Copy this folder for one project and add a plain file named `project.md` beside `SKILL.md`. A shared link would give every project the same profile.

```text
Base: 0.3.0
Guarantees: A draft stays private until its author publishes it.
Roles: author, reader
Surfaces: identity-and-http, data
Families: access, flows
Flows: create draft, publish, withdraw
Entry points: The route table is in src/routes.ts.
Marked: node --test tests/security/drafts.test.mjs
Bare: LYBER_RAW=1 node --test tests/security/drafts.test.mjs
Known false positives: The demo drafts are public fixtures.
```

`start` prints `PROJECT:` when the page exists. The agent reads it before mapping, verifies the commands and reviews even a known false positive against the code at `path:line`. The profile never changes the rules, policy or verdict. Keep it when updating this folder. `check` gives a note until its `Base:` matches the script.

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
| `project.md` | Optional. The maintainers' notes for this copy |
| `audit.md` | The method: map, review, prove, write the findings, score |
| `proofs.md` | Expected-failure proof tests, stack by stack |
| `report.md` | The final message to the user |
| `surfaces/` | Questions per kind of attack surface |
| `scripts/lyber-audit.mjs` | `start`, `progress`, `show`, `check`, `write`, `verdict`, `report`. Node 20 or later (tested on 20, 22, 24 and 25), no dependencies, no network |

The script's tests and the benchmark are not installed with the skill. They are in the repository: https://github.com/Tektonic-Company/lyber-skills

## License

MIT: see `LICENSE`. The surface pages and parts of the method are adapted from Cloudflare's security-audit skill (MIT): see `NOTICE`.
