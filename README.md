# lyber-skills

Skills for coding agents, from Lyber.

| Skill | What it does |
|---|---|
| [`lyber-audit`](skills/lyber-audit/) | A security audit of the repository open in your agent. A flaw counts only when a test in the repository's own suite fails because of it. A local policy gives the verdict: SHIP, SHIP with N to fix, NOT YET or INCOMPLETE. |

## Install

```
npx skills add Tektonic-Company/lyber-skills -g
```

Then type `/lyber-audit` in the repository to audit. This repository is private for now: installing it needs access to the Tektonic-Company organization on GitHub.

Without the skills CLI, link the skill's folder where your agent looks for skills. For Claude Code:

```
mkdir -p ~/.claude/skills && ln -s "$PWD/skills/lyber-audit" ~/.claude/skills/lyber-audit
```

## Tests

```
npm test
```

Node 20 or later, no dependencies. `skills/lyber-audit/README.md` explains the benchmark and how to score a run.

## License

MIT: see `LICENSE`. Each skill's `NOTICE` names the third-party material it adapts.
