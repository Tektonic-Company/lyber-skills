# lyber-audit 0.3.0

## Project copies

- One optional `project.md` beside `SKILL.md` keeps the project's map header, instructions for listing entry points, proof commands and known false positives together. The shared base ships without it.
- `start` names the page before its final `START:` line. The agent reads it in full before mapping. A maintainer's note never decides a row. Even a known false positive needs review and a code citation at `path:line`.
- `check` gives a note for a missing or different `Base:` so maintainers can spot a stale copy. The script never runs or prints profile text and ignores profile symlinks. The policy and verdict are unchanged.
- Tests use temporary skill copies to cover both forms of `start`, matching and stale profiles, and a verdict that stays incomplete. They check the skill version in the run record and SARIF. The benchmark result in the README keeps the version that earned it.

## Surface pages

- [Web3 and payments](skills/lyber-audit/surfaces/web3-and-payments.md) separates wallet sign-in, transaction approval, claims, pricing, payment verification and settlement. A [permit](https://eips.ethereum.org/EIPS/eip-2612) grants an allowance. [x402](https://docs.cdp.coinbase.com/x402/how-it-works) distinguishes verification from settlement. A single transaction can carry several transfers, so the billing page counts payments.
- The new page covers [SIWS](https://github.com/phantom/sign-in-with-solana), [SIWE](https://eips.ethereum.org/EIPS/eip-4361), signer scope, Solana programs, [token accounts](https://solana.com/docs/tokens/basics/create-token-account), [Token-2022 extensions](https://solana.com/docs/tokens/extensions), oracles and event finality. `NOTICE` keeps the new page out of the list of adaptations.
- Added the [Compose file order](https://docs.docker.com/compose/how-tos/multiple-compose-files/merge/) and profiles to distinguish development settings from the shipped configuration. Added worker ownership after a [lease or visibility timeout](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html). Redelivery alone proves no duplicate effect.
- Corrected blanket claims about [Supabase grants](https://supabase.com/docs/guides/api/securing-your-api), [Postgres views](https://www.postgresql.org/docs/current/sql-createview.html) and [row policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html). The effective role matters. The pages already covered service roles, `pull_request_target`, expressions in `run:`, webhook signatures and deduplication.

## Local tests

- Added opt-in runs for [Rust](https://doc.rust-lang.org/rustc/tests/index.html), Foundry ([`envOr`](https://www.getfoundry.sh/reference/cheatcodes/env-or/) and [`skip`](https://www.getfoundry.sh/reference/cheatcodes/skip/)), [Solana program tests](https://docs.rs/solana-program-test/latest/solana_program_test/struct.ProgramTest.html) and [Anchor](https://www.anchor-lang.com/docs/references/anchor-toml) with [Mocha](https://mochajs.org/declaring/inclusive-tests/). A skipped test stays skipped after a fix, so the report calls for a bare run.
- Go and pytest now select one test for the bare run. A fixture assertion can satisfy [pytest's expected-failure mark](https://docs.pytest.org/en/stable/how-to/skipping.html). A race detector message alone proves no broken rule. The Go, JavaScript and unittest gates require `LYBER_RAW=1`.
- The Next.js example now respects the [request matcher](https://nextjs.org/docs/app/api-reference/file-conventions/proxy) before running middleware or proxy, carries rewrites through and uses the installed version's [route parameters](https://nextjs.org/docs/app/api-reference/file-conventions/route).
