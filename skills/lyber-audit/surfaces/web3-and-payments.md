# Web3 and payments

Read this page when the repository signs messages, builds transactions, runs a program or contract, or takes payment for a call. Start with the promise the project makes to the caller. What does one signature authorize, what does one payment buy, and when is it final?

## What counts

- Write the rule in the project's units. “The payee gets 990 units and the pool gets 10” says more than “the fee is 1%”.
- Keep sign-in, permission to spend, payment verification and settlement separate. Each answers a different question.
- A relayer may submit a claim for someone else. Name the beneficiary and who may choose the payout address.
- A fee schedule, supported asset or choice of finality is a project decision. A flaw needs a test in this repository's suite that fails on a promised rule.

## Wallets and key custody

- For Sign-In with Solana (SIWS) or Ethereum (SIWE), which wallet, domain, URI, chain and session does the signed message identify?
- When does the challenge expire? What records that a nonce has been used, and what prevents signature replay before expiry?
- Who has custody of each key? What is each signer's scope, by operation, account, network and amount? Which actions need the user's own signature?

## Solana programs and transactions

- For each instruction, what are the program id, account owners, writable accounts and required signers? Which seeds and program define each program-derived address (PDA)?
- What instructions, accounts and fee payer does the transaction builder present for approval? Which other programs may take part in the call?
- For an SPL transfer, which mint and token program define the asset? How many decimals turn the displayed amount into base units?
- Does the project require an associated token account (ATA) or allow another token account? Which wallet, mint and token program define the ATA?
- Which Token-2022 extensions does the project support? With a transfer fee, what amount leaves the sender and what amount reaches the recipient? What does a transfer hook do?

## Approvals, fees and payouts

- For an EVM approval or permit, what allowance does the owner grant to which spender, for which token and chain? What are the permit's nonce, deadline and verifying contract?
- Who has authority to set the fee, approve a claim and release a payout? Which checks belong to each role? If the caller acts for someone else, where does the money go?
- What makes two requests the same claim? What result does the project promise on a double claim, a partial payout or a retry after a timeout?
- Where does rounding happen, and who keeps the remainder? Do the net payout, fees and remainder add up to the gross amount in base units?
- Which oracle supplies the price, for which pair, in what units and at what time? How old may a quote be, and what is the agreed fallback when a price is unavailable?

## x402 and other pay-per-call APIs

- What quote belongs to this request? Which amount or cap, asset, recipient and network does payment verification cover?
- When does the service do the work, settle and release the result? What evidence records each step for the chosen payment scheme?
- What is the idempotency key for the work, and what identifies the payment? Which retries return the first result, and what is the replay rule for a new call?

## On-chain events

- Which network and program or contract produced the event? Which facts does the project trust the RPC provider to supply?
- When is an event final enough to post to the ledger? What happens to provisional entries after a reorg?
- How does the ledger distinguish duplicate events from two transfers in one transaction? Do a backfill and a live subscription name the same event the same way?

## Proving it

- Use the repository's own local suite and [proofs.md](../proofs.md). Read the failing assertion. A skipped test, missing compiler or unavailable validator proves nothing.
- Use only test keys, local balances and fixtures for outside services. Never connect to a real wallet, hosted RPC, live oracle or payment facilitator. Never broadcast.
- If the rule depends on a deployed program, provider setting or chain state the suite cannot represent, record a lead.

## Categories

- CWE-347: improper verification of a cryptographic signature
- CWE-294: authentication bypass by capture-replay
- CWE-863: incorrect authorization
- CWE-837: improper enforcement of a single, unique action
- CWE-841: improper enforcement of behavioral workflow
- CWE-682: incorrect calculation
- CWE-1339: insufficient precision of a real number
- CWE-345: insufficient verification of data authenticity
- CWE-522: insufficiently protected credentials
