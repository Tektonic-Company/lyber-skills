# AI agents and LLM features

Read this page when a language model takes part in a decision the code trusts. Signals: model SDK calls, prompt templates, retrieval (RAG), saved memory, tool calling, MCP servers or clients, and code acting on model output. Follow untrusted content into the model or memory, then out to a tool, a stored record or a page.

## What counts

- Prompt injection alone is not a finding. It counts when steered output reads another user's data, uses rights the requester lacks, acts without the user's request, or reaches a dangerous call.
- A system prompt or guardrail instruction is not a control. Only deterministic checks count: authorization on the named resource, scoped credentials, isolation, and approval bound to the exact action.
- Treat model output, retrieved text, memory, tool descriptions and MCP responses as untrusted input, like a request body from a stranger.
- A user asking the model to use their own rights is not a flaw. The flaw is someone else's content causing an action the user did not request or approve.
- Revealing a generic system prompt is not a finding unless it holds a credential or another user's data.
- If the proof depends on a provider, model or deployment fact the repository does not hold, record a lead.

## Context, retrieval and memory

- Check who can write each source that enters the prompt: uploads, indexed pages, emails, tickets, shared documents, tool results.
- Check that retrieval filters by the caller's tenant and access rights inside the query. Confirm search, batch and cached paths apply the same filter.
- Check the keys of chat history, embeddings and prompt or response caches. A key without the user or tenant lets one session read another's context.
- Check who can create, update, merge and delete saved memory. Ask whether a tool result or model summary can become a lasting instruction for another user or task.
- Check prompt assembly for string concatenation, client-supplied `role` fields, and history the client sends back. Confirm a forged role changes a real decision, such as which tools run. In a stateless chat API the caller owns its history; it matters only where the server trusts a sent turn as its own.
- Check that user and tool text cannot carry the model's control tokens, such as `<|im_start|>`. A tokenizer that parses them in text lets a user write a system turn.

## Tools and actions

- Follow every tool argument from the decoded call to its use: SQL, shell, file path, URL fetch, payment, email or another API. A JSON schema checks shape, not authority.
- Check whether each tool handler re-checks that the requesting user may act on the named resource. A broad service credential without per-user scoping makes the agent a confused deputy. A shared credential is fine when every query is scoped to the requesting user.
- Check URL-fetching tools for internal addresses and non-HTTP schemes; [infrastructure.md](infrastructure.md) lists the bypasses. The server's network position is authority the user does not have.
- Check approval binding. After the user confirms, the handler must run that exact tool, arguments, target and amount, once. Compare retries, resumed sessions and later turns. The check must run after the arguments are final and before every side effect.
- Compare the tool schema with the handler: aliases, extra fields, duplicate keys, coercion, defaults. Check the value again at the point where it turns into a resource id or a security setting.
- Check limits on tool rounds, sub-calls, sends and spend. One request must not queue unbounded paid or side-effecting work; see [paid-ai-apis.md](paid-ai-apis.md).

## Sub-agents and MCP

- Check what a sub-agent or MCP call receives: the whole session, credentials and memory, or only what the task needs. Treat what comes back as untrusted.
- Check how calls and results are routed. Server names, tool names, request ids or model-chosen aliases must not let one server answer another's call or claim its tool.
- Check whether tool descriptions, schemas or metadata from an MCP peer act as policy. They may guide the model but must never grant a capability.
- For an MCP server this repository ships, check that each tool authenticates the caller and authorizes the resource. Check that it accepts only tokens issued for it and never forwards a client's token elsewhere.
- A local MCP server over HTTP must check the Origin header and listen on 127.0.0.1, or a web page reaches it through DNS rebinding. A session id is not authentication.

## Output and disclosure

- Find where model output is rendered: HTML, Markdown, links, images, templates. An auto-loaded image URL can carry chat data to an outside host.
- Find where model output is executed: `eval`, shell, SQL, file writes, redirects, generated code. It must not run with server rights outside a sandbox.
- Check what the assembled context holds: secrets, API keys, other users' records, internal rules that grant access. Assume the user can read anything in the prompt.

## Proving it

- Assert the rule itself, so the test fails on today's code and passes after the fix.
- Replace the model provider with a scripted fake. Make it return the tool call or text that injected content would cause. The question is whether the code stops it, not whether a model obeys.
- Seed two users with the suite's fixtures. Plant the attacker's content where the victim's request will load it: a shared document, memory or tool result.
- Drive the real chat or agent entry point as the victim, through the real auth middleware and tool dispatcher.
- Stub what is outside the code: model provider, outbound fetch, mailer, payment provider, clock. Record every call they receive. Use keys made up in the test.
- Assert that the tool call is refused and no side effect is stored. The reply holds none of the other user's data, and no stub received a forbidden request.
- For actions under the victim's own rights, assert the side effect waits for the victim's approval. Approve one set of arguments, have the fake model change one, and assert the changed call is refused.
- For an MCP server, connect through the SDK's in-memory transport, or call its HTTP handler with a token issued for another audience.
- Use no network and start no app server. A local database the repository already defines is allowed; ask the user first when anything must be downloaded.

## Categories

- CWE-1427: improper neutralization of input used for LLM prompting
- CWE-441: confused deputy (unintended proxy or intermediary)
- CWE-863: incorrect authorization
- CWE-639: authorization bypass through a user-controlled key
- CWE-807: reliance on untrusted inputs in a security decision
- CWE-918: server-side request forgery
- CWE-78: OS command injection
- CWE-89: SQL injection
- CWE-22: path traversal
- CWE-94: code injection
- CWE-79: cross-site scripting
- CWE-201: sensitive information inserted into sent data
- CWE-770: allocation of resources without limits or throttling

Adapted from Cloudflare's security-audit skill (MIT). See ../NOTICE.
