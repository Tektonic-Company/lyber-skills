# Resources and availability

Read this page when untrusted requests, files, messages or agent work can use shared CPU, memory, disk, connections, workers, queues or paid quota. Signals: uploads, parsers, regexes run on input, archive or image handling, pagination and search, fan-out to other services, background jobs, streaming and retries. Separate a real availability flaw from a general performance issue.

## What counts

- A finding needs an input-to-cost path, a missing bound, and harm to another user, a shared service or the operator's money. Work that only slows the caller is not one.
- A missing rate limit is not enough. Check body and file caps, concurrency, queue size, timeouts, database limits, gateway limits and per-tenant quotas first.
- One small input with outsized or lasting effect matters more than plain volume. State attacker effort, service work, duration and who else is hit.
- If the bound may sit upstream, in a gateway, platform limit or autoscaler, record a lead naming the setting.

## Expensive input

- Check regexes run on input for nested quantifiers and overlapping alternatives. Is the input length capped before the match?
- Check parsers for depth and size limits: nested JSON, XML entities, YAML aliases, GraphQL depth and aliases, recursive validators.
- Check decompression and expansion in archives, images, PDFs and gzip bodies. The limit must apply after each expansion, not only to the upload.
- Check queries built from input: page size, sort fields, filters, `include` or `expand` lists. One request must not scan a whole table or fan out thousands of calls.
- Check work done before authentication: password hashing, signature checks, key lookups, outside calls. Is a size or rate gate in front of it?

## Accumulation and cleanup

- Check what grows per request without a ceiling: sessions, cache keys, subscriptions, pending jobs, upload parts, metric labels, in-memory maps.
- Check cleanup on disconnect, timeout, cancel and parse error. Look for leaked sockets, file handles, cursors, timers, subprocesses and temp files.
- Check cancellation. When the client disconnects, database, model and network calls must stop, not run on and keep billing.
- Check aggregate limits next to per-item limits. Ten thousand small valid items can pass each check and still exhaust a tenant or process.

## Quotas and fairness

- Check what each quota is keyed on: IP, API key, account, route. One account must not escape its budget by rotating keys, IPs or sub-accounts.
- Check counters for races, overflow, resets on reconnect, and retries that are never counted.
- Check shared pools: workers, database connections, locks, event-loop time. One tenant's slow jobs must not hold slots past a deadline.
- Check fan-out to paid services, where one request causes many model, email or SMS calls. See [paid-ai-apis.md](paid-ai-apis.md) for spend rules.

## Failure and recovery

- Find input that reaches an uncaught exception, unhandled promise rejection, panic, failed assertion or process exit in a shared process.
- Check retries for ceilings, backoff with jitter, and dedup. A failing dependency must not become a retry storm.
- Check poison messages. One bad record retried forever at the head of a queue blocks everyone behind it.
- Check restart and restore paths. They must not rebuild unbounded state or replay the input that crashed them.

## Proving it

- Assert the rule itself, so the test fails on today's code and passes after the fix.
- Measure work by counting, not timing. Count stub calls, rows read, loop turns, bytes buffered or jobs queued, then assert a ceiling.
- Use small inputs that cross the limit: a body one byte over the cap, nesting one level too deep, `limit=100000`. Assert the request is refused or the page is clamped.
- For a regex, send long input through the real handler, so a length cap or a safer pattern both turn it green. If only timing shows it, run that call in a worker with a hard timeout.
- For cancellation, stub the model or downstream service with a stream that never ends. Abort the request and assert the stub saw the abort.
- For quotas, freeze the clock, call the real handler once past the limit as one account, and assert the last call is refused.
- For crashes, send the bad input through the real handler and assert an error response. Then assert a normal request still succeeds.
- Never prove it with load. Run inside the suite's normal process, with no shared services.
- Use no network and start no app server. A local database the repository already defines is allowed; ask the user first when anything must be downloaded.

## Categories

- CWE-770: allocation of resources without limits or throttling
- CWE-1333: inefficient regular expression complexity
- CWE-409: improper handling of highly compressed data
- CWE-776: XML entity expansion
- CWE-674: uncontrolled recursion
- CWE-407: inefficient algorithmic complexity
- CWE-405: asymmetric resource consumption (amplification)
- CWE-772: missing release of a resource after its lifetime
- CWE-799: improper control of interaction frequency
- CWE-248: uncaught exception
- CWE-617: reachable assertion
- CWE-833: deadlock
- CWE-835: infinite loop

Adapted from Cloudflare's security-audit skill (MIT). See ../NOTICE.
