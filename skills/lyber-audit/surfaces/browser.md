# Browser code

Read this page when the browser decides what to trust, or renders content it did not write: single-page apps, extensions, webviews, service workers, offline apps. Signals: `innerHTML` or `dangerouslySetInnerHTML`, Markdown rendering, `postMessage`, browser storage, WebSockets, CORS headers, and redirects built from the URL. Some inputs never reach the server: URL fragments, `window.name`, messages and cached data.

## What counts

- A finding needs two ends: input the attacker chooses, and a sink where that input runs as code or exposes data. Name both, and show how one reaches the other.
- The damage has to reach someone else: a victim's session, a different origin, or storage that other users share. Script in your own page, or your own data read back, is not a finding.
- Framework escaping, the same-origin policy, CSP, SameSite cookies and the default `noopener` are real controls. Check them before claiming impact. Read the CSP the code sends: if `script-src` lacks `'unsafe-inline'`, injected inline scripts and handlers do not run.
- Missing security headers on pages without a sensitive action are hardening.
- A token in `localStorage` is not a finding alone. It counts with a less-trusted reader, or when the token keeps working after logout.
- A cross-site leak counts only when it answers a concrete secret yes-or-no, such as whether a private record exists.
- If impact depends on browser behavior the suite cannot model, such as CSP enforcement or one browser version, record a lead.

## Rendering and the DOM

- Trace `location`, `document.referrer`, `window.name`, message data and storage into `innerHTML`, `outerHTML`, `document.write`, `eval`, `new Function` and string timers.
- Find framework escape hatches: `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `{@html}`, `bypassSecurityTrust*`. Check what sanitizes each one, and with which allowlist.
- Check Markdown and rich-text renderers, including those that show model output. Look for raw HTML, link and image schemes, and sanitizer settings.
- Check `href`, `src` and `action` values built from data for `javascript:` and `data:` schemes. Text escaping does not cover URL attributes.
- Prototype pollution: find deep merges and path setters fed by URL parameters or JSON. It counts only with a gadget that later reads the polluted property in a decision.
- DOM clobbering: check whether injected `id` or `name` attributes survive the sanitizer and shadow a global or config object that code trusts.

## Messages, CORS and sockets

- For each `message` listener, check for an exact origin comparison, plus `event.source` where frames share an origin. Substring, prefix and unanchored regex checks fail.
- For each `postMessage` send, check the target origin. Sensitive data sent to `*` reaches whoever embeds or opens the page.
- Check server CORS code for a reflected or loosely matched Origin with credentials allowed, including the `null` origin. Find the private response that origin can then read. Browsers refuse a wildcard origin with credentials. An API that takes only a bearer header exposes nothing through CORS.
- Check WebSocket upgrades that rely on cookies. Without an Origin check or a per-channel token, another site may open the socket as the victim.
- For CORS and sockets, check the cookie's SameSite value. Lax and Strict cookies are not sent from another site, though a sibling subdomain counts as the same site. With no SameSite attribute, some browsers still send the cookie from another site.

## Storage, workers and scripts

- List what the app keeps in `localStorage`, `sessionStorage`, IndexedDB, Cache Storage and extension storage. Check what clears each at logout and account switch.
- Check service-worker caches for personal responses stored without the account in the key, then served after logout or to the next user.
- Check service-worker registration and imports. Attacker content must not become the worker script or widen its scope through `Service-Worker-Allowed`.
- Check `storage` events and `BroadcastChannel` messages that carry identity or commands between tabs. A stale tab must not overwrite a newer session.
- Check scripts loaded at run time from third-party hosts or from URLs built from data. They run with the page's full rights.

## Navigation, framing and leaks

- Check redirects driven by URL parameters or fragments. Only paths on this origin pass; reject `javascript:`, `data:`, `//host` and `/\host`.
- Check that pages with a state-changing click (delete, pay, grant access) refuse framing through `frame-ancestors` or `X-Frame-Options`.
- Check code that keeps `window.opener` on purpose, or calls `window.open` on untrusted URLs without `noopener`.
- Cross-site leaks: an attacker page may learn whether a private record exists through load errors, frame counts, redirects or timing.

## Proving it

- Assert the rule itself, so the test fails on today's code and passes after the fix.
- Prefer the suite's DOM or component tests (jsdom, happy-dom, a component runner). Render the real component with the attacker's input in props, URL, storage or a message.
- Forge events directly, for example `new MessageEvent('message', { origin: 'https://attacker.example', data })`. Assert the handler ignores it and state is unchanged.
- For XSS, assert on the rendered DOM: no `script`, no `on*` attributes, no `javascript:` links. In jsdom a payload often never fires: a `<script>` set through `innerHTML` never runs, and `onerror` waits for a resource load jsdom skips. So spy only on calls that run anyway, such as `eval` and string timers.
- For CORS and framing, call the real server handler or header config with a foreign Origin. Assert it does not allow that origin with credentials, and that another origin cannot frame the page, through `frame-ancestors` or `X-Frame-Options`.
- For storage, sign in as user A, sign out, then sign in as user B in one test. Assert nothing of A remains readable.
- Stub `fetch` and every network call, and load no remote page. With only end-to-end tests that need a dev server, the flaw stays a lead whose `settle` names that test.
- Use no network and start no app server. A local database the repository already defines is allowed; ask the user first when anything must be downloaded.

## Categories

- CWE-79: cross-site scripting
- CWE-95: eval injection
- CWE-1321: prototype pollution
- CWE-346: origin validation error
- CWE-942: permissive cross-domain security policy with untrusted domains
- CWE-1385: missing origin validation in WebSockets
- CWE-922: insecure storage of sensitive information
- CWE-525: browser cache containing sensitive information
- CWE-601: open redirect
- CWE-1021: clickjacking (improper restriction of rendered UI layers)
- CWE-1022: link to an untrusted target with window.opener access
- CWE-203: observable discrepancy
- CWE-829: inclusion of functionality from an untrusted control sphere
- CWE-830: inclusion of web functionality from an untrusted source

Adapted from Cloudflare's security-audit skill (MIT). See ../NOTICE.
