# Identity, sessions and HTTP

Read this page when the repository handles HTTP requests or decides who a caller is. Signals: middleware, route handlers, proxy or CDN config, cookies, sessions, JWT, OAuth or OIDC, SAML, password reset, MFA, passkeys, API keys and mTLS. Ask whether the code can mix up which caller, token or session a request comes from.

## What counts

- On its own, a missing header, cookie flag, MFA prompt or rate limit is hardening. A finding needs an accepted invalid request, the wrong user, a weaker sign-in than required, or a leaked credential.
- An attempt limit on a short code or password is not hardening: without it the secret can be guessed.
- Checking a signature or secret is only the first step. Each binding the credential needs must hold too: issuer, audience, expiry, session, user, resource, single use.
- Treat as caller input: the Host, Forwarded and X-Forwarded-* headers, Origin, Referer, redirect targets and callback state. They matter where they decide identity, routing, links or cached content.
- Parsing and cache bugs need two components that read one request differently. If one is a proxy, CDN or identity provider outside the repository, record a lead.

## Requests, proxies and caches

- Check where client IP, host and scheme come from. Forwarded headers count only when a proxy you trust sets them.
- A proxy that appends leaves the leftmost X-Forwarded-For entry in the client's hands. Read the entry your own proxy added; Express with `trust proxy` set to `true` returns the leftmost as `req.ip`.
- Check every absolute URL the server builds: reset links, invites, OAuth callbacks. A Host header that reaches them can send tokens to another domain.
- Check cache rules against responses. A response that varies by cookie, auth header or forwarded host must be private or keyed on that input. A cached response carrying `Set-Cookie` signs the next visitor in as someone else.
- Check path handling in router and cache: `.css` suffixes on private routes, encoded slashes, case. A private page cached as static reaches everyone.
- Check headers built from input, such as Location and Set-Cookie. Confirm the framework rejects CR and LF.
- If the repository ships its own proxy or HTTP parser, compare its Content-Length and Transfer-Encoding handling with the next hop.
- Next.js Server Actions are public POST endpoints. Each must check the session and the resource itself; the page's check does not cover it.
- If `proxy.ts` (formerly `middleware.ts`) guards routes, read its matcher: a path it skips has no guard.

## Sessions and cookies

- List every state-changing route that accepts a cookie. Check for a CSRF token, a strict Origin check or a SameSite value that covers it. SameSite=Lax still sends the cookie on a top-level GET, so a GET that changes state has no cover.
- Check whether JSON routes also accept `text/plain` or form bodies. Browsers send those cross-site without a preflight. Check `_method` fields that turn a cross-site form POST into a DELETE.
- Check that the session id changes at login, account switch, MFA completion and impersonation.
- Check that logout, password change, account disable and revocation end every session: refresh tokens, signed cookies, open WebSockets. A signed access token stays valid until `exp` unless the server checks revocation. Count that only against a stated rule.
- Check post-login redirects such as `next` or `returnTo`. Only paths on this origin pass; `//host` and `/\host` must not.
- Check cookie Domain and Path. A parent-domain cookie reaches every subdomain, and any subdomain can plant one.

## Tokens, keys and federated sign-in

- JWT: confirm the signature is checked with a key and algorithm the server pins, then `exp`, `nbf`, `aud` and `iss`. Look for decode-without-verify paths. Supabase's `getSession()` on the server returns the cookie's session unverified; `getClaims()` and `getUser()` verify it.
- Treat `kid`, `jku` and `x5u` as untrusted. A token a trusted issuer signed for another service is still invalid here.
- OAuth and OIDC clients: check `state` bound to the session, PKCE, and the ID token's nonce, issuer and audience. Exact `redirect_uri` matching is the authorization server's duty; check it only when this repository is one.
- With several identity providers, check that the callback is bound to the provider that started the flow.
- SAML: check that identity is read from the element whose signature was verified. Check audience, recipient, validity window and replay. Check that an unsigned assertion is refused and the XML parser refuses external entities.
- API keys: check that the full secret is verified, not only a prefix, and that a publishable key cannot act as a secret key.
- Check that the key's stored scope wins over request parameters naming another account or project. A revoked or rotated key must stop working at once, not when a cache expires.
- Check where keys can appear: URLs, logs, error bodies, client bundles. A public identifier called a key is not a secret, such as a Supabase publishable or anon key, or a Stripe `pk_` key.
- mTLS behind a proxy: check that only the proxy reaches the backend and strips client copies of identity headers. A missing certificate must not fall back to weaker auth.

## Recovery, MFA and linking

- Password reset: check token randomness, binding to one user, expiry, single use, and that older tokens and sessions die afterward. The link goes only to the account's verified address, never to one taken from the request.
- Check that adding, replacing or removing a second factor needs fresh proof. Check attempt limits on short codes.
- Check every route to the same sensitive action. Step-up on the main page means nothing if an API or legacy route skips it.
- Passkeys: check challenge, RP ID, origin, credential owner and user verification against the session that started the passkey registration or sign-in.
- Linking an email, phone, provider or passkey needs a current session and proof of ownership. An unverified email must not merge into an existing account.
- Changing the sign-in email or phone needs a fresh sign-in and proof of the new address.

## Proving it

- Assert the rule itself, so the test fails on today's code and passes after the fix.
- Use the framework's in-process test client, or call the route handler through the real middleware chain.
- In Next.js, run the exported `proxy` (named `middleware` before version 16) before the handler. `unstable_doesMiddlewareMatch` from `next/experimental/testing/server` says whether it covers the path.
- Mint tokens with a local test key pair and stub the provider's key set with its public half. Freeze the clock for expiry. Never use real tokens.
- Send the bad request: wrong audience, `alg: none`, an expired token, another user's session, a foreign Origin, a forged X-Forwarded-For or Host.
- Assert the request is refused, nothing changed and no session was created. Any Location header stays on this site. Capture the mailer stub and check that reset links carry the expected host.
- For logout and revocation, sign in, revoke, then replay the old cookie or token. Assert it is refused.
- For short codes, send more wrong codes than the stated limit, then the right one, and assert it is refused.
- Use no network and start no app server. A local database the repository already defines is allowed; ask the user first when anything must be downloaded.

## Categories

- CWE-306: missing authentication for a critical function
- CWE-288: authentication bypass through an alternate path or channel
- CWE-290: authentication bypass by spoofing
- CWE-347: improper verification of a cryptographic signature
- CWE-1469: improper check for credential expiration
- CWE-294: authentication bypass by capture-replay
- CWE-352: cross-site request forgery
- CWE-1275: sensitive cookie with improper SameSite attribute
- CWE-384: session fixation
- CWE-1465: improper session invalidation after user logout
- CWE-1466: improper session invalidation after an authentication credential change
- CWE-1463: insufficient session timeout value
- CWE-601: open redirect
- CWE-640: weak password recovery mechanism
- CWE-338: cryptographically weak pseudo-random number generator
- CWE-307: improper restriction of excessive authentication attempts
- CWE-1470: improper external identity verification
- CWE-444: HTTP request smuggling
- CWE-113: CRLF injection into HTTP headers
- CWE-524: cache containing sensitive information
- CWE-295: improper certificate validation
- CWE-611: XML external entity reference

Adapted from Cloudflare's security-audit skill (MIT). See ../NOTICE.
