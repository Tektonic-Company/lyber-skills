# Infrastructure, CI and releases

Read this page when the repository defines how it is built, shipped or run. Signals: Dockerfiles, compose files, Kubernetes or Helm charts, Terraform, serverless or edge config, CI workflows, deploy scripts, lockfiles, and plugin or update code. Source states intent and the live system may differ, so keep proven defects apart from questions about the deployment.

## What counts

- A manifest by itself does not show a live exposure. Find the environment that deploys it, any overlay that alters it, and whether that path is in use.
- For Docker Compose, which files are merged, in what order, and which profiles run? A development override or a Dockerfile stage left out of the shipped image tells you nothing about production on its own.
- Broad permissions are a finding only when lower-trust input reaches an action it should not. A least-privilege gap alone is hardening.
- A secret reference is not a leaked secret. Require a lower-trust reader: a log, an artifact, a client bundle, a public route or a default value.
- A floating or vulnerable dependency is not a finding alone. Show who can change what resolves, which build uses it, and what it can then do.
- Branch protection, cloud IAM, registry settings and admission policy usually live outside the repository. Record those as leads naming the exact setting.

## Identity, network and exposure

- Map each workload to its identity and what that identity may do. Check whether request or job input picks the account, bucket or tenant it acts on.
- Check every listener, port mapping, ingress rule and bind address. Admin, debug, metrics and internal APIs must not share the public route.
- Check backends behind a proxy or mesh. Do they trust forwarded identity headers from any peer, and does a side port skip the proxy?
- Check URL-fetching code against metadata and internal addresses, including redirects, IPv6 and decimal forms, and names that resolve inside. Check the address actually connected, not the name that was checked. Workload credentials make those addresses valuable.
- Check containers that handle untrusted input for privileged mode, added capabilities, host mounts, runtime sockets and mounted service tokens.

## Configuration and secrets

- Resolve the final config per environment: defaults, env vars, flags, overlays. Check that none turns off auth, TLS, tenant scoping or audit in production.
- Check the fallback when a secret is missing. The app must refuse to start, not run with a default key, a test key or no check.
- Check where secrets can land: logs, crash reports, process arguments, build output, client bundles, public env prefixes such as `NEXT_PUBLIC_` or `VITE_`. In React Server Components, a value passed to a client component is sent to the browser.
- Check what the build context and package include: `.env` files, keys, private fixtures, source maps. Compare ignore files with the real output.
- Check storage and event config: public buckets, list rights, signed URLs without expiry, and event handlers that trust body fields over the signed envelope.

## CI and automation

- For each workflow, find the trigger, whose code it checks out, and which secrets and tokens it holds. Untrusted code next to secrets is the core risk.
- Check `pull_request_target`, `workflow_run` and comment-triggered jobs that check out or run contributor code.
- Check expressions that place branch names, titles, commit messages or issue text into shell steps. `${{ }}` values inside `run:` expand before the shell parses them.
- Check caches and artifacts passed from a low-trust job to a high-trust one. Restoring them can run attacker content with release rights.
- Check job permissions and cloud roles that trust CI tokens. A role's trust policy must name the exact repository, branch or environment, not a wildcard.

## Dependencies and releases

- Check registry config: scoped private packages, fallback registries, git or URL dependencies. Can a public package with the same name win?
- Check that lockfiles exist, carry integrity hashes, and are enforced in CI (`npm ci`, `--frozen-lockfile`). Check install scripts in new dependencies.
- Check downloads in builds: `curl | sh`, tools without a pinned hash, base images by tag, actions by branch. Count them when a lower-trust party controls the content. A checksum fetched from the same host as the file proves nothing.
- Check that test, sign and publish all refer to one immutable digest, not a tag or file name that can change between steps.
- Check updaters and plugin loaders. The signature must be checked before install and bound to version, channel and platform, with old versions refused.

## Proving it

- Assert the rule itself, so the test fails on today's code and passes after the fix.
- Treat config as code under test. Load the real file with the loader the app or tool uses, then assert the rule on the result.
- Call the app's config loader with the secret unset and assert it refuses to start. Create the app in-process with production settings and assert no debug route answers.
- Parse CI workflows in a test and assert no privileged trigger runs pull-request code. Parse the lockfile and assert each package has the expected registry and an integrity hash. Use a YAML parser the repository already has; without one, the finding stays a lead.
- List the files in the built package or image context and assert no `.env`, key or private fixture is inside.
- For metadata SSRF, call the real fetch path with a metadata address and a redirect to one, with the network stubbed. Assert the request never leaves. Stub DNS too when the code resolves names, with one name that resolves to 169.254.169.254.
- Use no real cloud credentials. Never deploy, publish or change a real release.
- Use no network and start no app server. A local database the repository already defines is allowed; ask the user first when anything must be downloaded.

## Categories

- CWE-250: execution with unnecessary privileges
- CWE-732: incorrect permission assignment for a critical resource
- CWE-552: files or directories accessible to external parties
- CWE-1327: binding to an unrestricted IP address
- CWE-489: active debug code
- CWE-290: authentication bypass by spoofing
- CWE-918: server-side request forgery
- CWE-1188: initialization of a resource with an insecure default
- CWE-798: use of hard-coded credentials
- CWE-538: sensitive information in an externally accessible file
- CWE-214: invocation of a process using visible sensitive information
- CWE-78: OS command injection
- CWE-829: inclusion of functionality from an untrusted control sphere
- CWE-494: download of code without an integrity check
- CWE-427: uncontrolled search path element (dependency confusion)
- CWE-347: improper verification of a cryptographic signature

Adapted from Cloudflare's security-audit skill (MIT). See ../NOTICE.
