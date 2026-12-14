# Data isolation and lifecycle

Use this page when the repository holds data owned by users, accounts or tenants, or copies of that data. Signals: owner or tenant columns, row-level security, ORM scopes, caches, search indexes, file storage, signed URLs, exports, backups, migrations, and delete or retention code. Trace a single record through each place it is copied to and each state it passes through.

## What counts

- An owner or tenant column is not isolation. A finding is a read or write path that skips the query, key, policy or row rule enforcing it.
- Copies count. A record safe in its table can leak through a cache, index, export, log, preview or backup with looser rules.
- Deletion and revocation are promises. A finding is a deleted or revoked item that a later request can still read or use.
- A privacy preference is not a flaw by itself. Require a stated access rule or deletion promise, and a reader who should not have the data.
- If the proof needs bucket policy, replica lag, CDN behavior or backup access outside the repository, record a lead.

## Ownership on every path

- For each get, list, count, update, delete and bulk route, find where the query binds the record to the caller's tenant or owner. Include admin tools, imports and legacy routes; they often run without the request's identity.
- Check whether the body or query can set `owner_id`, `tenant_id`, `account_id` or `role`. Mass assignment turns that into a write in someone else's scope.
- Check keys built without tenant or environment: cache keys, object paths, unique constraints, search ids, temp files, dedup keys. Two users can collide on them.

## Policies, views and bypass clients

- Compare row-level security, ORM default scopes and raw queries. Find clients that bypass policies, such as service roles, admin connections or `unscoped`, and what limits them.
- In Supabase, grants decide which operations a role may perform on an exposed table. Row-level security (RLS) decides which rows it may touch. A public key alone does not establish table access.
- A Postgres view normally uses the owner's row policies. With `security_invoker = true` (Postgres 15+) it uses the caller's. Reading a materialized view does not reapply the source tables' policies.
- A `SECURITY DEFINER` function runs as its owner. Table owners normally bypass RLS unless the table forces it. Superusers and roles with `BYPASSRLS` always bypass it.
- Check who can execute each function. Postgres grants `EXECUTE` to `PUBLIC` by default. Separate grants to `anon` or `authenticated` survive a revoke from `PUBLIC`. An unpinned `search_path` counts only when a less-trusted role can create objects on that path.
- Check policies for `USING (true)`, a `WITH CHECK` looser than `USING`, and conditions on a column or claim the user can edit. Permissive policies on one table combine with OR. In Supabase, `user_metadata` in the token is set by the user; authorization belongs in `app_metadata`.
- Check what happens when identity is missing: empty tenant id, null user, unset session variable. The query must fail closed; Prisma, for one, drops a filter whose value is `undefined`.
- Check joins, aggregates and counts. A filter on the main table may not cover joined rows or totals.

## Copies and side channels

- Check caches, search indexes, embeddings, thumbnails and previews. Is access filtered at read time, and is the copy invalidated when access changes?
- Check logs, traces, analytics and error reports for tokens, secrets and private content. Those systems have wider readers and longer retention.
- Check signed URLs and share links: one object, one operation, and an expiry the stated rule allows. A storage provider's signed URL lives until it expires; only links the app checks itself can die at once.
- Check public buckets. One serves every object to anyone with its path, whatever the read policies say.
- Check exports and reports: authorization per item after selection, no other tenants, no deleted or secret fields, download limited to the requester.
- Check counts, filters, sort order and "already exists" errors. They can reveal a private record when the question they answer is concrete.

## Deletion, revocation and restore

- After a delete or soft delete, check direct lookup, search, relations, links, jobs and restore. Each must honor the deleted state.
- Check whether a freed username, email or slug can be claimed by someone else while old shares, invites or keys still point to it.
- After membership removal, role downgrade or key revocation, check sessions, caches, subscriptions and queued jobs that still carry the old rights.
- Check that queued work, retries and exports do not recreate or keep data after a deletion completes.
- Check import, restore and undo. They must apply current ownership and rules, not trust what the archive says.
- Check migrations and backfills: old rows without tenant fields, defaults that grant access, and readers that treat null as "everyone".

## Proving it

- Assert the rule itself, so the test fails on today's code and passes after the fix.
- Seed two users or tenants with the suite's own fixtures or test database. Never use real records or a shared database.
- Call the real handler as user B for user A's record, through the real auth middleware. Try get, list, update, delete, export and search.
- Assert that B is refused or sees nothing, A's record is unchanged, and B's lists and counts exclude A's rows.
- For row rules, run the query in the suite's database tests as the client role with B's claims. Assert zero rows or a permission error. In Supabase, set `role` and `request.jwt.claims` inside a transaction.
- For lifecycle, delete or revoke, then call the copy: search, cache, signed URL, export, job. Freeze the clock for expiry. Assert the item is gone.
- Stub only storage or search services that sit outside the code. Keep the repository's own query and key-building code real.
- Use no network and start no app server. A local database the repository already defines is allowed; ask the user first when anything must be downloaded.

## Categories

- CWE-639: authorization bypass through a user-controlled key
- CWE-566: authorization bypass through a user-controlled SQL primary key
- CWE-862: missing authorization
- CWE-863: incorrect authorization
- CWE-915: mass assignment of object attributes
- CWE-250: execution with unnecessary privileges
- CWE-1188: initialization of a resource with an insecure default
- CWE-524: cache containing sensitive information
- CWE-552: files or directories accessible to external parties
- CWE-532: sensitive information in a log file
- CWE-212: sensitive data not removed before transfer
- CWE-203: observable discrepancy
- CWE-459: incomplete cleanup
- CWE-672: operation on a resource after expiration or release

Adapted from Cloudflare's security-audit skill (MIT). See ../NOTICE.
