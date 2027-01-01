# What NLeaks does

NLeaks is a pre-launch security and hygiene auditor for small teams and solo builders. Point it at a live site, a public GitHub repo, or a `.zip` of your code and it returns one plain-English report covering five security checks plus one database-hygiene check:

| # | Category | Coverage | One-line summary |
|---|----------|----------|------------------|
| 01 | **Access & auth** | Live + Repo | Open API paths, missing auth checks, ownership/IDOR gaps, Server Action and cron protection, permissive access rules, and Firebase Firestore/Storage Security Rules. |
| 02 | **Secrets & history** | Live + Repo | Secrets in code, bundles, history, editor configs, leftovers, and hardcoded secret fallbacks. |
| 03 | **Public exposure** | Live only | Security headers, API docs, GraphQL introspection, debug paths, backups, and health endpoints. |
| 04 | **Risky code & dependencies** | Repo only | Raw SQL, unsafe code patterns, unvalidated uploads, XSS sinks, weakened build configs, and lockfile CVEs. |
| 05 | **Missing indexes (Hygiene)** | Repo only | Database hygiene, not a leak or security issue: foreign keys without covering indexes. |
| 06 | **Forms, webhooks & email** | Live + Repo | Forms that fail silently, dead targets, webhook spoofing/replay, and email DNS. |

Every finding explains **what** was found, **why** it matters, **how** to fix it (with code), its **evidence** and **confidence**, and adds a plain-English **severity note**, **blast radius**, **3-step playbook**, and a tightly scoped **Fix Prompt** you can paste into Cursor, Claude Code, or OpenCode. A Fix Prompt is a scoped starting point that needs review and tests, not an automatic or guaranteed fix. For complex or security-sensitive issues, a trained professional will usually do a better job.

There is no signup, no install, and no SDK. Reports are stored behind unguessable IDs. Missing-index findings are labeled **Hygiene** in report cards, PDF export, and Markdown export.

**Availability:** Self-hosted v0.1.0 is available now. The hosted beta is coming soon, and the [hosted beta waitlist](https://tally.so/r/Z9l96v) is open.

**Read-only, not a penetration test:** Live checks send `GET`, `HEAD`, and `OPTIONS` only. NLeaks never logs in, submits forms, or attempts to exploit findings.

---

## Inputs

| Input | What is scanned | Notes |
|-------|-----------------|-------|
| **Live URL** | Your public homepage, up to 2 same-origin login/signup pages, up to 14 same-site scripts and 8 same-site stylesheets from the homepage, common public paths, form targets, and DNS records. | Read-only `GET`/`HEAD`/`OPTIONS` only. |
| **Public GitHub repo** | The repository archive downloaded from GitHub (`codeload.github.com`), including `/tree/<branch>` links. | GitHub archives do not include `.git`, so history cannot be read from GitHub. |
| **`.zip` upload** | Source, config, lockfiles, migration files, and any `.git` history included in the archive. | Max upload 55 MB. Zip-slip is blocked. The uploaded filename is the comparison target for repeat scans, keep it the same to compare. |

Accepted inputs are classified automatically: a GitHub URL becomes a repo scan; anything else that looks like a URL/hostname becomes a live-site scan.

---

## Safety model

- **Read-only, always.** Live scans only send `GET`, `HEAD`, and `OPTIONS`. NLeaks never logs in, never submits forms, never sends form fields, never writes data, and never tries to exploit findings. NLeaks is not a penetration test. A form is checked with `OPTIONS` to its action URL (or `GET` for GET forms) and the response status/headers are inspected.
- **GraphQL introspection is a read-only GET.** NLeaks appends an introspection query string to the path, it does not send a mutating request.
- **SSRF-protected.** Before connecting, NLeaks rejects non-HTTP(S) schemes, credentials in URLs, localhost, and private/link-local/reserved IP ranges (IPv4 and IPv6), and re-validates every redirect hop. `NLEAKS_ALLOW_PRIVATE=true` is for local development only.
- **Bounded fetching.** Timeouts, byte caps per response, redirect caps, and total script/style budgets apply.
- **Nothing is executed.** Repository files are read in memory as text or artifacts; no code, install scripts, or archives inside the repo are run.
- **Secrets stay masked.** Raw secret values are never written to reports or stored in the database. Evidence shows a short prefix/suffix (for example `sk_liv••••••••••cdef`), a key name, or a masked value. Live findings never include actual API response values.
- **Private by link.** A scan has a 96-bit random ID and is readable only at `/api/scans/:id`, `/export.md`, `/export.pdf`, or the redacted `/summary`. `/summary` exposes only the verdict, severity counts, and coverage (`X/6`) - never the target, repo name, paths, findings, or report ID.
- **First-party visit pixel.** The app and static waitlist page load `/api/pixel.gif`, which returns a non-cached 1×1 GIF and records one row in `page_views` (source `app`/`waitlist`/`other`, page label, timestamp, and an HMAC hash of the request IP salted with `NLEAKS_VISIT_SALT`). Raw IPs, cookies, and scan IDs are never stored. Set `NLEAKS_PIXEL=0` to stop recording while still serving the pixel; `npm run stats` shows visit and scan totals.
- **Browser stats admin.** When `NLEAKS_STATS_TOKEN` is set, `/admin` provides a browser page that asks for the token and calls `GET /api/stats` with `Authorization: Bearer …`; the token stays in that tab's session storage and is rejected in query strings. The endpoint returns aggregate page views + approximate unique visitors by source/page, and scan totals by status, with `Cache-Control: no-store`. It exposes no targets, IPs, scan IDs, or report data; unset token disables the endpoint with `503`.

---

## Live URL scans

A live scan runs in this order:

1. Fetch the homepage (HTML only), follow validated redirects, and record final URL, title, meta description, generator, and response headers.
2. Find up to 2 same-origin login/signup/register/get-started links and load them for cookie and form checks.
3. Probe 16 private-looking API paths without credentials.
4. Scan the homepage HTML, inline scripts, and same-site external scripts/stylesheets for secrets.
5. Check form actions read-only.
6. Check SPF, DMARC, and MX records for the site's email domain (skipped for IPs, localhost, reserved names, and shared hosting subdomains such as `*.vercel.app`).
7. Run extra checks: security headers, CORS, rate-limit headers, source maps, API docs, GraphQL introspection, debug endpoints, backup dumps, and health endpoints.
8. Report **Risky code & dependencies** (`code`) and **Missing indexes** (`database`) as **skipped** with the reason that source code, migrations, and schemas live in the repo.

### Category 01, Access & auth (live)

| Check | What triggers a finding |
|-------|-------------------------|
| **Plain HTTP** | Homepage is served over `http://` (or ends up there). |
| **Open API paths** | One of `/api/users`, `/api/v1/users`, `/api/admin/users`, `/api/customers`, `/api/orders`, `/api/me`, `/api/v1/me`, `/api/account`, `/api/profile`, `/api/auth/me`, `/api/auth/session`, `/api/settings`, `/api/admin`, `/api/v1/admin`, `/api/internal`, `/api/private` answers with real private data, emails, names, roles, plans, orders, admin counters, etc., without authentication. Responses are inspected structurally; raw values are not stored. |
| **Unsafe auth cookies** | Cookies set by the homepage/login pages whose names look auth-related are checked for missing `HttpOnly`, missing `Secure` (on HTTPS), and missing `SameSite` as distinct findings; `SameSite=None` without `Secure` is reported as its own high-severity finding. |
| **Permissive CORS** | An API response echoes a canary `Origin` with `Access-Control-Allow-Credentials: true`, or sends `Access-Control-Allow-Origin: *`/`null` with credentials. |
| **Rate-limit visibility** | Answering API endpoints send no standard `RateLimit-*` or `X-RateLimit-*` header. This is a heuristic, a limit may exist without advertising itself. |

### Category 02, Secrets & history (live)

- **Homepage, inline scripts, external scripts, and stylesheets.** Every text is scanned with the same secret rules as repo scans, including provider key formats, database URLs with passwords, private keys, and generic high-entropy secrets. Private server secrets are flagged; deliberately public/publishable values (Stripe `pk_`, Supabase anon keys, values under public env names) are not.
- **Exposed env files.** `/.env`, `/.env.local`, `/.env.production`, `/.env.development`, flagged only when they contain real secret-like assignments.
- **Exposed Git metadata.** `/.git/config`, flagged when a Git config is served.
- **Source maps.** For up to 8 external JS/CSS assets, NLeaks reads `sourceMappingURL` comments and probes the referenced maps (and implicit `<script>.map` for JS files), up to 8 locations. A valid JSON source map with `version`/`sources`/`mappings` is flagged. (Source-map findings stay under Secrets & history.)
- **Secrets in the page and bundles** use the same masking rules as repo scans.

### Category 03, Public exposure (live)

| Check | What triggers a finding |
|-------|-------------------------|
| **Security headers** | Missing `Content-Security-Policy`; missing/disabled `Strict-Transport-Security` on HTTPS (`max-age=0` counts as disabled); missing or invalid `X-Frame-Options` without a CSP `frame-ancestors` rule; missing `X-Content-Type-Options: nosniff`. |
| **Public API docs** | Any of `/openapi.json`, `/swagger.json`, `/api/openapi.json`, `/api-docs`, `/swagger-ui`, `/swagger-ui.html`, `/swagger`, `/docs`, `/api/docs` returns a valid OpenAPI/Swagger spec (higher severity) or a Swagger UI / Redoc / Scalar docs page. |
| **GraphQL introspection** | Any of `/graphql`, `/api/graphql`, `/v1/graphql`, `/graphiql` answers a read-only `GET ?query={__schema…}` with schema data. |
| **Debug endpoints** | `/debug`, `/debug/vars`, `/debug/pprof/`, `/__debug__`, `/_debug`, `/api/debug`, `/actuator/env`, `/actuator/configprops`, flagged for expvar, Spring Actuator config, phpinfo/Werkzeug/Django debug pages, profiler indexes, or JSON containing sensitive keys such as `env`, `config`, `secrets`, `database_url`, `cmdline`, or `memstats`. |
| **Backup dumps and old env/config files** | `/backup.sql`, `/dump.sql`, `/database.sql`, `/db.sql`, `/backup.zip`, `/backup.tar.gz`, `/site.zip`, `/.env.bak`, `/.env.backup`, `/env.bak`, `/config.json.bak`, classified by content: SQL dump markers, real zip/gzip headers, environment files with secret-like assignments (values masked), or config JSON with sensitive keys. |
| **Health endpoints** | `/api/health`, `/health`, `/healthz`, `/api/status`, `/api/version`, `/readyz` return environment, config, database, or other internal fields (medium) or version/build/runtime details (low). |

### Category 04, Risky code & dependencies (live)

Always **skipped** with a clear reason; source code, dependency manifests, and lockfiles are not visible from the public web.

### Category 05, Missing indexes (live)

Always **skipped** with a clear reason; database indexes cannot be verified from the public web.

### Category 06, Forms, webhooks & email (live)

- `<form>` actions are discovered from the homepage and login/signup pages. Actions pointing off the site, to `mailto:`, or to missing targets are handled as before.
- For POST/PUT/PATCH forms, NLeaks sends `OPTIONS` to the action URL and flags 404, 5xx, or an `Allow` header that does not include the form's method. GET forms are fetched with `GET`. No fields are ever submitted.
- Form actions over plain HTTP are flagged.
- SPF, DMARC, and MX records for the site's domain are checked. Findings cover missing SPF, multiple SPF records, `+all`/overly permissive SPF, SPF that does not reject, missing DMARC, DMARC `p=none`, invalid DMARC policy, and domains that cannot receive mail. DNS failures are reported as check notes, not findings.
- Webhook checks need the repo and are not run on live scans.

---

## Repository scans (GitHub or `.zip`)

Repository scans are fully static.

### Loading rules

- Skips dependency/build/cache folders: `node_modules`, `.next`, `dist`, `build`, `coverage`, `vendor`, virtualenvs, caches, `.vercel`, `.netlify`, and similar.
- Loads up to **4,000 files**, each up to **1 MB**, with a **48 MB** total text budget. Oversized files are counted as skipped.
- Binary assets and common archive/media/font files are skipped.
- **Lockfiles are loaded:** `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`. Other ecosystems' locks (`Cargo.lock`, `composer.lock`, etc.) are ignored.
- **Artifacts are kept as metadata entries:** `.DS_Store`, `Thumbs.db`, `desktop.ini`, `*.sqlite`, `*.sqlite3`, `*.db`, `*.db3`, `*.db-wal`, `*.db-shm` (path + size; contents are not stored).
- **Git history from `.git`:**
  - Loose objects (`.git/objects/xx/…`) are zlib-decoded up to **350 history files** and **2 MB per object**; `tree` objects and binary/large blobs are skipped. Decoded objects are tagged `GITOBJ:<type>`.
  - `.git/logs/**`, `.git/COMMIT_EDITMSG`, and `.git/ORIG_HEAD` are read.
  - Packed history (`.git/objects/pack/*.pack`) is detected with a marker and reported as a limitation; NLeaks does not unpack packs.
  - `.git/config`, `HEAD`, and other Git internals are not loaded.
- Test files/fixtures are loaded but excluded from most checks so test data does not create noise.

### Category 01, Access & auth (repo)

- **Route handlers without auth**, Next.js App Router handlers, Pages API routes, Express routes, FastAPI/Flask routes. Routes are checked when they are private-looking, personal-data CRUD paths, state-changing (`POST`/`PUT`/`PATCH`/`DELETE`), or payment/AI/upload endpoints, and the handler touches data or a paid service. NLeaks recognizes Next.js middleware matchers, global Express auth middleware, and Python global auth dependencies; otherwise each handler must check the session/token/admin. Static route findings are medium confidence.
- **IDOR / missing ownership scope**, authenticated handlers (including ones covered by middleware or a global guard) that load or mutate a record by an id taken from `req.params`/`req.body`/`req.query`/`searchParams` (Prisma `findUnique`/`findFirst`/`update`/`delete`, Mongoose `findById`/`findOne`/`findByIdAndUpdate`, Knex/Drizzle/Python `filter(id=…)`) without also scoping to the signed-in user, tenant, or owner (`userId`, `tenantId`, `orgId`, `workspaceId`, `session.user.id`, `auth().userId`, etc.). Middleware or a global guard suppresses only the missing-auth finding, ownership checks still run. Medium confidence.
- **Server Actions**, in files with `"use server"`: exported functions (or functions with an inline `"use server"` directive) that touch data or a paid service without a server-side session/token/role check inside the action itself. Client-only checks such as `if (!isPro)` are not treated as a guard. `"use client"` files are skipped. Medium confidence.
- **React Server Component loaders**, `app/**/page|layout|template` server components that read data or call an upstream service while rendering without a session check first. Medium confidence.
- **Cron / job routes**, routes or files named `cron`, `jobs`, `scheduled`, `workers`, `queues`, etc. must verify `CRON_SECRET` (or another `CRON_*`/scheduler env var) and check the `Authorization`/`Bearer` header or a verification helper. Unprotected cron endpoints are flagged high severity (medium confidence).
- **Supabase RLS missing**, public tables in SQL migrations with no `ENABLE ROW LEVEL SECURITY`.
- **Supabase service-role exposure**, a service-role key marked public or used in client-side code.
- **Always-true RLS policies**, `USING (true)`, `USING (1 = 1)`, `WITH CHECK (true)`, and equivalent expressions on `public.*` tables for `anon`, `authenticated`, or default/public roles. Restrictive policies and policies limited to `service_role` are ignored. Severity depends on the role and operation (e.g. anon read/write is critical).
- **Always-true storage policies**, policies on `storage.objects` whose condition matches every object, with distinct severity for upload, list/download, and full management.
- **Public storage buckets**, `INSERT/UPDATE storage.buckets … public = true`.
- **Request-body trust / mass assignment**, server route files that:
  - pass the whole `req.body`/`request.json()` into an update/insert/create or spread it;
  - destructure sensitive fields (`role`, `roles`, `isAdmin`, `plan`, `credits`, `balance`, `price`, `amount`, `total`, `discount`, `ownerId`, `userId`, `accountId`, `tenantId`, `orgId`, `paid`, etc.) from the request body; or
  - read such a field directly (`req.body.role`).
- **Firebase Security Rules (Firestore and Storage)**, static audit of `firestore.rules`, `storage.rules`, and any custom rules paths referenced by `firebase.json` (single object or array entries). Findings are filed under Access & auth:
  - **Always-open rules**, `allow read, write: if true;` (or no condition, `1 == 1`, or an `|| true` branch). Write-capable rules are critical; read-only rules are high.
  - **Firebase test-mode dates**, `request.time < timestamp.date(...)` (or equivalent). While the date is in the future anyone can use the path; afterwards real users are locked out.
  - **Sign-in-only rules**, conditions equivalent to `request.auth != null` on paths that carry data. Any account can pass, so one signed-in user can reach another user's documents or files.
  - **Missing ownership checks**, user-scoped paths such as `/users/{userId}`, `/profiles/{userId}`, or Storage `/users/{userId}/...` whose condition never compares `request.auth.uid` with the path's user id. Admin custom-claim checks (`request.auth.token.admin`, roles/permissions claims) are treated as intentional gating.
  - **Unvalidated Firestore client writes**, create/update/write rules that pass an ownership check but never validate fields (`request.resource.data.keys().hasOnly(...)`, `request.resource.data.diff(resource.data).affectedKeys()...`, or explicit field checks). Medium confidence. Guidance specifically calls out `role`, `plan`, `credits`, `isPaid`, `price`, and similar fields that must stay server-controlled.
  - **Missing referenced rules files**, `firebase.json` points Firestore or Storage rules at a path that is not present in the scanned repo/archive, so `firebase deploy` may fail or leave old live rules in place.
  - **Helper expansion and comments**, simple `function` helpers are expanded before judging a condition (for example `isOwner(userId)` or `signedIn()`), and comments are ignored so commented-out rules are not flagged.
  - **Limits**, rules are parsed statically; NLeaks does not run the Firebase emulator, fetch live deployed rules, verify composite indexes, or audit Firebase Auth, App Check, Cloud Functions IAM, or app-specific payment logic. Complex conditions or custom helpers that do not match the recognized patterns may be missed or need a manual read.

### Category 02, Secrets & history (repo)

**Secret patterns and config checks**

- Provider formats: private keys, database URLs with passwords, URLs with embedded passwords, Stripe live secret keys and webhook signing secrets, Anthropic, OpenAI, GitHub, AWS access key IDs, Google API keys and OAuth client secrets, Slack tokens and webhook URLs, Twilio, SendGrid, Resend, Supabase service-role keys, Hugging Face, Groq, Telegram, Notion, Airtable, and npm access tokens.
- Generic secret detection by key name and value entropy, with placeholder/template/example filtering.
- JWTs and hardcoded passwords are inspected; publishable/public-by-design keys are excluded.
- Secret-like names behind public env prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, etc.) are flagged because those values ship to every browser.
- Committed `.env` files are flagged unless they contain only placeholders/examples. A `.gitignore` check reports whether env files are covered.
- **Hardcoded secret fallbacks**, `process.env.SECRET || "literal"`, `??` fallbacks, `import.meta.env.*`, `Deno.env.get(...)`, `env.SECRET`, and Python `os.environ.get("SECRET", "literal")` where the env name looks secret-like (`SECRET`, `PRIVATE_KEY`, `API_KEY`, `ACCESS_KEY`, `AUTH_TOKEN`, `PASSWORD`, `JWT`, `SESSION`, `COOKIE`, `SIGNING`, `ENCRYPTION`, `WEBHOOK`, `CRON`, `SERVICE_ROLE`, `DSN`) and is not under a public prefix. JWT/session/cookie/encryption/password/signing/service-role fallbacks are critical; others high. Literal values are masked in evidence.
- **Masking:** findings keep only a short prefix/suffix or key name.

**Editor/MCP/AI configs with live credentials**

Checked: `.mcp.json`, `mcp.json`, `mcp.config.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.cursor/settings.json`, `.cursor/rules`, `.vscode/{settings,mcp,tasks,launch}.json`, `.idea/{workspace.xml,dataSources.xml,dataSources.local.xml}`, `.continue/config.(json|yaml|yml)`, `.aider.conf.y(a)ml`, `.aider.chat.history.md`, `.claude/settings(.local).json`, `.codex/config.toml`, `.windsurf/mcp.json`, `.gemini/settings.json`.

Flagged when they contain values for token/key/secret/password/authorization/private-key/access-key/connection-string/database-url style fields that look real. Values are masked.

**Local artifacts and leftovers**

- SQLite/local databases (`*.sqlite`, `*.sqlite3`, `*.db`, `*.db3`), high severity under public/static/deployed folders, medium elsewhere.
- OS junk (`.DS_Store`, `Thumbs.db`, `desktop.ini`), one low-severity finding.
- **Weak `.gitignore`**, reports missing `.env`, `.env.local` (medium if env files are uncovered) and `node_modules`, `.DS_Store`, `*.sqlite`/`*.db` (low otherwise). Missing `.gitignore` is noted as a check, not a finding.

**Git history secrets**

- Decodes loose Git objects and scans historical blobs, commits, reflogs, `.git/COMMIT_EDITMSG`, and `.git/ORIG_HEAD` with the same secret rules.
- Historical secrets are critical, clearly say they are in Git history, and explain that rotation comes before history rewriting.
- Secrets are masked; at most 8 history findings are emitted.
- If `.git` is absent (GitHub archive/default zip), says no history was supplied. If packs exist, says packed history was not unpacked.

### Category 03, Public exposure (repo)

Always **skipped** with a clear reason; security headers, public API docs, GraphQL introspection, debug paths, backups, and health endpoints cannot be checked without a live URL.

### Category 04, Risky code & dependencies (repo)

- **Raw SQL built from strings**, string-interpolated or concatenated SQL in `query`/`execute`/`raw` calls, `$queryRawUnsafe`, Python f-strings/`%`/`.format()`, and template variables passed to a query method. Findings land under **Risky code & dependencies** (`code`), with critical severity when request data is near and high otherwise. (Legacy findings stored under `database` migrate here on read.)
- **Dynamic code execution**, `eval()`, `new Function()`, `vm.runInContext`/`runInNewContext`/`runInThisContext`, string callbacks to `setTimeout`/`setInterval`, and shell commands built by joining strings. Critical when request data is nearby, high for shell strings, medium otherwise. JS/TS comments are masked first.
- **Server-side request forgery (SSRF)**, server-side `fetch`/axios/got/ky/undici/node http(s)/Python requests/urllib/httpx/aiohttp calls whose URL comes directly from the request, from a destructured request value, or from a tracked variable assigned from the request. URLs built around a fixed host (e.g. `https://graph.instagram.com/${id}`) are not flagged.
- **Weak password hashing**, MD5 or SHA-1 used on passwords (high); unsalted SHA-256/SHA-512 (medium); bcrypt cost below 10 (medium). Argon2 and bcrypt cost 10+ are left alone.
- **Unbounded deletes and updates**, `DELETE FROM`/`UPDATE … SET` without a `WHERE` clause and `TRUNCATE` in `.sql` files (high); SQL strings inside code without `WHERE`/`TRUNCATE` (medium); Prisma `deleteMany`/`updateMany` with no `where` and Mongoose `remove`/`deleteMany` with an empty `{}` filter. Seed/fixture/mock/script/migration paths are excluded.
- **Upload validation gaps**, handlers using `multer`, `busboy`, `formidable`, `FileInterceptor`, `request.files`, or `formData().get("file"|"image"|…)` are checked for a size cap, a MIME/extension allowlist, and a magic-byte/first-bytes check. A missing size cap or type allowlist is flagged (high when there is no type allowlist, medium when only the size cap is missing); size + declared type but no magic-byte check is medium. Saving uploads under `public/` or `static/` (especially with the original filename) is flagged separately.
- **Raw HTML / XSS sinks**, `dangerouslySetInnerHTML`, `.innerHTML`/`.outerHTML`, `insertAdjacentHTML`, `document.write`, and `rehypeRaw` in Markdown pipelines. Only flagged when the value references request, form, database, message, comment, document, or LLM/AI content. Literal strings, `application/ld+json` JSON-LD blocks, and values passed through an actual sanitizer call (`DOMPurify.sanitize(...)`, `sanitizeHtml(...)`, etc.) are exempt, a bare sanitizer import is not enough to hide a raw sink.
- **Weakened build configs**, Next.js `typescript.ignoreBuildErrors` (high), `eslint.ignoreDuringBuilds`, wildcard `images.remotePatterns`/`images.domains`, `images.dangerouslyAllowSVG`, `productionBrowserSourceMaps`, and Vite/Astro/Rollup/Svelte/Nuxt `sourcemap: true|"hidden"|"inline"` (medium).
- **Open redirects**, `redirect(...)`, `NextResponse.redirect`, `Response.redirect`, `res.redirect(...)`, `window.location =`, and `location.assign(...)` whose destination comes from request query/params/body or a redirect parameter (`next`, `returnTo`, `redirect_uri`, `callbackUrl`, etc.) without a relative-path/origin/allowlist guard. Literal prefixes such as `redirect("/login?next=" + …)` are not flagged.
- **Supply chain / lockfile checks** (filed under **Risky code & dependencies** with `dep-` finding IDs; legacy `keys-` supply-chain IDs are migrated to `dep-` when reports are read):
  - Reads `package-lock.json` (v2/v3 `packages` and older `dependencies`), `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, and `bun.lock`. Root project and workspace entries are skipped. Lockfile preference: `package-lock.json`, shrinkwrap, pnpm, yarn, bun. Up to 2,500 unique packages.
  - **Typosquats/lookalikes:** compares package names against a popular-package reference list for names within one edit (including adjacent transposition) and at least 5 characters. Direct dependencies are high severity, transitive medium. Known safe near-misses (e.g. `preact`, `fastify`) and scoped packages are ignored.
  - **Unresolvable versions:** checks up to 40 locked versions against the npm registry (`registry.npmjs.org/<name>/<version>`); a 404 is flagged as medium/high confidence. Network failures are reported only in check notes.
  - **Known vulnerabilities:** checks up to 80 locked versions against OSV (`api.osv.dev/v1/querybatch`) for the npm ecosystem. Each advisory includes severity (critical/high/medium/low), advisory id, and fixed version when OSV provides one. Up to 12 advisory findings; up to 2 advisories per package.
  - **Offline mode:** `scanSupplyChain(..., { offline: true })` skips registry and OSV calls and reports that lookups were skipped. Injectable `existsImpl`, `queryOsv`, and `fetchImpl` are used in tests.
  - When no lockfile exists, the checks explain that CVEs, typosquats, and unresolvable packages could not be checked.

### Category 05, Missing indexes (repo)

- **Prisma** schemas: models, relations, compound keys, MySQL skip, single/composite/prefix index coverage.
- **SQL migrations:** `CREATE TABLE`, `ALTER TABLE … REFERENCES`, constraint names, inline references, quoted identifiers, and existing indexes/unique constraints.
- **Drizzle `pgTable`** definitions: columns, references, indexes, composite indexes.
- Raw SQL string interpolation is no longer part of this category, it is reported under **Risky code & dependencies** (`code`).
- If no schema files are found, the category is marked **skipped** with a clear reason.

### Category 06, Forms, webhooks & email (repo)

- Webhooks that skip signature verification, parse JSON before verifying, or check a signature against an already-parsed body.
- **Webhook idempotency:** signed webhook handlers that never store/dedupe an event id, use an upsert, `ON CONFLICT`, `INSERT IGNORE`, `skipDuplicates`, a unique event-id lookup, etc. Comments are ignored when looking for dedupe code. (Medium severity; provider retries can duplicate credits, emails, or access changes.)
- **Webhook event-id unique constraint cross-check:** when a signed webhook handler *does* attempt dedupe, NLeaks checks Prisma (`@unique`/`@id` on an event-id field or `@@unique`/`@@id` including it), SQL migrations (`UNIQUE`/`PRIMARY KEY` on an `event_id`/`stripe_event_id`/… column, table constraint, or `CREATE UNIQUE INDEX`), and Drizzle (`.unique()`, `.primaryKey()`, `uniqueIndex(...).on(...)`) for a unique constraint on the event id. If schema files exist and none define it, a medium-severity finding explains the lookup-then-insert race.
- Form `fetch` calls that show success without checking `response.ok`.
- Ignored Supabase/Resend errors, destructured error objects that are unused, and empty catch blocks.
- Form actions and `/api/…` fetch targets with no matching API route across Next.js App Router (including route groups, dynamic segments, catch-all, middleware rewrite config), Pages API, Express, FastAPI, and Flask.
- `<form>` fields sent in the URL for sensitive data.
- Leftover `localhost`, `127.0.0.1`, and `0.0.0.0` URLs in production code (dev-only branches, tests, scripts, config, docs, comments, and database URLs excluded).

---

## Finding anatomy

Every finding (new or legacy) contains:

| Field | Meaning |
|-------|---------|
| `id` | Stable per-finding identifier. |
| `category` | `auth`, `keys`, `exposure`, `code`, `database`, or `forms`. |
| `severity` | `critical`, `high`, `medium`, or `low`. |
| `title` | Short plain-English headline. |
| `what` | What was found and where. |
| `why` | Why it matters in concrete terms. |
| `fix` | What to change. |
| `fixCode` + `fixLanguage` | Copy-pasteable example fix when available. |
| `evidence` | `{ file, line?, snippet? }`; secrets and live response values are masked or omitted. |
| `confidence` | `high`, `medium`, or `low`. Static route checks are explicitly medium confidence. |
| `severityNote` | One-sentence plain-English meaning of the severity, e.g. “Critical, someone can take over data, money, or accounts without special access.” |
| `blastRadius` | Plain-English description of who is affected and how far the damage spreads. Each finding supplies its own; legacy findings get category/severity defaults. |
| `playbook` | Exactly three concise remediation steps. |
| `fixPrompt` | A tightly scoped starting point for Cursor, Claude Code, or OpenCode that needs review and tests. It names this one finding, its severity, its location (`file:line`), one change, one guardrail, and one verification step, says not to refactor unrelated code, and always ends with: `Before editing, confirm you will not modify unrelated routes, auth middleware, database migrations, or existing tests.` It is not an automatic or guaranteed fix; for complex or security-sensitive issues, a trained professional will usually do a better job. |
| `fingerprint` | 16-hex hash of `category + title + evidence file path` (line numbers ignored) used to compare scans. |
| `comparison` | Optional `"new"` or `"existing"`, present only when a previous completed scan exists. |

`normalizeFinding` fills missing extended fields for hand-written or legacy findings, migrates legacy `keys-` supply-chain IDs to `dep-`, and appends the editing guardrail to `fixPrompt` exactly once. `normalizeReport` upgrades stored reports on read (`version: 2`) and is used by `GET /api/scans/:id`, `/export.md`, `/export.pdf`, and `/summary`: it migrates legacy four-category layouts into the six canonical categories, moves old raw-SQL findings out of `database` into `code` and old live header/API-docs/GraphQL/debug/backup/health findings out of `auth`/`keys` into `exposure`, marks categories that did not exist in the old scan as **skipped**, recomputes verdict/coverage honestly, and preserves any unknown extra categories.

---

## Verdicts and severity

Any `critical` or `high` finding puts the report at **HOLD** (`not-ready`). If only `medium`/`low` findings exist, the report is **ALMOST** (`almost`). With no findings and all six categories fully checked, it is **SHIP IT** (`ready`); if any category was skipped or only partly checked, it is **CLEAR SO FAR** (`partial`, with `verdict.coverage` showing `ran`/`total`). Skipped and partially checked categories are called out in the UI, PDF handoff, Markdown export, and redacted summary coverage.

Category status is `skipped` when the category could not run, `fail` when it contains a critical/high finding, `warn` when it has only medium/low findings, and `pass` otherwise.

Severities:

- **Critical**, someone can take over data, money, or accounts without special access. Block launch.
- **High**, a serious breach or outage is likely if this ships. Fix before launch.
- **Medium**, a real weakness that usually needs an extra condition or step to exploit. Fix soon.
- **Low**, minor hygiene or defense-in-depth gap. Worth cleaning up.

---

## Comparison with the previous scan

- When a scan starts, NLeaks looks up the latest **completed** scan with the same `target` and `kind` (excluding the current scan).
- For `.zip` uploads, NLeaks derives a minimal **project fingerprint** after reading the archive: the root `package.json` `name` first, then another manifest name (`composer.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`), then a hash of the project's directory/file structure, then the sanitized archive filename. It looks up history by that fingerprint first and falls back to the stored filename, so legacy scans still compare and a renamed archive still matches its previous scan. When the archive name changes, the report includes `comparison.archiveRenamed = { from, to }` and the UI/Markdown warn about it. Stored scans keep `project_key` in SQLite.
- GitHub repo comparisons use the repo target; live-site comparisons use the URL.
- The previous report's findings are fingerprinted with the same `category + title + evidence path` hash.
- Each current finding is marked `comparison: "new" | "existing"` in both the flat `findings` list and its category's `findings`.
- `report.comparison` contains: `available`, `previousScanId`, `previousCreatedAt`, `newCount`, `existingCount`, `resolvedCount`, `resolved` (resolved findings, capped at 30 in the payload while `resolvedCount` counts all unique resolved), and optional `archiveRenamed`.
- If there is no previous completed scan for the target, `comparison` is omitted.
- Legacy stored reports are fingerprinted on the fly during comparison and normalized when read.

---

## Report shape

```jsonc
{
  "version": 2,
  "id": "…",
  "kind": "site" | "repo",
  "target": "…",
  "source": "url" | "github" | "zip",
  "createdAt": "ISO date",
  "durationMs": 1234,
  "meta": { /* site title/URL, or repo file counts + zip projectKey/projectKeySource */ },
  "verdict": {
    "status": "ready|almost|not-ready|partial",
    "stamp": "SHIP IT|ALMOST|HOLD|CLEAR SO FAR",
    "headline": "…", "subline": "…",
    "coverage": { "ran": 5, "total": 6, "complete": false, "skipped": ["Public exposure"], "partial": [] }
  },
  "counts": { "critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0 },
  "categories": [{
    "id": "auth|keys|exposure|code|database|forms",
    "number": "01|02|03|04|05|06",
    "name": "Access & auth|Secrets & history|Public exposure|Risky code & dependencies|Missing indexes|Forms, webhooks & email",
    "blurb": "Open routes, missing checks, ownership",
    "status": "pass|warn|fail|skipped",
    "partial": false,           // true when only part of this category ran
    "summary": "…",
    "findings": [ /* finding object above, including comparison when available */ ],
    "checks": ["what NLeaks actually looked at"],
    "counts": { /* per-category severity counts */ },
    "skippedReason": "…",       // only when skipped
    "stats": { /* parser and check counters */ }
  }],
  "findings": [ /* all findings, severity-sorted, with categoryName and categoryNumber */ ],
  "comparison": { /* optional, see above */ }
}
```

The report is available as JSON at `GET /api/scans/:id`, as a polished PDF handoff at `GET /api/scans/:id/export.pdf`, as Markdown at `GET /api/scans/:id/export.md`, or as a redacted shareable summary at `GET /api/scans/:id/summary` (verdict, severity counts, and coverage only, no target, paths, findings, or report ID). The PDF is written in plain English for a developer or AI coding tool and includes the verdict, top priorities, coverage, every issue and fix with masked evidence, suggested code, 3-step playbooks, and scoped AI fix prompts that need review and tests; for complex or security-sensitive issues, a trained professional will usually do a better job. Missing-index findings are labeled Hygiene. Markdown includes coverage, skipped/partial categories, the comparison summary and archive-rename warning, severity notes, blast radius, 3-step playbooks, Fix Prompts with a review-and-test caveat, Hygiene labels, and `· NEW` markers.

The `/demo` report is a hand-written sample normalized through the same pipeline so it displays all current fields and UI. It also includes a fictional previous scan so the comparison banner (`new` / `still open` / `resolved`) and `New since last scan` / `Seen in last scan` chips are visible without running a scan.

---

## Web UI

- **Landing page:** the five security checks plus one database-hygiene check, live vs repo scope, safety points, availability status, and honest limits.
- **Scan page:** live progress events while a scan runs.
- **Report view:** verdict banner, partial-coverage banner when categories were skipped or only partly checked, optional comparison banner (including renamed-archive warning), per-category statuses/checklists, finding cards, and a **Copy redacted summary** action.
- **Finding card:** severity, confidence, new/existing chip, Hygiene label for missing-index findings, what/why/fix, code panel, severity note, blast radius, 3-step playbook, and a copyable Fix Prompt with a review-and-test caveat noting that a trained professional will usually do a better job on complex or security-sensitive issues.
- **PDF handoff:** polished plain-English document for a developer or AI coding tool, with the verdict, top priorities, every issue and fix, masked evidence, suggested code, Hygiene labels, and scoped AI prompts that need review and tests; for complex or security-sensitive issues, a trained professional will usually do a better job.
- **Markdown export:** self-contained text report for sharing or pasting into an issue.
- **Redacted summary:** one-click copy (or `/api/scans/:id/summary`) of the verdict, severity counts, and coverage `X/6` with no target, paths, findings, or report ID.

---

## Server API

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | `{ ok: true, name: "nleaks", active, queued }` |
| `POST` | `/api/scans` | JSON `{ "target": "<url or github repo>" }` → `202 { id, status: "queued" }` |
| `POST` | `/api/scans/upload` | `multipart/form-data` with one `file` field containing a `.zip` (≤ 55 MB) → `202 { id, status: "queued" }` |
| `GET` | `/api/scans/:id` | Progress while running; once complete includes the normalized `report`. |
| `GET` | `/api/scans/:id/export.md` | Markdown report attachment (not cached). |
| `GET` | `/api/scans/:id/export.pdf` | Plain-English PDF handoff attachment (not cached). |
| `GET` | `/api/scans/:id/summary` | Redacted shareable summary: verdict, counts, coverage only. |
| `GET` | `*` (non-API) | Serves the built SPA; missing assets return 404. |

Errors are JSON `{ "error": "plain-English message" }` with `400`, `404`, `429` (with `Retry-After`), or `503` (queue full). The frontend polls each scan every ~650 ms.

Configuration: `PORT` (3000), `HOST` (0.0.0.0), `NLEAKS_DB_PATH` (`./data/nleaks.db`), `NLEAKS_CONCURRENCY` (2, queue max 40), `NLEAKS_RATE_MAX` (20 per IP), `NLEAKS_RATE_WINDOW_MS` (600000, min 10000), `NLEAKS_TRUST_PROXY` (unset/`false`; set `1` only behind one reverse proxy), `NLEAKS_MAX_PENDING_UPLOAD_MB` (220, cap on queued zip bytes in memory), `NLEAKS_BETA_MODE` (off; accepts `1`/`true`/`yes`/`on` and rejects GitHub repo + `.zip` scans with `403` while keeping live URL scans), `NLEAKS_DAILY_SCAN_LIMIT` (0 = unlimited; global daily cap across all IPs per UTC day, excess gets `503`), `NLEAKS_PIXEL` (on; set `0`/`false` to stop recording visit-pixel rows), `NLEAKS_VISIT_SALT` (`nleaks-visits-v1`; secret salt for the IP hash), `NLEAKS_STATS_TOKEN` (unset; when set enables the `/admin` browser stats page and bearer-protected `GET /api/stats`), `NLEAKS_ALLOW_PRIVATE` (false). Responses also send `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy` headers.

---

## Honest limits

- NLeaks is not a penetration test and does not replace code review. A clean report means these specific checks found nothing. Missing indexes is database hygiene, not a leak or security issue.
- Live scans only see what is public and only request the paths listed in this document; probes do not crawl the whole site.
- Static checks are heuristics. A finding means NLeaks did not see the protection in the code it read. Each finding includes evidence so you can confirm it.
- GitHub archives omit `.git`, and uploaded zips only contain history if you include `.git`. Packed Git history is not unpacked.
- Lockfile checks cover npm ecosystems only, cap package/advisory counts, and depend on the npm registry and OSV being reachable when the scan runs.
- Public/publishable key classification is pattern-based; verify anything ambiguous with the provider.
- Live site scans do not check database indexes; repo scans do not test how a deployed app behaves under attack.
- Firebase Security Rules checks are static heuristics over the rules files in the repo (`firestore.rules`, `storage.rules`, and `firebase.json` references). They do not run the Firebase emulator, fetch live deployed rules, or test requests against your project. NLeaks does not audit Firebase Auth configuration, App Check, Cloud Functions IAM, composite indexes, or app-specific payment logic.

---

Copyright © 2026 The Novita Group Pty Ltd. All rights reserved.
