# NLeaks, pre-launch security & hygiene auditor

[![CI](https://github.com/delloop-lab/nleaks/actions/workflows/ci.yml/badge.svg)](https://github.com/delloop-lab/nleaks/actions/workflows/ci.yml)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-orange.svg)](./LICENSE)

[![NLeaks, find what's leaking before launch day](docs/hero.png)](https://nleaks-waitlist.vercel.app/)

**Find what’s leaking before launch day.** NLeaks checks vibe-coded apps for open APIs, leaked keys, missing auth, unsafe generated code, and silent form failures, before real users find them.

**Read-only, and not a penetration test.** Live checks send GET, HEAD, and OPTIONS only. They never log in, submit forms, or try to exploit findings.

[**Join the hosted beta waitlist**](https://tally.so/r/Z9l96v) · [**Try self-hosted v0.1.0**](https://github.com/delloop-lab/nleaks/releases/tag/v0.1.0) · [**Visit the landing page**](https://nleaks-waitlist.vercel.app/)

NLeaks is a dead-simple pre-launch security and hygiene auditor for solo builders and small teams. Point it at a live URL, a public GitHub repo, or upload a `.zip` of your code, and it runs five security checks plus one database-hygiene check for missing indexes. Missing indexes is not a leak or security issue. Every finding is explained in plain English with evidence and a suggested fix.

> **Hosted beta coming soon.** The hosted version isn’t live yet: [join the waitlist](https://tally.so/r/Z9l96v) for early access. Prefer to run it yourself? The self-hosted **v0.1.0** release is available now.
>
> Prefer email? Want an early hosted-beta invite? Write to [lou@novitagroup.com](mailto:lou@novitagroup.com).

## Validation baseline

NLeaks publishes its benchmark harness and latest results in [`benchmarks/`](./benchmarks/README.md). The current synthetic baseline covers 2 vulnerable apps and 2 clean controls: 10 expected issues, 10 caught, 0 unexpected findings. That checks the designed cases and regression behavior, not real-world accuracy. Next step: evaluate against independent real applications with known issues and clean samples.

See [`benchmarks/results/latest.md`](./benchmarks/results/latest.md) for the full scorecard. Run it yourself with `npm run benchmark`.

| # | Category | Coverage | What it looks for |
|---|----------|----------|-------------------|
| 01 | **Access & auth** | Live URL + Repo | **Live:** open `/api/*` paths answering without login, plain HTTP, unsafe auth cookies, permissive CORS, missing rate-limit headers. **Repo:** API handlers with no session or key check, Server Actions and RSC loaders with no server-side auth, cron/job routes without `CRON_SECRET`/Bearer verification, IDOR/ownership gaps in authenticated handlers keyed by a request id, Supabase tables missing RLS, always-true RLS/storage policies, public storage buckets, Firebase Firestore/Storage rules that are always open, in test mode, sign-in-only, missing ownership checks, or allow unvalidated client writes, missing rules files referenced by `firebase.json`, routes trusting client-supplied `role`/`price`/`credits`/owner ids. |
| 02 | **Secrets & history** | Live URL + Repo | Hardcoded provider keys (Stripe, OpenAI, Anthropic, GitHub, AWS, Supabase service-role, and more), database URLs with passwords, private keys, generic high-entropy secrets, secret-like env names behind public prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, …), committed `.env` files. **Live:** secrets in returned HTML, inline/external JS and CSS bundles, exposed `.env` and `.git`, public source maps. **Repo:** hardcoded secret fallbacks like `process.env.JWT_SECRET || "dev-secret"`, leftover agent/MCP/editor configs with tokens, `.DS_Store`, local SQLite dumps, weak `.gitignore`, secrets in Git history. |
| 03 | **Public exposure** | Live URL only | Missing/weak security headers (CSP, HSTS, X-Frame-Options/`frame-ancestors`, nosniff, Referrer-Policy), public API docs / Swagger / OpenAPI specs, open GraphQL introspection (read-only GET query), debug/profiler endpoints, downloadable backup dumps and old env files, health/status endpoints leaking internals. Repo scans mark this category skipped. |
| 04 | **Risky code & dependencies** | Repo only | Raw SQL built from strings, `eval`/`new Function`/dynamic execution, SSRF from request-controlled URLs, weak password hashing, unbounded `DELETE`/`UPDATE` without `WHERE`, `TRUNCATE`, Prisma/Mongoose empty-filter deletes, upload handlers missing size/type/magic-byte validation or writing into public folders, raw HTML/XSS sinks fed by dynamic content, weakened Next.js/Vite build configs (ignored type/lint errors, wildcard image hosts, SVG allowed, public source maps), open redirects, plus lockfile CVEs from OSV, typosquat names, and unresolvable versions. Live scans mark this category skipped. |
| 05 | **Missing indexes (Hygiene)** | Repo only | Database hygiene, not a leak or security issue. Foreign keys with no covering index in Prisma schemas, SQL migrations, or Drizzle `pgTable` definitions. Live scans mark this category skipped. |
| 06 | **Forms, webhooks & email** | Live URL + Repo | Webhook handlers that skip signature verification, parse JSON before verifying, or have no idempotency/replay guard; deduping webhook handlers whose schema has no unique constraint on the provider event id (Prisma `@unique`/`@@unique`, SQL `UNIQUE`, Drizzle); client `fetch` POSTs that show "sent" without checking `response.ok`; ignored Supabase/Resend errors; empty catch blocks; `<form>` and `fetch` targets with no matching API route; leftover `localhost` URLs; live form actions probed read-only; SPF, DMARC, and MX email DNS records. |

Every finding explains **what** was found, **why** it matters, **how to fix it** (with code), the **evidence**, and a **confidence** level. Findings also carry a plain-English **severity note**, **blast radius**, **3-step remediation playbook**, and a tightly scoped **Fix Prompt** for Cursor / Claude Code / OpenCode. A Fix Prompt is a scoped starting point that needs review and tests, not an automatic or guaranteed fix. Reports are written in plain English and sorted by severity. Missing-index findings are labeled **Hygiene** in report cards, PDF export, and Markdown export.

Download the whole report as a polished plain-English **PDF handoff** for a developer or AI coding tool, or as Markdown. The PDF opens with the verdict and top priorities, then walks through every issue and fix with masked evidence, suggested code, and scoped AI prompts that need review and tests.

No signup. No install. No SDK. Scans are stored behind unguessable IDs.

See **[NLEAKS.md](./NLEAKS.md)** for the complete standalone description of every check, input, report field, safety guarantee, and limitation, and **[CHANGELOG.md](./CHANGELOG.md)** for release notes.

## Quick start

Requires **Node.js 22.5+** (CI tests Node 22 and 24; also tested on Node 26).

```bash
npm ci
npm run build
npm start
# → http://localhost:3000
```

If you want to change configuration, copy `.env.example` to `.env`. NLeaks loads `.env` automatically at startup (existing environment variables take precedence).

For development with hot reload (API on `:3000`, Vite on `:5173`):

```bash
npm run dev
```

### Self-hosted production notes

- Run `npm ci` and `npm run build` on the release checkout, then start with `npm start` under your process manager (systemd, PM2, Docker, etc.).
- Persist the SQLite database directory (default `./data/nleaks.db`, configurable with `NLEAKS_DB_PATH`).
- Terminate TLS at a reverse proxy and set `NLEAKS_TRUST_PROXY=1` only when exactly one trusted proxy sits in front; leave it unset when clients connect directly.
- Keep `NLEAKS_ALLOW_PRIVATE=false` on public deployments, and set `HOST=127.0.0.1` when the reverse proxy runs on the same host.
- Back up the SQLite database file for scan history; reports are stored behind their random scan IDs.

Other scripts:

| Script | What it does |
|--------|--------------|
| `npm run dev` | API (`node --watch server/index.js`) + Vite dev server together |
| `npm run dev:api` | API only |
| `npm run dev:web` | Vite only (proxies `/api` to `:3000`) |
| `npm run build` | Build the frontend into `dist/` |
| `npm start` | Serve the API + built frontend from one process |
| `npm test` | Run the full test suite (`node --test`) |
| `npm run stats` | Print page-view totals (by source/page) and scan counts from the SQLite database |

## Configuration

Copy `.env.example` to `.env` if you want to change the defaults. The server loads `.env` at startup and reads:

| Variable | Default | Purpose |
|----------|---------|---------|
| `PORT` | `3000` | HTTP port |
| `HOST` | `0.0.0.0` | Interface to bind |
| `NLEAKS_DB_PATH` | `./data/nleaks.db` | SQLite database file (created automatically; parent folders too) |
| `NLEAKS_CONCURRENCY` | `2` | Scans that run at once (the queue holds up to 40) |
| `NLEAKS_RATE_MAX` | `20` | Scan creations allowed per IP inside the window |
| `NLEAKS_RATE_WINDOW_MS` | `600000` | Rate-limit window in milliseconds (minimum 10 s) |
| `NLEAKS_TRUST_PROXY` | unset (`false`) | Express `trust proxy` value for `X-Forwarded-For` / `X-Forwarded-Proto`. Leave unset when directly exposed so clients cannot spoof their IP. Behind one reverse proxy, set `1` (also accepts `loopback` or an IP/subnet). |
| `NLEAKS_MAX_PENDING_UPLOAD_MB` | `220` | Maximum total size of `.zip` uploads waiting in memory in the queue; excess uploads get `503` until space opens. |
| `NLEAKS_BETA_MODE` | off | When `1`/`true`, rejects GitHub repo scans and `.zip` uploads with `403` and a plain-English message, leaving live URL scans only. Turn off on a larger server. |
| `NLEAKS_DAILY_SCAN_LIMIT` | `0` (unlimited) | Global cap on new scans across all IPs per UTC day; excess requests get `503` with a friendly message. |
| `NLEAKS_PIXEL` | on | Set to `0`/`false` to stop logging page views while still serving the 1×1 pixel image. |
| `NLEAKS_VISIT_SALT` | `nleaks-visits-v1` | Secret salt for the pixel's IP hash. Set a private value in production so stored visitor hashes cannot be reversed from IPv4 addresses. |
| `NLEAKS_STATS_TOKEN` | unset (disabled) | Secret bearer token for `/admin` and `GET /api/stats`. Set a long random value to view beta visit and scan totals in a browser; leave unset to disable the stats endpoint. |
| `NLEAKS_ALLOW_PRIVATE` | `false` | **Local development/tests only.** Allows fetching `localhost` and private IPs. Never enable on a public deployment. |

## How it works

- **Frontend:** React 19 + Vite 6 + React Router 7. Warm editorial design with Instrument Serif, DM Sans, and JetBrains Mono (bundled locally via Fontsource, no external font requests).
- **Backend:** Node ESM + Express 4. SQLite via the built-in `node:sqlite` (`DatabaseSync`), no native build step. Outbound requests use `undici` with a guarded DNS lookup.
- **Scanner modules** (`server/scanner/`):
  - `repo.js`, loads files from a `.zip` (skipping `node_modules`, build output, binaries; guarding against zip-slip) or a public GitHub archive. Keeps lockfiles and artifact metadata (`.DS_Store`, SQLite dumps). Reads `.git` loose objects (zlib-decoded), reflogs, `COMMIT_EDITMSG`, and `ORIG_HEAD`, and marks packed history as a limitation.
  - `secrets.js`, provider key formats, private keys, DB URLs, JWTs, generic secret detection, secret-like names behind public env prefixes, and committed `.env` files. **Secrets are masked in evidence before a report is ever stored.**
  - `auth.js`, static access-control analysis for Next.js middleware, per-route auth checks, Express global middleware, FastAPI/Flask dependencies, Supabase RLS, and public service-role keys; plus ownership/IDOR checks on authenticated handlers, Server Action and RSC loader auth, cron route protection, and hardcoded secret fallbacks. Middleware/global guards suppress only missing-auth findings; ownership checks still run. Static auth findings are labelled **medium confidence**.
  - `access.js`, always-true RLS and storage policies, public storage buckets, routes that trust request-body `role`/`price`/`credits`/owner fields, signed webhooks without duplicate-event protection, and cross-checks of deduping webhook handlers against Prisma/SQL/Drizzle schema unique constraints on event ids.
  - `firebase.js`, static Firebase Security Rules audit for Firestore and Storage. Reads `firestore.rules`, `storage.rules`, and custom paths referenced by `firebase.json` (including missing referenced files); expands simple helper functions, masks comments, and flags always-open rules, Firebase test-mode dates, sign-in-only rules, user-scoped paths without a `request.auth.uid` ownership check, and Firestore create/update rules with no field validation. The emulator and live deployed rules are not run.
  - `static-security.js`, raw SQL string interpolation, `eval`/`new Function`/string timers/shell concatenation, SSRF from request-controlled URLs, weak password hashing, unbounded `DELETE`/`UPDATE`/`TRUNCATE` and empty-filter Prisma/Mongoose bulk calls, upload validation gaps and public-folder writes, dangerous HTML/XSS sinks, weakened Next.js/Vite build configs, and open redirects. Findings are filed under **Risky code & dependencies** (`code`).
  - `hygiene.js`, live credentials in agent/MCP/editor configs, local SQLite dumps, OS junk files, and weak `.gitignore` coverage.
  - `history.js`, secrets in `.git` loose objects, reflogs, and commit messages.
  - `supply-chain.js`, lockfile parsing (npm, pnpm, yarn, bun), typosquat names, npm registry resolution checks, and OSV vulnerability advisories (offline/injectable for tests). Findings are filed under **Risky code & dependencies** (`code`) with `dep-` IDs; legacy `keys-` supply-chain IDs are migrated to `dep-` when reports are read.
  - `database.js`, Prisma, SQL migration, and Drizzle parsers for foreign keys without covering indexes only. These findings are database hygiene, not security issues, and are labeled Hygiene in reports.
  - `forms.js`, webhook signature/raw-body checks, `response.ok` checks on form `fetch` calls, ignored Supabase/Resend errors, empty catches, `<form>`/`fetch` targets with no matching API route, and leftover `localhost` URLs in production code.
  - `dns.js`, SPF, DMARC, and MX record checks for the email domain behind a live site (pure classifiers + injected resolvers for tests). Skipped for IPs, localhost, reserved names, and shared hosting subdomains.
  - `live.js`, live-site orchestration across six categories: auth probes, HTTPS/cookies, live secrets, exposure checks, forms, and DNS; reports risky code and database categories as **skipped** with honest reasons.
  - `live-extras.js`, public exposure checks (security headers, API docs/Swagger, GraphQL introspection, debug endpoints, backup dumps, health payloads) plus CORS/rate-limit headers (`auth`) and source maps (`keys`).
  - `compare.js`, fingerprints findings and compares a scan to the previous completed scan for the same target (`new` / `existing` / `resolved`).
  - `utils.js`, shared helpers, `findingBase`, `normalizeFinding` (severity note, blast radius, 3-step playbook, Fix Prompt with the exact pre-edit guardrail, fingerprint), and severity sorting.
  - `safe-fetch.js`, SSRF guard (public IPs only unless `NLEAKS_ALLOW_PRIVATE=true`), GET/HEAD/OPTIONS only, redirect re-validation, byte limits, timeouts, and a read-only user agent.

### What scans actually do

**Live URL scans** only send read-only `GET`, `HEAD`, and `OPTIONS` requests. They never submit forms, never log in, and never write data. NLeaks is not a penetration test and never tries to exploit findings. A form is checked by sending `OPTIONS` to its action URL (or a `GET` for GET forms) and reading the status, fields are never sent:

- Up to 16 common private-looking API paths are requested without credentials and inspected for real private data (emails, names, roles, orders, admin counters). No response values are stored in the report.
- The homepage HTML, up to 14 same-site scripts, and up to 8 same-site stylesheets are scanned for secrets (10 MB total budget). Same-site login/signup links (up to 2) are loaded for cookie and form checks.
- `/.env`, `/.env.local`, `/.env.production`, `/.env.development`, and `/.git/config` are requested to check for exposure.
- Security headers, permissive CORS, rate-limit headers, source maps, API docs (`/openapi.json`, `/swagger.json`, `/docs`, …), GraphQL introspection (read-only GET), debug/profiler paths, backup dumps, and health endpoints are probed.
- TXT records for the root domain and `_dmarc.<domain>`, plus MX records, are looked up with the system DNS resolver (SPF, DMARC, MX). Lookups are skipped for IP addresses, localhost, internal/reserved names, and shared hosting subdomains such as `*.vercel.app`. Lookup failures are reported as check notes, never as findings.
- Public exposure is its own category (`exposure`) on live scans. Risky code/dependencies (`code`) and missing indexes (`database`) can't be seen from outside, so those categories are reported as **skipped** with an explanation rather than pretending they ran.

**Repository scans** (GitHub or `.zip`) are fully static: files are read in memory and nothing is executed. `node_modules`, build output, binaries, and test fixtures are skipped for most checks. Lockfiles are read for supply-chain checks. Firebase rules files (`firestore.rules`, `storage.rules`, or custom paths referenced by `firebase.json`) are read statically; the Firebase emulator and live deployed rules are not run. A `.zip` that includes `.git` gets loose-object and reflog history scanning; packed history is reported as a limitation. GitHub archives do not include `.git`. Repo scans mark **Public exposure** (`exposure`) skipped, because headers, API docs, GraphQL, debug paths, backups, and health endpoints need a live URL.

For `.zip` uploads, NLeaks derives a minimal project fingerprint (from `package.json` `name`, then another manifest name, then project structure, then the sanitized filename) so a renamed archive still compares against its previous scan. When the archive name changes, the report warns that it matched by project fingerprint. Legacy scans without a fingerprint still fall back to filename matching.

### Comparison with a previous scan

When a scan runs, NLeaks looks up the latest completed scan with the same target and kind (excluding itself), or for `.zip` uploads the latest scan with the same project fingerprint first and then the same filename. Findings are fingerprinted by category, title, and evidence file path, so line-number shifts still match. The report gets a `comparison` summary (`newCount`, `existingCount`, `resolvedCount`, `resolved`, previous scan id/date, and `archiveRenamed` when a renamed zip matched by fingerprint) and per-finding `comparison: "new" | "existing"`. If there is no earlier completed scan, comparison is omitted.

### Privacy and data handling

- Raw secret values are **never** written to findings or the database. Evidence snippets keep only a short prefix/suffix (e.g. `sk_liv••••••••••cdef`) or key names. Editor/MCP config and backup evidence masks values.
- Live-site findings never include actual values returned by your API.
- Reports are only reachable at `/api/scans/:id` with a 96-bit random ID (`/^[A-Za-z0-9_-]{8,40}$/`).
- Deliberately skipped or inaccessible checks are reported as **skipped** with a reason, and zero-finding scans that skipped checks are marked **CLEAR SO FAR** (never SHIP IT).
- The **Copy redacted summary** action and `/api/scans/:id/summary` share only the verdict, severity counts, and coverage (`X/6`), never the target URL, repo name, file paths, findings, or report ID.
- **First-party visit pixel:** the app and the static waitlist page load a 1×1 GIF from `/api/pixel.gif`. It records the source (`app` or `waitlist`), a short page label (`home`, `scan`, `demo`, `waitlist`, or `other`), a timestamp, and an HMAC hash of the request IP. No raw IP addresses, cookies, or scan IDs are stored. View totals with `npm run stats`; disable recording with `NLEAKS_PIXEL=0`.
- **Browser stats admin:** when `NLEAKS_STATS_TOKEN` is set, open `/admin` and enter the token to see aggregate page views, approximate unique visitors by source/page, and scan counts by status. The token is stored only in that browser tab's session and sent as a Bearer token to `GET /api/stats`; token-in-query URLs are rejected. Aggregate only, no targets, IPs, or report data.

## API

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | `{ ok: true, name: "nleaks", active, queued }` |
| `POST` | `/api/scans` | JSON `{ "target": "<url or github repo>" }` → `202 { id, status: "queued" }` |
| `POST` | `/api/scans/upload` | `multipart/form-data` with a single `file` field containing a `.zip` (≤ 55 MB) → `202 { id, status: "queued" }` |
| `GET` | `/api/scans/:id` | Scan status/progress while running; once complete includes `report`. Use `demo` for the sample report. |
| `GET` | `/api/scans/:id/export.md` | Download the report as Markdown (attachment) |
| `GET` | `/api/scans/:id/export.pdf` | Download a polished plain-English PDF handoff for a developer or AI coder (attachment) |
| `GET` | `/api/scans/:id/summary` | Redacted shareable summary (verdict, counts, coverage only, no target, paths, findings, or report ID) |
| `GET` | `*` (non-API) | Serves the built SPA (`index.html`); missing files/assets return real 404s |

Errors are JSON `{ "error": "plain-English message" }` with the appropriate status (`400` bad input, `404` missing, `429` rate limited with `Retry-After`, `503` queue full). The frontend polls `GET /api/scans/:id` every ~650 ms.

### Report shape

```jsonc
{
  "version": 2,
  "id": "…",
  "kind": "site" | "repo",
  "target": "…",
  "source": "url" | "github" | "zip",
  "createdAt": "ISO date",
  "durationMs": 1234,
  "meta": { /* site title/URL, or repo name/file count + zip projectKey/projectKeySource */ },
  "verdict": {
    "status": "ready" | "almost" | "not-ready" | "partial",
    "stamp": "SHIP IT" | "ALMOST" | "HOLD" | "CLEAR SO FAR",
    "headline": "…", "subline": "…",
    "coverage": { "ran": 5, "total": 6, "complete": false, "skipped": ["Public exposure"], "partial": [] }
  },
  "counts": { "critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0 },
  "categories": [{
    "id": "auth" | "keys" | "exposure" | "code" | "database" | "forms",
    "number": "01" | "02" | "03" | "04" | "05" | "06",
    "name": "Access & auth" | "Secrets & history" | "Public exposure" | "Risky code & dependencies" | "Missing indexes" | "Forms, webhooks & email",
    "status": "pass" | "warn" | "fail" | "skipped",
    "partial": false,           // true when only part of this category ran
    "summary": "…",
    "findings": [/* finding fields below, plus optional comparison */],
    "checks": ["what NLeaks actually looked at"],
    "counts": { /* per-category severity counts */ },
    "skippedReason": "…",       // only when skipped
    "stats": { /* parser and check counters */ }
  }],
  "findings": [/* all findings, sorted by severity, with categoryName/categoryNumber */],
  "comparison": {               // optional, when a previous completed scan exists
    "available": true,
    "previousScanId": "…",
    "previousCreatedAt": "ISO date",
    "newCount": 0,
    "existingCount": 0,
    "resolvedCount": 0,
    "resolved": [{ "fingerprint": "…", "id": "…", "category": "…", "severity": "…", "title": "…" }]
  }
}
```

Each finding keeps the original fields plus the new ones:

```jsonc
{
  "id": "…", "category": "auth", "severity": "high", "title": "…",
  "what": "…", "why": "…", "fix": "…",
  "fixCode": "…", "fixLanguage": "ts",
  "evidence": { "file": "…", "line": 12, "snippet": "…" },
  "confidence": "high",
  "severityNote": "High, a serious breach or outage is likely if this ships. Fix it before launch.",
  "blastRadius": "…",
  "playbook": ["step 1", "step 2", "step 3"],
  "fixPrompt": "Fix only this NLeaks finding. …",
  "fingerprint": "0a1b2c3d4e5f6a7b",
  "comparison": "new"        // optional: "new" | "existing"
}
```

`normalizeFinding` fills extended fields for hand-written/legacy findings; `normalizeReport` upgrades stored reports on read (`GET /api/scans/:id`, `/export.md`, and `/export.pdf`) to `version: 2` and the six-category model. Legacy raw-SQL findings stored under `database` and old static-security IDs move into `code`; old live header/API-docs/GraphQL/debug/backup/health findings move into `exposure`; missing categories become honestly **skipped**; unknown extra categories and custom fields are preserved.

Verdicts: any `critical` or `high` finding → **HOLD** (`not-ready`); only `medium`/`low` findings → **ALMOST** (`almost`); no findings and all six categories fully checked → **SHIP IT** (`ready`); no findings but any category was skipped or only partly checked → **CLEAR SO FAR** (`partial`, with `verdict.coverage`; skipped/partial categories are highlighted in the UI, PDF handoff, and Markdown). `fixPrompt` always ends with: `Before editing, confirm you will not modify unrelated routes, auth middleware, database migrations, or existing tests.`

## Tests

Build the frontend once first (the API tests serve the built SPA), then run the suite:

```bash
npm run build
npm test
```

The suite uses Node's built-in test runner and covers:

- secret masking, placeholder filtering, provider/generic detection, public-prefix secret names, committed `.env` files, and `.gitignore` coverage (no raw secret ever appears in output),
- Prisma (single- and multi-line models, compound keys, MySQL skip), SQL migrations, RLS, and Drizzle index checks,
- auth heuristics across Next.js App/Pages routes, middleware matchers, Express (with and without global auth), FastAPI, Supabase RLS, and service-role exposure,
- always-true RLS/storage policies, public buckets, request-body trust, and webhook idempotency,
- Firebase Firestore and Storage rules: open rules, test-mode dates, sign-in-only checks, ownership gaps, unvalidated client writes, helper expansion, comment masking, `firebase.json` custom paths, and missing referenced rules files,
- raw SQL interpolation, dynamic execution, SSRF, and weak password hashing,
- editor/MCP config secrets, SQLite dumps, OS junk, weak `.gitignore`, repo/ZIP/directory loaders, Git loose-object decoding, and packed-history markers,
- Git history secret scanning, lockfile parsers (npm/yarn/pnpm/bun), typosquats, registry 404s, OSV advisories, and offline mode,
- comparison (`new` / `existing` / `resolved`), extended finding fields, legacy report normalization, demo report fields, and Markdown + PDF handoff export,
- webhook signature/raw-body checks, unchecked form fetches, form/fetch targets with no matching route, API route matching across frameworks, and leftover localhost URLs,
- SSRF blocking, read-only method guard, security headers, CORS, rate-limit headers, API docs, GraphQL introspection, debug endpoints, backups, health payloads, source maps, and live-site scans against local fixture servers (leaky and clean),
- SPF/DMARC/MX classifiers and findings with synthetic resolvers,
- target classification, zip/repo loading, verdict rules, and the demo report,
- verdict coverage (`CLEAR SO FAR` vs `SHIP IT`), cookie flag findings (`HttpOnly`, `Secure`, missing/SameSite=None), `dep-` supply-chain IDs with legacy `keys-` migration, the fixPrompt guardrail, zip project fingerprints and renamed-archive comparisons, redacted summaries, and hardening regressions (forged zip entry sizes, ZIP traversal),
- the HTTP API end to end: validation, zip upload → report → Markdown/PDF/summary export, renamed-zip comparison, live URL scans, error states, rate limiting, SPA serving, and asset 404s.

## Project layout

```
server/
  index.js          Express API, queue, rate limiter, static/SPA serving
  db.js             SQLite scan store (includes previous-scan lookup)
  target.js         Input classification/sanitising
  markdown.js       Markdown report export and redacted summary
  pdf.js            Polished plain-English PDF handoff export
  demo.js           Sample report (/demo)
  scanner/          access, auth, code-utils, compare, database, dns, firebase,
                    forms, history, hygiene, live, live-extras, repo, safe-fetch,
                    secrets, static-security, supply-chain, utils, index
src/
  pages/            Landing, ScanPage (progress → report), NotFound
  components/       Scanner, ReportView, FindingCard, CodePanel, SpecimenCard, …
  styles/           base, landing, report, scan CSS
  lib/              API client, formatting helpers, inline markdown
scripts/
  stats.js          Print visit and scan totals from SQLite (npm run stats)
tests/              node:test suites
public/             Logos (favico.png, logo.png, long_logo.png)
NLEAKS.md           Complete standalone guide to what NLeaks does
```

## Honest limits

Static checks are heuristics. A finding means "we did not see this guarded in the code we read", confirm it before changing anything. Live probes only cover the paths and pages listed in [NLEAKS.md](./NLEAKS.md); a clean live scan is not a guarantee. Git-history checks only read loose objects and reflogs included in an uploaded `.zip`; packed history is reported, not unpacked. Lockfile CVEs come from OSV and only cover npm-ecosystem lockfiles. Firebase Security Rules are audited statically from the rules files in the repo, NLeaks does not run the Firebase emulator, fetch live deployed rules, check composite indexes, or audit Firebase Auth, App Check, Cloud Functions IAM, or app-specific payment logic. Complex or custom rule helpers may need a manual read. Missing indexes is database hygiene, not a leak or security issue. NLeaks is not a penetration test or a replacement for code review.

## License

NLeaks is released under the [PolyForm Noncommercial License 1.0.0](./LICENSE).

You are welcome to download, install, use, modify and share NLeaks for personal, educational, research and other noncommercial purposes.

Commercial use, including offering NLeaks as a paid hosted service, incorporating it into commercial products or redistributing it for commercial gain, requires separate written permission.

Interested in commercial licensing, partnerships or enterprise deployment? Contact The Novita Group at [lou@novitagroup.com](mailto:lou@novitagroup.com) to discuss arrangements.

Copyright © 2026 The Novita Group Pty Ltd. All rights reserved.

Required Notice: Copyright (c) 2026 The Novita Group Pty Ltd. / Lou Schillaci (https://github.com/delloop-lab/nleaks)

## Contact

Questions, feedback, or general enquiries: [lou@novitagroup.com](mailto:lou@novitagroup.com)
