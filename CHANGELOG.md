# Changelog

All notable changes to NLeaks are documented in this file. The project follows [Semantic Versioning](https://semver.org/) and uses dated releases.

## [0.1.0] - 2026-12-28

First public beta release of NLeaks, a self-hosted pre-launch security and hygiene auditor for live sites, GitHub repositories, and uploaded project archives.

### Highlights

- **Three scan inputs:** live URL, public GitHub repository, or `.zip` upload.
- **Six audit categories:**
  - **Access & auth** — open routes, missing session/admin checks, ownership gaps, RLS/storage policy issues, protected cron routes, and request-body trust.
  - **Secrets & history** — provider keys, database URLs, private keys, public-prefix secret names, committed `.env` files, secret fallbacks, risky artifacts, weak `.gitignore` rules, and loose Git history objects.
  - **Public exposure** — security headers, API docs, GraphQL introspection, debug paths, backup files, health endpoints, CORS, rate-limit headers, and source maps (live scans only).
  - **Risky code & dependencies** — SQL injection patterns, dynamic execution, SSRF, weak password hashing, unbounded DML, upload validation, unsafe HTML sinks, weakened build configs, open redirects, lockfile CVEs (OSV), typosquats, and unresolvable package versions.
  - **Missing indexes** — foreign keys without covering indexes in Prisma schemas, SQL migrations, and Drizzle definitions.
  - **Forms, webhooks & email** — form target matching, unchecked `fetch`/Supabase/Resend errors, empty catch blocks, leftover localhost URLs, webhook signature and idempotency checks, unique event-id constraints, and SPF/DMARC/MX records.
- **Practical reports:** plain-English findings with evidence, confidence, severity notes, blast radius, a three-step remediation playbook, code fixes, and a scoped Fix Prompt for AI coding tools.
- **Safe by default:** read-only live requests (`GET`, `HEAD`, `OPTIONS`), SSRF protection, masked secret evidence, unguessable scan IDs, redacted shareable summaries, rate limiting, upload/queue caps, and stricter archive handling.
- **History and exports:** compare scans against the previous run for the same target or renamed archive, and export reports as Markdown.
- **Honest coverage:** skipped or partial checks are shown explicitly; zero-finding repository scans report `CLEAR SO FAR` rather than claiming a complete pass.

### Self-hosted installation

Requirements: Node.js 22.5 or newer and npm.

```bash
git clone https://github.com/delloop-lab/nleaks.git
cd nleaks
npm ci
npm run build
cp .env.example .env   # optional: edit configuration
npm start              # http://localhost:3000
```

The SQLite database is created automatically at `./data/nleaks.db` (or `NLEAKS_DB_PATH`). For public deployments, terminate TLS at a reverse proxy, configure `NLEAKS_TRUST_PROXY` only for a trusted proxy, and keep `NLEAKS_ALLOW_PRIVATE=false`.

### Quality and compatibility

- Automated test suite with 191 tests covering scanners, report normalization, uploads, API flows, and security hardening.
- GitHub Actions CI builds the frontend and runs the test suite on Node.js 22 and 24.
- Lockfile dependency audit completed with no reported vulnerabilities at release time.

### Known limitations

- Static checks are heuristics and are not a replacement for a penetration test or manual code review.
- Repository scans skip live-only **Public exposure** checks; live scans skip **Risky code & dependencies** and **Missing indexes**.
- GitHub source archives do not include `.git` history, and packed Git history is not unpacked.
- Public hosted NLeaks service is not included in this release; v0.1.0 is a self-hosted release.
- Email DNS checks are skipped for IP addresses, localhost, reserved domains, and shared hosting subdomains.

### License

Released under the [PolyForm Noncommercial License 1.0.0](./LICENSE).

Required Notice: Copyright (c) 2026 The Novita Group Pty Ltd. / Lou Schillaci (https://github.com/delloop-lab/nleaks)
