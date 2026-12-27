# NLeaks

A pre-launch security and hygiene auditor for small teams and solo builders. Point it at a **live site**, a **public GitHub repo**, or a **`.zip` upload** and get one plain-English report covering six areas—no signup, no install, and no SDK required.

## What it checks

| # | Category | Coverage | What it looks for |
|---|----------|----------|-------------------|
| 01 | **Access & auth** | Live + Repo | Open API paths, missing auth checks, ownership/IDOR gaps, Server Action and cron protection, permissive RLS/storage rules. |
| 02 | **Secrets & history** | Live + Repo | Exposed keys in code, bundles, `.git` history, editor/MCP configs, leftovers, and hardcoded secret fallbacks. |
| 03 | **Public exposure** | Live only | Security headers, public API docs, GraphQL introspection, debug paths, backups, and health endpoints. |
| 04 | **Risky code & dependencies** | Repo only | Raw SQL, dynamic code execution, SSRF, unvalidated uploads, XSS sinks, weakened build configs, and lockfile CVEs. |
| 05 | **Missing indexes** | Repo only | Foreign keys without covering indexes across Prisma, SQL migrations, and Drizzle schemas. |
| 06 | **Forms, webhooks & email** | Live + Repo | Forms that fail silently, dead targets, webhook spoofing/idempotency gaps, and SPF/DMARC/MX records. |

Every finding includes what was found, why it matters, how to fix it (with code), a plain-English severity note, blast radius, a 3-step playbook, and a tightly scoped **Fix Prompt** you can paste into Cursor, Claude Code, or OpenCode.

## Safety & limits

- **Read-only, always:** Live scans only send `GET`, `HEAD`, and `OPTIONS`. NLeaks never logs in, submits forms, or writes data.
- **SSRF-protected:** Rejects non-HTTP(S) schemes, localhost, and private/reserved IP ranges (and re-validates redirects).
- **Nothing is executed:** Uploaded code and repos are read statically in memory.
- **Secrets stay masked:** Raw secret values and live API response values are never stored or printed in reports.
- **Honest scope:** Categories that cannot run (e.g., source/DB checks on a live URL, or public exposure checks on a repo scan) are marked **skipped**, never faked as passing.

## Running locally

```bash
git clone [https://github.com/delloop-lab/nleaks.git](https://github.com/delloop-lab/nleaks.git)
cd nleaks
npm install
npm run dev
