# NLeaks benchmark — latest baseline

Generated: 2026-12-29T17:34:14.243Z

> **Synthetic baseline, not independent validation.** These small app fixtures are
> authored to exercise known NLeaks checks. Passing them shows the scanner handles
> these designed cases and stays quiet on the clean controls; it does not prove
> real-world accuracy. See [benchmarks/README.md](../README.md) for methodology and next steps.

## Summary

| Metric | Result |
|--------|--------|
| Cases | 4 (2 vulnerable, 2 clean controls) |
| Expected issues | 10 |
| Findings produced | 10 |
| Caught | 10 |
| Missed | 0 |
| Unexpected findings (false positives) | 0 |
| Recall | 100.0% |
| Precision | 100.0% |
| Clean controls with no warnings | 2 / 2 |

## Per case

| Case | Type | Expected | Found | Caught | Missed | Unexpected | Precision | Recall | Verdict |
|------|------|----------|-------|--------|--------|------------|-----------|--------|---------|
| Vulnerable Next.js notes app | vulnerable | 6 | 6 | 6 | 0 | 0 | 100.0% | 100.0% | HOLD |
| Vulnerable Express shop API | vulnerable | 4 | 4 | 4 | 0 | 0 | 100.0% | 100.0% | HOLD |
| Clean Next.js notes app | clean | 0 | 0 | 0 | 0 | 0 | 100.0% | 100.0% | CLEAR SO FAR |
| Clean Vite landing page | clean | 0 | 0 | 0 | 0 | 0 | 100.0% | 100.0% | CLEAR SO FAR |

## Details

### Vulnerable Next.js notes app

Leaked Stripe key, missing auth and RLS, missing FK index, unsigned webhook, unchecked form fetch.

**Caught:**
- [keys] A Stripe live secret key is hardcoded in your repo
- [auth] GET /api/notes does not check who is asking
- [auth] Public table “notes” has no Row Level Security in your migrations
- [database] Note.authorId has no database index
- [forms] Your webhook accepts requests from anyone
- [forms] Your form says “sent” even when the request fails

### Vulnerable Express shop API

SQL injection, MD5 password hashing, hardcoded JWT fallback, missing FK index.

**Caught:**
- [code] A SQL query is built by inserting request data directly into the string
- [code] Passwords are hashed with MD5
- [keys] Your code falls back to a hardcoded jwt secret when JWT_SECRET is missing
- [database] orders.user_id has no database index

### Clean Next.js notes app

Guarded routes with ownership checks, RLS, indexes, env-only secrets, checked form fetch.

No findings, as expected.

### Clean Vite landing page

Simple static React landing page with no backend or forms.

No findings, as expected.

