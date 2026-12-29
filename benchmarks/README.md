# NLeaks validation benchmark

This folder measures how well NLeaks finds issues and how often it raises false positives. It exists because passing unit tests only proves the scanner behaves as tested — not that it catches real-world problems cleanly.

## Current baseline

Latest run: see [`results/latest.md`](./results/latest.md) (machine-readable: [`results/latest.json`](./results/latest.json)).

| Metric | Baseline |
|--------|----------|
| Cases | 4 (2 synthetic vulnerable apps, 2 clean controls) |
| Expected issues | 10 |
| Caught | 10 |
| Missed | 0 |
| Unexpected findings (false positives) | 0 |
| Recall | 100.0% |
| Precision | 100.0% |
| Clean controls with no warnings | 2 / 2 |

**Honest read:** this is a deterministic **synthetic baseline**, not independent validation. The fixtures were written alongside NLeaks to exercise known checks, so a high score here means the scanner handles those designed cases and stays quiet on these clean controls. It does **not** establish real-world accuracy. The next milestone is running against independent real applications with known issues and independently reviewed clean apps.

## Run it

```bash
npm run benchmark
```

The runner builds each case into an in-memory `.zip`, runs the normal repository audit (`runAudit`), matches findings against the case's expected issues, and writes:

- `benchmarks/results/latest.md` — readable scorecard
- `benchmarks/results/latest.json` — structured results

It exits non-zero when any expected issue is missed or any unexpected finding is produced.

## Method

- **Expected issue:** a finding with the stated category whose title matches the case's pattern.
- **Caught:** expected issue matched to a finding. Matching is one-to-one, so one finding cannot satisfy two expectations.
- **Missed:** expected issue with no matching finding. Lowers recall.
- **Unexpected finding:** any finding not matched to an expected issue. Counted as a false positive for this benchmark and lowers precision.
- **Clean controls:** cases with zero expected issues. Any finding is unexpected.
- **Scope:** repository (`.zip`) scans only. Public-exposure checks need a live URL and stay skipped in these cases, matching normal repo-scan behavior.

## Limitations

- All current cases are small synthetic apps; there are no real external repositories yet.
- Labels are author-defined from the intentionally planted issues.
- Only repository audit cases are covered; live-site scans and real-world framework variety need separate cases.
- A clean synthetic fixture cannot prove the scanner avoids false positives across messy real codebases.

## Adding cases

Edit [`fixtures/cases.mjs`](./fixtures/cases.mjs) and add an entry:

```js
{
  id: 'my-case-id',
  label: 'Readable case name',
  description: 'What is planted or why it is clean.',
  files: {
    'package.json': '...',
    // ...file path -> file text
  },
  expected: [
    { category: 'auth', match: /expected finding title pattern/i },
  ],
}
```

Use `expected: []` for a clean control. Keep fixture strings synthetic (no real credentials), and avoid lockfiles unless you intend the supply-chain check to run.

## Next steps for real validation

1. Add 20–30 real applications: a mix of intentionally vulnerable training apps, independently reviewed clean apps, and real AI-built apps shared with permission.
2. Keep synthetic and external results separate so the scorecard does not overstate real-world performance.
3. Track precision, recall, and missed categories per case, and turn every confirmed miss or false positive into a regression case.
4. Add live-site cases once a controlled fixture site is available.
5. Publish the scorecard and methodology alongside the hosted beta.

---

Copyright © 2026 The Novita Group Pty Ltd. All rights reserved.
