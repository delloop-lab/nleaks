import test from 'node:test';
import assert from 'node:assert/strict';
import AdmZip from 'adm-zip';
import { InputError, classifyTarget, cleanUploadName, looksLikeZip } from '../server/target.js';
import { createRepo, loadRepoFromZip, parseGitHubTarget } from '../server/scanner/repo.js';
import { buildReport, runAudit } from '../server/scanner/index.js';
import { reportToMarkdown } from '../server/markdown.js';
import { buildDemoReport } from '../server/demo.js';
import { STRIPE_MIDDLE, STRIPE_RAW, buildLeakyZip, buildZip, leakyRepoFiles } from './fixtures.js';

// ---------------------------------------------------------------------------
// Target classification
// ---------------------------------------------------------------------------

test('classifyTarget normalises live URLs and GitHub repos', () => {
  assert.deepEqual(classifyTarget('example.com'), { kind: 'site', target: 'https://example.com/', source: 'url' });
  assert.deepEqual(classifyTarget('  https://Example.com/pricing?plan=pro#faq  '), {
    kind: 'site',
    target: 'https://example.com/pricing?plan=pro',
    source: 'url',
  });
  assert.deepEqual(classifyTarget('http://localhost:3000'), { kind: 'site', target: 'http://localhost:3000/', source: 'url' });
  assert.deepEqual(classifyTarget('https://github.com/octocat/Hello-World'), {
    kind: 'repo',
    target: 'https://github.com/octocat/Hello-World',
    source: 'github',
  });
  assert.deepEqual(classifyTarget('github.com/octocat/Hello-World/tree/master'), {
    kind: 'repo',
    target: 'https://github.com/octocat/Hello-World/tree/master',
    source: 'github',
  });
  assert.deepEqual(classifyTarget('https://github.com/octocat/Hello-World.git'), {
    kind: 'repo',
    target: 'https://github.com/octocat/Hello-World',
    source: 'github',
  });
});

test('classifyTarget rejects bad input with plain-English 400 errors', () => {
  const cases = [
    ['', /Paste your live URL/i],
    ['   ', /Paste your live URL/i],
    ['ftp://example.com/file', /Only http and https/i],
    ['https://user:secret@example.com/', /username or password/i],
    ['intranet', /full domain name/i],
    ['https://github.com/octocat', /owner and a repository/i],
    ['https://github.com/octocat/Hello-World/issues/12', /main page of a GitHub repository/i],
    ['https://raw.githubusercontent.com/octocat/Hello-World/master/README', /main GitHub repository link/i],
    ['https://github.com/octocat/Hello-World/blob/master/README.md', /main GitHub repository link/i],
  ];
  for (const [input, pattern] of cases) {
    assert.throws(
      () => classifyTarget(input),
      (error) => error instanceof InputError && error.status === 400 && pattern.test(error.message),
      `expected ${JSON.stringify(input)} to be rejected`,
    );
  }
});

test('parseGitHubTarget extracts owner, repo, and optional tree ref', () => {
  assert.deepEqual(parseGitHubTarget('https://github.com/acme/notes-app'), { owner: 'acme', repo: 'notes-app', ref: '' });
  assert.deepEqual(parseGitHubTarget('github.com/acme/notes-app/tree/feature/login'), {
    owner: 'acme',
    repo: 'notes-app',
    ref: 'feature/login',
  });
  assert.equal(parseGitHubTarget('https://gitlab.com/acme/notes-app'), null);
  assert.ok(parseGitHubTarget('https://github.com/acme').error);
});

test('cleanUploadName and looksLikeZip sanitise upload metadata', () => {
  assert.equal(cleanUploadName('notes-app.zip'), 'notes-app.zip');
  assert.equal(cleanUploadName('C:\\Users\\me\\notes-app.zip'), 'notes-app.zip');
  assert.equal(cleanUploadName('../../etc/passwd.zip'), 'passwd.zip');
  assert.equal(cleanUploadName('<script>alert(1)</script>.zip'), 'script.zip');
  assert.equal(/[<>:"|?*]/.test(cleanUploadName('<img src=x onerror=alert(1)>.zip')), false);
  assert.equal(cleanUploadName(''), 'uploaded-repo.zip');
  assert.ok(cleanUploadName(`${'a'.repeat(300)}.zip`).length <= 140);

  assert.equal(looksLikeZip(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00])), true);
  assert.equal(looksLikeZip(Buffer.from([0x50, 0x4b, 0x05, 0x06, 0x00, 0x00])), true);
  assert.equal(looksLikeZip(Buffer.from('PK is not enough')), false);
  assert.equal(looksLikeZip(Buffer.from('<html>not a zip</html>')), false);
  assert.equal(looksLikeZip(Buffer.from('PK')), false);
  assert.equal(looksLikeZip(null), false);
});

// ---------------------------------------------------------------------------
// Repo loading
// ---------------------------------------------------------------------------

test('createRepo skips ignored folders, binaries, and empty files but keeps lockfiles and local artifacts', () => {
  const repo = createRepo([
    { path: 'src/app.ts', text: 'export const app = true;\n' },
    { path: 'node_modules/pkg/index.js', text: 'module.exports = 1;\n' },
    { path: 'dist/bundle.js', text: 'console.log("built");\n' },
    { path: '.git/config', text: '[core]\n' },
    { path: 'package-lock.json', text: '{"lockfileVersion":3}\n' },
    { path: 'public/logo.png', buffer: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]) },
    { path: 'empty.ts', text: '' },
    { path: '.env', text: 'APP_NAME=notes\n' },
    { path: 'tests/app.test.ts', text: 'import { app } from "../src/app";\n' },
  ]);

  assert.deepEqual(repo.files.map((file) => file.path).sort(), ['.env', 'package-lock.json', 'src/app.ts', 'tests/app.test.ts']);
  const byPath = Object.fromEntries(repo.files.map((file) => [file.path, file]));
  assert.equal(byPath['src/app.ts'].kind, 'code');
  assert.equal(byPath['.env'].kind, 'env');
  assert.equal(byPath['tests/app.test.ts'].isTest, true);
  assert.equal(byPath['src/app.ts'].isTest, false);
  assert.equal(repo.meta.fileCount, 4);
  assert.ok(repo.meta.totalBytes > 0);
});

test('loadRepoFromZip strips a single top-level folder and keeps source files', async () => {
  const zipBuffer = buildLeakyZip();
  const repo = await loadRepoFromZip(zipBuffer);
  const paths = repo.files.map((file) => file.path).sort();
  assert.deepEqual(paths, Object.keys(leakyRepoFiles()).sort());
  assert.equal(paths.some((path) => path.startsWith('notes-app/')), false);
  const schema = repo.files.find((file) => file.path === 'prisma/schema.prisma');
  assert.equal(schema.kind, 'prisma');
  assert.match(schema.text, /model Note \{/);
});

test('loadRepoFromZip ignores node_modules and rejects non-zip data', async () => {
  const zip = new AdmZip();
  zip.addFile('my-app/src/index.ts', Buffer.from('export const x = 1;\n', 'utf8'));
  zip.addFile('my-app/node_modules/left-pad/index.js', Buffer.from('module.exports = function () {};\n', 'utf8'));
  zip.addFile('my-app/dist/out.js', Buffer.from('console.log("built");\n', 'utf8'));
  const repo = await loadRepoFromZip(zip.toBuffer());
  assert.deepEqual(repo.files.map((file) => file.path), ['src/index.ts']);

  await assert.rejects(
    () => loadRepoFromZip(Buffer.from('this is definitely not a zip archive')),
    (error) => error.code === 'ENLEAKS_BAD_ZIP',
  );
  // Valid zip magic, but no entries at all.
  const empty = buildZip({});
  await assert.rejects(
    () => loadRepoFromZip(empty),
    (error) => error.code === 'ENLEAKS_EMPTY_ZIP' || error.code === 'ENLEAKS_BAD_ZIP',
  );
});

// ---------------------------------------------------------------------------
// Full repo audit
// ---------------------------------------------------------------------------

test('runAudit on the leaky zip finds one issue per category (6 total)', async () => {
  const updates = [];
  const createdAt = new Date().toISOString();
  const report = await runAudit({
    id: 'testzip123456',
    target: 'notes-app.zip',
    kind: 'repo',
    zipBuffer: buildLeakyZip(),
    createdAt,
    update: (stage, detail, percent) => updates.push({ stage, detail, percent }),
  });

  assert.equal(report.id, 'testzip123456');
  assert.equal(report.kind, 'repo');
  assert.equal(report.source, 'zip');
  assert.equal(report.target, 'notes-app.zip');
  assert.equal(report.meta.fileCount, Object.keys(leakyRepoFiles()).length);
  assert.equal(report.meta.repoName, 'notes-app.zip');
  assert.equal(report.verdict.status, 'not-ready');
  assert.equal(report.verdict.stamp, 'HOLD');
  assert.deepEqual(report.counts, { critical: 2, high: 4, medium: 0, low: 0, total: 6 });
  assert.equal(report.findings.length, 6);
  assert.equal(new Set(report.findings.map((finding) => finding.id)).size, 6, 'finding ids are unique');
  assert.ok(updates.length >= 3, 'progress updates were emitted');
  assert.ok(updates.some((entry) => entry.stage === 'auth'));
  assert.ok(updates.some((entry) => entry.stage === 'report'));

  const byCategory = Object.fromEntries(report.categories.map((category) => [category.id, category]));
  assert.deepEqual(report.categories.map((category) => category.id), ['auth', 'keys', 'exposure', 'code', 'database', 'forms']);

  // 01 auth
  assert.equal(byCategory.auth.status, 'fail');
  assert.equal(byCategory.auth.findings.length, 2);
  const routeFinding = byCategory.auth.findings.find((finding) => finding.title === 'GET /api/notes does not check who is asking');
  assert.ok(routeFinding);
  assert.equal(routeFinding.confidence, 'medium');
  assert.equal(routeFinding.evidence.file, 'app/api/notes/route.ts');
  const rlsFinding = byCategory.auth.findings.find((finding) => /Row Level Security/.test(finding.title));
  assert.ok(rlsFinding);
  assert.equal(rlsFinding.evidence.file, 'supabase/migrations/001_init.sql');
  assert.ok(byCategory.auth.checks.length >= 3);
  assert.match(byCategory.auth.checks.join(' '), /Static auth checks are heuristics/);

  // 02 keys
  assert.equal(byCategory.keys.status, 'fail');
  assert.equal(byCategory.keys.findings.length, 1);
  assert.equal(byCategory.keys.findings[0].severity, 'critical');
  assert.match(byCategory.keys.findings[0].evidence.snippet, /sk_liv••••••••••cdef/);

  // 03 exposure is skipped honestly on repo scans.
  assert.equal(byCategory.exposure.status, 'skipped');
  assert.equal(byCategory.exposure.findings.length, 0);
  assert.match(byCategory.exposure.skippedReason, /need a live URL/);

  // 04 code passes on this fixture.
  assert.equal(byCategory.code.status, 'pass');
  assert.equal(byCategory.code.findings.length, 0);

  // 05 database
  assert.equal(byCategory.database.status, 'fail');
  assert.equal(byCategory.database.findings.length, 1);
  assert.equal(byCategory.database.findings[0].title, 'Note.authorId has no database index');
  assert.match(byCategory.database.checks.join(' '), /Read 2 tables from your Prisma schema/);

  // 06 forms
  assert.equal(byCategory.forms.status, 'fail');
  assert.equal(byCategory.forms.findings.length, 2);
  assert.ok(byCategory.forms.findings.some((finding) => /says “sent” even when the request fails/.test(finding.title)));
  assert.ok(byCategory.forms.findings.some((finding) => finding.title === 'Your webhook accepts requests from anyone'));

  // Every finding carries the fields the report UI and Markdown export expect.
  for (const finding of report.findings) {
    for (const field of ['id', 'category', 'categoryName', 'categoryNumber', 'severity', 'title', 'what', 'why', 'fix', 'fixCode', 'fixLanguage', 'evidence', 'confidence']) {
      assert.ok(finding[field], `${finding.title} is missing ${field}`);
    }
  }

  // Raw secret values never leave the scanner.
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(STRIPE_RAW), false);
  assert.equal(serialized.includes(STRIPE_MIDDLE), false);
});

// ---------------------------------------------------------------------------
// Verdicts
// ---------------------------------------------------------------------------

const EMPTY_DB_STATS = { sources: [], tables: 0, foreignKeys: 0, covered: 0 };

function emptyRaw() {
  return {
    auth: { findings: [], checks: [], stats: { routesChecked: 3, routesFlagged: 0, filesChecked: 2, supabase: false, rlsTablesChecked: 0, notes: [] } },
    keys: { findings: [], checks: ['Scanned 2 files.'], stats: { filesScanned: 2 } },
    exposure: { findings: [], checks: ['Checked 4 baseline security headers.'], stats: { headersChecked: 4, apiDocsFound: 0, debugFound: 0, backupsFound: 0 } },
    code: { findings: [], checks: ['Checked raw SQL and lockfiles.'], stats: { filesChecked: 2, sources: ['source files'], supplyChain: { packages: 0 } } },
    database: { findings: [], checks: [], stats: { ...EMPTY_DB_STATS, sources: ['Prisma schema'], tables: 2 } },
    forms: { findings: [], checks: ['Checked forms.'], stats: { filesChecked: 2, forms: 0, webhooks: 0 } },
  };
}

function finding(severity, category = 'auth') {
  return {
    id: `test-${severity}`,
    category,
    severity,
    title: `A ${severity} test finding`,
    what: 'What was found.',
    why: 'Why it matters.',
    fix: 'How to fix it.',
    evidence: { file: 'src/example.ts', line: 1, snippet: 'export const example = true;' },
    confidence: 'high',
  };
}

test('verdict: no findings is SHIP IT and every category passes', () => {
  const report = buildReport({
    id: 'clean1234567',
    kind: 'repo',
    target: 'acme/clean-app',
    source: 'github',
    meta: { repoName: 'acme/clean-app' },
    raw: emptyRaw(),
    durationMs: 120,
    createdAt: new Date().toISOString(),
  });
  assert.equal(report.verdict.status, 'ready');
  assert.equal(report.verdict.stamp, 'SHIP IT');
  assert.equal(report.verdict.headline, 'You’re clear to launch.');
  assert.deepEqual(report.counts, { critical: 0, high: 0, medium: 0, low: 0, total: 0 });
  assert.ok(report.categories.every((category) => category.status === 'pass' && category.findings.length === 0));
  for (const category of report.categories) {
    assert.ok(category.summary.length > 10, `${category.id} needs a summary`);
  }
});

test('verdict: one medium finding is ALMOST; a high or critical finding is HOLD', () => {
  const mediumRaw = emptyRaw();
  mediumRaw.keys.findings.push(finding('medium', 'keys'));
  const almost = buildReport({
    id: 'almost123456',
    kind: 'repo',
    target: 'acme/almost-app',
    source: 'github',
    meta: {},
    raw: mediumRaw,
    durationMs: 50,
    createdAt: new Date().toISOString(),
  });
  assert.equal(almost.verdict.status, 'almost');
  assert.equal(almost.verdict.stamp, 'ALMOST');
  assert.equal(almost.verdict.headline, 'Almost ready — a few loose ends.');
  assert.equal(almost.categories.find((category) => category.id === 'keys').status, 'warn');
  assert.deepEqual(almost.counts, { critical: 0, high: 0, medium: 1, low: 0, total: 1 });

  for (const severity of ['high', 'critical']) {
    const raw = emptyRaw();
    raw.forms.findings.push(finding(severity, 'forms'));
    const hold = buildReport({
      id: 'hold12345678',
      kind: 'repo',
      target: 'acme/hold-app',
      source: 'github',
      meta: {},
      raw,
      durationMs: 50,
      createdAt: new Date().toISOString(),
    });
    assert.equal(hold.verdict.status, 'not-ready');
    assert.equal(hold.verdict.stamp, 'HOLD');
    assert.equal(hold.categories.find((category) => category.id === 'forms').status, 'fail');
    assert.match(hold.verdict.subline, severity === 'critical' ? /including 1 critical problem/ : /1 high-priority problem/);
  }
});

test('verdict: skipped categories prevent a SHIP IT and are surfaced honestly', () => {
  const raw = emptyRaw();
  raw.database = { findings: [], checks: [], skipped: true, skipReason: 'No schema files were found in this repo.', stats: EMPTY_DB_STATS };
  const report = buildReport({
    id: 'skip12345678',
    kind: 'repo',
    target: 'acme/static-site',
    source: 'github',
    meta: {},
    raw,
    durationMs: 50,
    createdAt: new Date().toISOString(),
  });
  assert.equal(report.verdict.status, 'partial');
  assert.equal(report.verdict.stamp, 'CLEAR SO FAR');
  assert.equal(report.verdict.coverage.ran, 5);
  assert.equal(report.verdict.coverage.total, 6);
  assert.deepEqual(report.verdict.coverage.skipped, ['Missing indexes']);
  assert.match(report.verdict.subline, /No findings in the 5 of 6 categories that ran/);
  assert.match(report.verdict.subline, /Missing indexes was skipped/);
  assert.match(report.verdict.subline, /not a full clear/i);
  const database = report.categories.find((category) => category.id === 'database');
  assert.equal(database.status, 'skipped');
  assert.equal(database.skippedReason, 'No schema files were found in this repo.');
  assert.deepEqual(database.findings, []);
});

test('verdict: a partially checked category also prevents SHIP IT', () => {
  const raw = emptyRaw();
  raw.code = { ...raw.code, partial: true, checks: ['Checked source, lockfile scan skipped.'] };
  const report = buildReport({
    id: 'part12345678',
    kind: 'repo',
    target: 'acme/partial-app',
    source: 'github',
    meta: {},
    raw,
    durationMs: 50,
    createdAt: new Date().toISOString(),
  });
  assert.equal(report.verdict.status, 'partial');
  assert.equal(report.verdict.stamp, 'CLEAR SO FAR');
  assert.equal(report.verdict.coverage.ran, 5);
  assert.deepEqual(report.verdict.coverage.partial, ['Risky code & dependencies']);
  assert.equal(report.categories.find((category) => category.id === 'code').partial, true);
  assert.match(report.verdict.subline, /only partially checked/);
});

test('verdict: missing categories in a raw report count as skipped instead of silently passing', () => {
  const raw = emptyRaw();
  delete raw.exposure;
  delete raw.code;
  const report = buildReport({
    id: 'miss12345678',
    kind: 'repo',
    target: 'acme/sparse-app',
    source: 'github',
    meta: {},
    raw,
    durationMs: 50,
    createdAt: new Date().toISOString(),
  });
  assert.equal(report.verdict.status, 'partial');
  assert.equal(report.verdict.coverage.ran, 4);
  assert.deepEqual(report.verdict.coverage.skipped, ['Public exposure', 'Risky code & dependencies']);
  assert.equal(report.categories.find((category) => category.id === 'exposure').status, 'skipped');
});

// ---------------------------------------------------------------------------
// Markdown export
// ---------------------------------------------------------------------------

test('reportToMarkdown renders the full report with masked evidence and a report link', async () => {
  const report = await runAudit({
    id: 'mdtest123456',
    target: 'notes-app.zip',
    kind: 'repo',
    zipBuffer: buildLeakyZip(),
    createdAt: '2026-12-23T10:00:00.000Z',
    update: () => {},
  });
  report.durationMs = 39;
  const markdown = reportToMarkdown(report, { origin: 'https://nleaks.example/' });

  assert.ok(markdown.startsWith('# NLeaks pre-launch audit\n'));
  assert.match(markdown, /\*\*Target:\*\* `notes-app\.zip`/);
  assert.match(markdown, /\*\*Scan type:\*\* Repository \(uploaded \.zip\)/);
  assert.match(markdown, /\*\*Took:\*\* 39 ms/);
  assert.match(markdown, /\*\*Report link:\*\* https:\/\/nleaks\.example\/scan\/mdtest123456/);
  assert.match(markdown, /## Verdict: HOLD — Don’t launch yet\./);
  assert.match(markdown, /\*\*6 findings:\*\* 2 critical · 4 high/);
  assert.match(markdown, /## What NLeaks checked/);
  assert.match(markdown, /### 01 · Access & auth — ISSUES/);
  assert.match(markdown, /### 02 · Secrets & history — ISSUES/);
  assert.match(markdown, /### 03 · Public exposure — SKIPPED/);
  assert.match(markdown, /### 04 · Risky code & dependencies — PASS/);
  assert.match(markdown, /### 05 · Missing indexes — ISSUES/);
  assert.match(markdown, /### 06 · Forms, webhooks & email — ISSUES/);
  assert.match(markdown, /## Findings/);
  assert.match(markdown, /### 01 · Access & auth \(2\)/);
  assert.match(markdown, /### 05 · Missing indexes \(1\)/);
  assert.match(markdown, /### 06 · Forms, webhooks & email \(2\)/);
  assert.match(markdown, /#### 1\. \[HIGH\] GET \/api\/notes does not check who is asking/);
  assert.match(markdown, /\*\*What we found:\*\*/);
  assert.match(markdown, /\*\*Why it matters:\*\*/);
  assert.match(markdown, /\*\*How to fix it:\*\*/);
  assert.match(markdown, /Suggested fix:/);
  assert.match(markdown, /```ts\n/);
  assert.match(markdown, /Evidence — `app\/api\/notes\/route\.ts:3`/);
  assert.match(markdown, /Medium confidence — static analysis found no guard here\./);
  assert.match(markdown, /## What NLeaks does not do/);
  assert.match(markdown, /_Generated by NLeaks, the dead-simple pre-launch auditor\._\s*$/);

  // Secrets stay masked in the export too.
  assert.equal(markdown.includes(STRIPE_RAW), false);
  assert.equal(markdown.includes(STRIPE_MIDDLE), false);
  assert.match(markdown, /sk_liv••••••••••cdef/);

  // Durations in seconds for longer scans.
  assert.match(reportToMarkdown({ ...report, durationMs: 4820 }), /\*\*Took:\*\* 4\.8 s/);
});

test('reportToMarkdown handles a clean report, skipped categories, and fenced code safely', () => {
  const raw = emptyRaw();
  raw.database = { findings: [], checks: [], skipped: true, skipReason: 'No schema files found.', stats: EMPTY_DB_STATS };
  raw.forms = { findings: [], checks: ['No forms found on the page.'], skipped: true, skipReason: 'No <form> elements were found.', stats: { filesChecked: 0 } };
  const report = buildReport({
    id: 'clean1234567',
    kind: 'repo',
    target: 'acme/clean-app',
    source: 'github',
    meta: {},
    raw,
    durationMs: 4820,
    createdAt: '2026-12-23T10:00:00.000Z',
  });
  const markdown = reportToMarkdown(report);
  assert.match(markdown, /## Verdict: CLEAR SO FAR — Clear so far — some checks did not run\./);
  assert.match(markdown, /\*\*No findings\.\*\*/);
  assert.match(markdown, /\*\*Coverage:\*\* 4\/6 categories fully checked — this is not a full clear\./);
  assert.match(markdown, /\*\*Skipped categories:\*\* Missing indexes, Forms, webhooks & email\./);
  assert.match(markdown, /### 05 · Missing indexes — SKIPPED/);
  assert.match(markdown, /_Skipped: No schema files found\._/);
  assert.match(markdown, /Nothing to fix in the categories that ran\. Some checks did not run/);
  assert.equal(markdown.includes('Every automated check above passed.'), false);
  assert.equal(markdown.includes('**Report link:**'), false);

  // A complete zero-finding report still gets the full clear stamp and copy.
  const complete = reportToMarkdown(buildReport({
    id: 'clean1234567',
    kind: 'repo',
    target: 'acme/clean-app',
    source: 'github',
    meta: {},
    raw: emptyRaw(),
    durationMs: 4820,
    createdAt: '2026-12-23T10:00:00.000Z',
  }));
  assert.match(complete, /## Verdict: SHIP IT — You’re clear to launch\./);
  assert.match(complete, /\*\*Coverage:\*\* 6\/6 categories fully checked\./);
  assert.match(complete, /Nothing to fix from this scan\. Every automated check above passed\./);

  // A partially checked category is labelled clearly in Markdown.
  const partialRaw = emptyRaw();
  partialRaw.code = { ...partialRaw.code, partial: true };
  const partialMd = reportToMarkdown(buildReport({
    id: 'part12345678',
    kind: 'repo',
    target: 'acme/partial-app',
    source: 'github',
    meta: {},
    raw: partialRaw,
    durationMs: 10,
    createdAt: '2026-12-23T10:00:00.000Z',
  }));
  assert.match(partialMd, /### 04 · Risky code & dependencies — PASS \(PARTIAL\)/);
  assert.match(partialMd, /\*\*Partially checked categories:\*\* Risky code & dependencies\./);

  // Code fences inside a fix must not break out of the Markdown fence.
  const tricky = buildReport({
    id: 'fence1234567',
    kind: 'repo',
    target: 'acme/tricky-app',
    source: 'github',
    meta: {},
    raw: (() => {
      const value = emptyRaw();
      value.keys.findings.push({ ...finding('high', 'keys'), fixCode: '```js\nconst sneaky = 1;\n```' });
      return value;
    })(),
    durationMs: 10,
    createdAt: '2026-12-23T10:00:00.000Z',
  });
  const fenced = reportToMarkdown(tricky);
  assert.ok(fenced.includes('````\n```js\nconst sneaky = 1;\n```\n````'), 'outer fence should be longer than inner fences');
});

// ---------------------------------------------------------------------------
// Demo report
// ---------------------------------------------------------------------------

test('the demo report is complete, fictional, and masked', () => {
  const report = buildDemoReport();
  assert.equal(report.id, 'demo');
  assert.equal(report.demo, true);
  assert.equal(report.verdict.status, 'not-ready');
  assert.equal(report.verdict.stamp, 'HOLD');
  assert.equal(report.findings.length, report.counts.total);
  assert.ok(report.findings.length >= 8, `expected a rich sample, got ${report.findings.length} findings`);
  assert.equal(report.counts.critical, report.findings.filter((item) => item.severity === 'critical').length);
  for (const category of report.categories) {
    assert.ok(category.findings.length > 0, `demo ${category.id} should have findings`);
    assert.ok(category.checks.length > 0, `demo ${category.id} should list what was checked`);
  }
  for (const item of report.findings) {
    for (const field of ['title', 'what', 'why', 'fix', 'fixCode', 'evidence']) {
      assert.ok(item[field], `demo finding ${item.id} missing ${field}`);
    }
    assert.ok(['critical', 'high', 'medium', 'low'].includes(item.severity));
    assert.ok(['high', 'medium', 'low'].includes(item.confidence));
  }

  const serialized = JSON.stringify(report);
  assert.equal(/sk_live_[A-Za-z0-9]{12,}/.test(serialized), false, 'demo must not contain a full live key');
  assert.equal(/sk_live_[A-Za-z0-9]{12,}/.test(reportToMarkdown(report)), false);
  const markdown = reportToMarkdown(report, { origin: 'http://localhost:3000' });
  assert.match(markdown, /This is the sample report/);
  assert.match(markdown, /\*\*Report link:\*\* http:\/\/localhost:3000\/scan\/demo/);
});
