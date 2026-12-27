import test from 'node:test';
import assert from 'node:assert/strict';
import { scanGitHistory } from '../server/scanner/history.js';
import { compareWithPrevious } from '../server/scanner/compare.js';
import { parseLockfile, scanSupplyChain, typosquatSuggestion } from '../server/scanner/supply-chain.js';
import { buildReport, normalizeReport } from '../server/scanner/index.js';
import { reportToMarkdown } from '../server/markdown.js';
import { buildDemoReport } from '../server/demo.js';
import { createRepo } from '../server/scanner/repo.js';
import { STRIPE_RAW } from './fixtures.js';

const SHA = 'b'.repeat(38);
const fakeCommit = '1'.repeat(40);

function repoOf(files) {
  return createRepo(Object.entries(files).map(([path, text]) => ({ path, text })));
}

// ---------------------------------------------------------------------------
// Git history
// ---------------------------------------------------------------------------

test('git history scan reads loose objects, commit messages, and reflogs; masks secrets; and reports packed history limits', () => {
  const repo = repoOf({
    [` .git/objects/ab/${SHA}`.trim()]: `GITOBJ:blob\nexport const stripeKey = "${STRIPE_RAW}";\n`,
    [`.git/objects/cd/${'c'.repeat(38)}`]: `GITOBJ:commit\ncommit message: rotate keys ${STRIPE_RAW}\n`,
    '.git/logs/refs/heads/main': `0000000000000000000000000000000000000000 ${fakeCommit} Ada <ada@example.com> 1700000000 +0000\tcommit: add checkout with ${STRIPE_RAW}\n`,
    '.git/logs/HEAD': `0000000000000000000000000000000000000000 ${fakeCommit} Ada <ada@example.com> 1700000000 +0000\tcheckout: moving from main to feature\n`,
    '.git/COMMIT_EDITMSG': 'initial commit\n',
    '.git/ORIG_HEAD': `${fakeCommit}\n`,
    '.git/objects/pack/pack-1234.pack': 'PACK BINARY DATA',
    '.git/objects/pack/.nleaks-packed': 'packed',
    '.git/config': '[core]\n\trepositoryformatversion = 0\n',
  });
  // createRepo ignores .git/config, so only the history paths reach the scanner.
  const result = scanGitHistory(repo.files);
  assert.equal(result.stats.gitObjects, 2);
  assert.equal(result.stats.commits, 1);
  assert.equal(result.stats.blobs, 1);
  assert.equal(result.stats.reflogFiles, 3, 'two logs/ files plus ORIG_HEAD are counted as history ref files');
  assert.equal(result.stats.packedHistory, true);
  assert.equal(result.stats.historicalSecrets, 3);
});

test('git history findings are masked, categorised as keys, and carry playbooks and Fix Prompts', () => {
  const repo = repoOf({
    [`.git/objects/ab/${SHA}`]: `GITOBJ:blob\nexport const stripeKey = "${STRIPE_RAW}";\n`,
    '.git/logs/refs/heads/main': `0000000000000000000000000000000000000000 ${fakeCommit} Ada <ada@example.com> 1700000000 +0000\tcommit: add checkout with ${STRIPE_RAW}\n`,
    '.git/objects/pack/.nleaks-packed': 'packed',
  });
  const result = scanGitHistory(repo.files);
  assert.equal(result.findings.length, 2);
  assert.equal(result.stats.historicalSecrets, 2);
  assert.equal(result.stats.packedHistory, true);
  assert.ok(result.checks.some((check) => /packed Git history/i.test(check)), 'packed history limitation is stated');
  assert.ok(result.checks.some((check) => /does not unpack/i.test(check)));

  for (const finding of result.findings) {
    assert.equal(finding.category, 'keys');
    assert.equal(finding.severity, 'critical');
    assert.ok(finding.title.includes('Stripe'));
    assert.match(finding.what, /Git history/);
    assert.match(finding.why, /Deleting the line in a new commit does not remove it/);
    assert.match(finding.fix, /Revoke and rotate/);
    assert.ok(finding.blastRadius.includes('clone'));
    assert.equal(finding.playbook.length, 3);
    assert.ok(finding.fixPrompt.includes('Fix only this NLeaks finding'));
    assert.ok(finding.evidence.file.startsWith('.git/'));
  }
  assert.equal(JSON.stringify(result).includes(STRIPE_RAW), false, 'raw secrets must never leave the scanner');
});

test('git history scan is honest when no .git history is supplied', () => {
  const repo = repoOf({ 'src/app.ts': 'export const app = true;' });
  const result = scanGitHistory(repo.files);
  assert.equal(result.findings.length, 0);
  assert.equal(result.stats.gitObjects, 0);
  assert.equal(result.checks.length, 1);
  assert.match(result.checks[0], /No \.git history was supplied/);
});

test('a non-packed history with loose objects gets a clear check message', () => {
  const repo = repoOf({
    [`.git/objects/ab/${SHA}`]: 'GITOBJ:blob\nexport const nothing = 1;\n',
  });
  const result = scanGitHistory(repo.files);
  assert.equal(result.findings.length, 0);
  assert.equal(result.stats.packedHistory, false);
  assert.ok(result.checks.some((check) => /Read 1 loose Git object/.test(check)));
  assert.ok(result.checks.some((check) => /History with no loose objects cannot be read/.test(check)));
});

// ---------------------------------------------------------------------------
// Supply chain
// ---------------------------------------------------------------------------

test('typosquatSuggestion spots one-edit lookalikes and ignores real packages and scoped names', () => {
  assert.equal(typosquatSuggestion('lodahs'), 'lodash');
  assert.equal(typosquatSuggestion('expres'), 'express');
  assert.equal(typosquatSuggestion('axois'), 'axios');
  assert.equal(typosquatSuggestion('reac'), null, 'names shorter than 5 characters are ignored');
  assert.equal(typosquatSuggestion('preact'), null, 'known near-miss packages are not flagged');
  assert.equal(typosquatSuggestion('@scope/lodahs'), null);
  assert.equal(typosquatSuggestion('lodash'), null);
  assert.equal(typosquatSuggestion('left-pad'), null);
});

test('parseLockfile reads npm, yarn, pnpm, and bun lockfiles and skips the root project and workspaces', () => {
  const npmRepo = repoOf({
    'package.json': JSON.stringify({ dependencies: { lodahs: '^4.17.0', axios: '^1.6.0' } }),
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'my-private-app', version: '1.0.0' },
        'packages/workspace-a': { name: 'workspace-a', version: '0.0.1' },
        'node_modules/lodahs': { version: '4.17.21' },
        'node_modules/axios': { version: '1.6.0' },
        'node_modules/axios/node_modules/express': { version: '4.17.1' },
        'node_modules/linked': { version: '1.0.0', link: true },
      },
    }),
  });
  const npm = parseLockfile(npmRepo.files);
  assert.equal(npm.manager, 'npm');
  assert.equal(npm.lockfile, 'package-lock.json');
  assert.deepEqual(npm.packages.map((pkg) => `${pkg.name}@${pkg.version}:${pkg.direct}`), [
    'lodahs@4.17.21:true',
    'axios@1.6.0:true',
    'express@4.17.1:false',
  ]);
  assert.equal(npm.packages.some((pkg) => pkg.name === 'my-private-app' || pkg.name === 'workspace-a'), false);

  const yarnRepo = repoOf({
    'yarn.lock': `# yarn lockfile v1\n\nlodahs@^4.17.20:\n  version "4.17.21"\n  resolved "https://registry.yarnpkg.com/lodahs/-/lodahs-4.17.21.tgz"\n\n"@babel/core@^7.24.0":\n  version "7.24.0"\n`,
  });
  const yarn = parseLockfile(yarnRepo.files);
  assert.equal(yarn.manager, 'yarn');
  assert.deepEqual(yarn.packages.map((pkg) => `${pkg.name}@${pkg.version}`), ['lodahs@4.17.21', '@babel/core@7.24.0']);

  const pnpmRepo = repoOf({
    'pnpm-lock.yaml': `lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodahs:\n        specifier: ^4.17.0\n        version: 4.17.21\n\npackages:\n\n  lodahs@4.17.21:\n    resolution: {integrity: sha512-abc}\n\n  '@babel/core@7.24.0':\n    resolution: {integrity: sha512-def}\n`,
  });
  const pnpm = parseLockfile(pnpmRepo.files);
  assert.equal(pnpm.manager, 'pnpm');
  assert.deepEqual(pnpm.packages.map((pkg) => `${pkg.name}@${pkg.version}`), ['lodahs@4.17.21', '@babel/core@7.24.0']);

  const bunRepo = repoOf({
    'bun.lock': `{\n  "lockfileVersion": 1,\n  "packages": {\n    "lodahs": ["lodahs@4.17.21", "", {}],\n    "@babel/core": ["@babel/core@7.24.0", "", {}]\n  }\n}\n`,
  });
  const bun = parseLockfile(bunRepo.files);
  assert.equal(bun.manager, 'bun');
  assert.deepEqual(bun.packages.map((pkg) => `${pkg.name}@${pkg.version}`), ['lodahs@4.17.21', '@babel/core@7.24.0']);
});

test('offline supply-chain scan flags typosquats without touching the network', async () => {
  const files = [
    { path: 'package.json', text: JSON.stringify({ dependencies: { lodahs: '^4.17.0' } }), isTest: false },
    { path: 'package-lock.json', text: JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/lodahs': { version: '4.17.21' }, 'node_modules/axios': { version: '1.6.0' } } }), isTest: false },
  ];
  const result = await scanSupplyChain(files, { offline: true, fetchImpl: () => { throw new Error('offline scan must not fetch'); } });
  assert.equal(result.findings.length, 1);
  const [finding] = result.findings;
  assert.equal(finding.category, 'code');
  assert.equal(finding.severity, 'high');
  assert.match(finding.id, /^dep-typosquat-[0-9a-f]{12}$/);
  assert.match(finding.title, /Dependency “lodahs” looks like a typo of “lodash”/);
  assert.equal(finding.evidence.file, 'package-lock.json');
  assert.equal(finding.playbook.length, 3);
  assert.ok(finding.fixPrompt.includes('Fix only this NLeaks finding'));
  assert.equal(result.stats.cveChecked, false);
  assert.equal(result.stats.registryChecked, false);
  assert.ok(result.checks.some((check) => /skipped \(offline mode\)/i.test(check)));
});

test('supply-chain scan flags unresolvable lockfile versions and OSV advisories with fixed versions', async () => {
  const files = [
    { path: 'package.json', text: JSON.stringify({ dependencies: { oldpkg: '1.0.0', axios: '^1.6.0' } }), isTest: false },
    {
      path: 'package-lock.json',
      text: JSON.stringify({
        lockfileVersion: 3,
        packages: {
          'node_modules/oldpkg': { version: '0.1.0' },
          'node_modules/axios': { version: '1.6.0' },
          'node_modules/safe-pkg': { version: '2.0.0' },
        },
      }),
      isTest: false,
    },
  ];
  const seenNames = [];
  let osvQueries = null;
  const result = await scanSupplyChain(files, {
    fetchImpl: () => { throw new Error('network must only go through the injected functions'); },
    existsImpl: async (name, version) => {
      seenNames.push(`${name}@${version}`);
      return name !== 'oldpkg';
    },
    queryOsv: async (queries) => {
      osvQueries = queries;
      return queries.map((query) => {
        if (query.package.name === 'axios') {
          return {
            vulns: [
              {
                id: 'GHSA-aaaa-bbbb-cccc',
                summary: 'Axios follows an unexpected redirect and leaks credentials.',
                database_specific: { severity: 'HIGH' },
                affected: [{ package: { name: 'axios' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '1.7.0' }] }] }],
              },
              {
                id: 'GHSA-low-low-low',
                summary: 'Minor issue.',
                database_specific: { severity: 'LOW' },
                affected: [{ package: { name: 'axios' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '1.6.2' }] }] }],
              },
            ],
          };
        }
        return {};
      });
    },
  });

  assert.deepEqual(seenNames.sort(), ['axios@1.6.0', 'oldpkg@0.1.0', 'safe-pkg@2.0.0']);
  assert.equal(osvQueries.length, 3);
  assert.ok(osvQueries.every((query) => query.package.ecosystem === 'npm'));

  const unresolved = result.findings.filter((finding) => finding.id.startsWith('dep-unresolved-'));
  assert.equal(unresolved.length, 1);
  assert.equal(unresolved[0].severity, 'medium');
  assert.match(unresolved[0].title, /Lockfile pins oldpkg@0\.1\.0, which npm does not have/);

  const advisories = result.findings.filter((finding) => finding.id.startsWith('dep-cve-'));
  assert.equal(advisories.length, 2);
  const high = advisories.find((finding) => finding.title.includes('GHSA-aaaa-bbbb-cccc'));
  assert.equal(high.severity, 'high');
  assert.match(high.fix, /Upgrade `axios` to 1\.7\.0 or newer/);
  assert.match(high.fixCode, /npm install axios@\^1\.7\.0/);
  assert.ok(high.playbook.some((step) => step.includes('1.7.0')));
  const low = advisories.find((finding) => finding.title.includes('GHSA-low-low-low'));
  assert.equal(low.severity, 'low');

  assert.equal(result.stats.unresolved, 1);
  assert.equal(result.stats.advisories, 2);
  assert.equal(result.stats.cveChecked, true);
  assert.equal(result.stats.registryChecked, true);
  assert.ok(result.checks.some((check) => /Checked 3 locked versions against the npm registry/.test(check)));
});

test('supply-chain scan is silent and honest when there is no lockfile', async () => {
  const result = await scanSupplyChain([{ path: 'package.json', text: '{"dependencies":{"express":"^4.0.0"}}', isTest: false }], {
    offline: true,
  });
  assert.equal(result.findings.length, 0);
  assert.equal(result.stats.packages, 0);
  assert.ok(result.checks.some((check) => /No package-lock\.json, yarn\.lock, pnpm-lock\.yaml, or bun\.lock was found/.test(check)));
});

test('supply-chain scan reads lockfiles in subfolders and reports which one it used', async () => {
  const result = await scanSupplyChain([
    { path: 'app/package-lock.json', text: JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodahs': { version: '4.17.21' } } }), isTest: false },
  ], { offline: true });
  assert.equal(result.stats.lockfiles[0], 'app/package-lock.json');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence.file, 'app/package-lock.json');
});

// ---------------------------------------------------------------------------
// Comparison and extended report fields
// ---------------------------------------------------------------------------

function rawFinding(category, title, file, line = 1) {
  return {
    id: `${category}-${title}`,
    category,
    severity: category === 'keys' ? 'critical' : 'high',
    title,
    what: 'what happened',
    why: 'why it matters',
    fix: 'how to fix it',
    fixCode: 'const fix = true;',
    fixLanguage: 'ts',
    evidence: { file, line, snippet: 'evidence line' },
    confidence: 'high',
  };
}

test('compareWithPrevious classifies new, existing, and resolved findings and ignores line-number shifts', () => {
  const previous = {
    id: 'prev-scan',
    createdAt: '2026-01-01T00:00:00.000Z',
    findings: [rawFinding('auth', 'Old auth issue', 'app/api/route.ts', 10), rawFinding('keys', 'Fixed key issue', 'lib/key.ts', 3)],
  };
  const current = [
    rawFinding('auth', 'Old auth issue', 'app/api/route.ts', 42),
    rawFinding('forms', 'Brand new form issue', 'components/form.tsx', 7),
  ];
  const comparison = compareWithPrevious(current, previous);
  assert.equal(comparison.available, true);
  assert.equal(comparison.previousScanId, 'prev-scan');
  assert.equal(comparison.newCount, 1);
  assert.equal(comparison.existingCount, 1);
  assert.equal(comparison.resolvedCount, 1);
  assert.equal(comparison.resolved.length, 1);
  assert.equal(comparison.resolved[0].title, 'Fixed key issue');

  assert.deepEqual([...comparison.statusByFingerprint.values()], ['existing', 'new']);

  const unavailable = compareWithPrevious(current, null);
  assert.equal(unavailable.available, false);
  assert.equal(unavailable.resolved.length, 0);
});

test('buildReport attaches comparison status to both flat and per-category findings', () => {
  const previousReport = buildReport({
    id: 'prev',
    kind: 'repo',
    target: 'zip',
    source: 'zip',
    createdAt: '2026-01-01T00:00:00.000Z',
    raw: {
      auth: { findings: [rawFinding('auth', 'Old auth issue', 'app/api/route.ts', 10)] },
      keys: { findings: [rawFinding('keys', 'Fixed key issue', 'lib/key.ts', 3)] },
    },
  });
  const report = buildReport({
    id: 'curr',
    kind: 'repo',
    target: 'zip',
    source: 'zip',
    createdAt: '2026-01-02T00:00:00.000Z',
    previousReport,
    raw: {
      auth: { findings: [rawFinding('auth', 'Old auth issue', 'app/api/route.ts', 12)] },
      forms: { findings: [rawFinding('forms', 'Brand new form issue', 'components/form.tsx', 7)] },
    },
  });
  assert.equal(report.version, 2);
  assert.equal(report.comparison.available, true);
  assert.equal(report.comparison.newCount, 1);
  assert.equal(report.comparison.existingCount, 1);
  assert.equal(report.comparison.resolvedCount, 1);
  assert.equal(report.comparison.previousScanId, 'prev');
  const flat = Object.fromEntries(report.findings.map((finding) => [finding.title, finding.comparison]));
  assert.deepEqual(flat, { 'Old auth issue': 'existing', 'Brand new form issue': 'new' });
  const categoryAuth = report.categories.find((category) => category.id === 'auth');
  assert.equal(categoryAuth.findings[0].comparison, 'existing');
  const categoryForms = report.categories.find((category) => category.id === 'forms');
  assert.equal(categoryForms.findings[0].comparison, 'new');

  const fresh = buildReport({ id: 'x', kind: 'repo', target: 'zip', source: 'zip', createdAt: '2026-01-03T00:00:00.000Z', raw: {} });
  assert.equal(fresh.comparison, undefined);
  assert.equal(fresh.findings.some((finding) => finding.comparison), false);
});

test('every finding built by buildReport has plain-English severity, blast radius, a 3-step playbook, a Fix Prompt, and a fingerprint', () => {
  const report = buildReport({
    id: 'fields',
    kind: 'repo',
    target: 'zip',
    source: 'zip',
    createdAt: '2026-01-02T00:00:00.000Z',
    raw: {
      auth: { findings: [rawFinding('auth', 'Old auth issue', 'app/api/route.ts', 10)] },
      keys: { findings: [rawFinding('keys', 'Leaked key', 'lib/key.ts', 3)] },
      database: { findings: [rawFinding('database', 'Missing index', 'prisma/schema.prisma', 5)], stats: { sources: ['Prisma schema'], tables: 2, foreignKeys: 1, covered: 0 } },
      forms: { findings: [rawFinding('forms', 'Silent form', 'components/form.tsx', 7)] },
    },
  });
  assert.equal(report.findings.length, 4);
  for (const finding of report.findings) {
    assert.ok(finding.severityNote && finding.severityNote.length > 20);
    assert.ok(/^(Critical|High|Medium|Low) —/.test(finding.severityNote) || /^(Some|A minor|A small|Real)/.test(finding.severityNote));
    assert.ok(finding.blastRadius && finding.blastRadius.length > 30);
    assert.equal(finding.playbook.length, 3);
    assert.ok(finding.playbook.every((step) => typeof step === 'string' && step.length > 5));
    assert.match(finding.fixPrompt, /^Fix only this NLeaks finding\./);
    assert.ok(finding.fixPrompt.includes(`Where: ${finding.evidence.file}:${finding.evidence.line}`));
    assert.match(finding.fingerprint, /^[0-9a-f]{16}$/);
    assert.equal(finding.comparison, undefined);
  }
  assert.match(report.findings.find((finding) => finding.category === 'auth').blastRadius, /endpoint or flaw/);
  assert.match(report.findings.find((finding) => finding.category === 'keys').blastRadius, /working credential/);
  assert.equal(report.findings.find((finding) => finding.category === 'keys').playbook[0].includes('Revoke'), true);
});

test('normalizeReport upgrades legacy stored reports and migrates them into the six-category model', () => {
  const legacy = {
    version: 1,
    id: 'legacy-scan',
    kind: 'repo',
    target: 'zip',
    categories: [
      {
        id: 'auth',
        number: '01',
        name: 'Broken auth',
        status: 'fail',
        findings: [{
          id: 'live-auth-header-csp', category: 'auth', severity: 'medium', title: 'Your site has no Content-Security-Policy',
          what: 'w', why: 'y', fix: 'set CSP', evidence: { file: 'https://example.com/', line: 1 }, confidence: 'high',
        }],
        checks: ['Read routes.'],
        counts: { critical: 0, high: 0, medium: 1, low: 0 },
      },
      {
        id: 'keys',
        number: '02',
        name: 'Leaked keys',
        status: 'fail',
        findings: [{
          id: 'old', category: 'keys', severity: 'critical', title: 'Old key', what: 'w', why: 'y', fix: 'remove the key and rotate it',
          evidence: { file: 'lib/key.ts', line: 4 }, confidence: 'high', customField: 'keep me',
        }],
        checks: ['Scanned files.'],
        counts: { critical: 1, high: 0, medium: 0, low: 0 },
      },
      {
        id: 'database',
        number: '03',
        name: 'Missing indexes',
        status: 'fail',
        findings: [{
          id: 'db-sql-injection-abc123', category: 'database', severity: 'critical',
          title: 'Request data goes straight into a SQL string',
          what: 'w', why: 'y', fix: 'use parameters', evidence: { file: 'app/api/search/route.ts', line: 3 }, confidence: 'high',
        }],
        checks: ['Read SQL.'],
        counts: { critical: 1, high: 0, medium: 0, low: 0 },
      },
      {
        id: 'custom',
        number: '04',
        name: 'Custom team check',
        status: 'warn',
        findings: [{
          id: 'custom-1', category: 'custom', severity: 'low', title: 'Custom note', what: 'w', why: 'y', fix: 'do it',
          evidence: { file: 'docs/notes.md', line: 1 }, confidence: 'low',
        }],
        checks: ['Custom check.'],
        counts: { critical: 0, high: 0, medium: 0, low: 1 },
      },
    ],
    findings: [{
      id: 'old', category: 'keys', severity: 'critical', title: 'Old key', what: 'w', why: 'y', fix: 'remove the key and rotate it',
      evidence: { file: 'lib/key.ts', line: 4 }, confidence: 'high', customField: 'keep me',
      playbook: ['only one step'],
    }],
  };
  const normalized = normalizeReport(legacy);
  assert.equal(normalized.version, 2);
  assert.deepEqual(normalized.categories.map((category) => category.id), ['auth', 'keys', 'exposure', 'code', 'database', 'forms', 'custom']);

  const byId = Object.fromEntries(normalized.categories.map((category) => [category.id, category]));

  // Legacy keys findings stay in keys with custom fields and get normalized extended fields.
  assert.equal(byId.keys.findings[0].customField, 'keep me');
  assert.equal(byId.keys.status, 'fail');
  assert.ok(byId.keys.checks.includes('Scanned files.'));

  // Old live auth header findings move from auth to exposure; auth becomes empty and passes.
  assert.equal(byId.auth.findings.length, 0);
  assert.equal(byId.auth.status, 'pass');
  assert.equal(byId.exposure.findings.length, 1);
  assert.equal(byId.exposure.findings[0].category, 'exposure');
  assert.equal(byId.exposure.findings[0].id, 'live-auth-header-csp');
  assert.equal(byId.exposure.status, 'warn');

  // Legacy raw SQL stored under database moves to code; database becomes empty and passes.
  assert.equal(byId.database.findings.length, 0);
  assert.equal(byId.database.status, 'pass');
  assert.equal(byId.code.findings.length, 1);
  assert.equal(byId.code.findings[0].category, 'code');
  assert.equal(byId.code.findings[0].id, 'db-sql-injection-abc123');
  assert.equal(byId.code.status, 'fail');

  // Missing canonical categories become honestly skipped.
  assert.equal(byId.forms.status, 'skipped');
  assert.ok(byId.forms.skippedReason.length > 20);
  assert.equal(byId.code.skippedReason, undefined);

  // Unknown extra categories are preserved.
  assert.equal(byId.custom.findings.length, 1);
  assert.equal(byId.custom.findings[0].category, 'custom');
  assert.equal(byId.custom.status, 'warn');

  for (const finding of [...normalized.findings, ...normalized.categories.flatMap((category) => category.findings)]) {
    assert.ok(finding.severityNote);
    assert.ok(finding.blastRadius);
    assert.equal(finding.playbook.length, 3);
    assert.ok(finding.fixPrompt.includes('Fix only this NLeaks finding'));
    assert.equal(finding.fingerprint.length, 16);
  }
  assert.equal(normalized.counts.total, 4);
  assert.equal(normalizeReport(null), null);
});

test('legacy supply-chain keys-* IDs migrate to dep-* and the fixPrompt guardrail is appended exactly once', () => {
  const guardrail = 'Before editing, confirm you will not modify unrelated routes, auth middleware, database migrations, or existing tests.';
  const legacy = {
    version: 2,
    kind: 'repo',
    target: 'legacy.zip',
    categories: [
      { id: 'code', status: 'warn', findings: [{ id: 'keys-typosquat-abc123', category: 'code', severity: 'high', title: 'Typo', what: 'w', why: 'y', fix: 'f', evidence: { file: 'package-lock.json', line: 1 }, confidence: 'high' }] },
      { id: 'keys', status: 'warn', findings: [{ id: 'keys-cve-def456', category: 'keys', severity: 'high', title: 'CVE', what: 'w', why: 'y', fix: 'f', evidence: { file: 'package-lock.json', line: 2 }, confidence: 'high' }] },
      { id: 'database', status: 'warn', findings: [{ id: 'keys-unresolved-ghi789', category: 'database', severity: 'medium', title: 'Unresolved', what: 'w', why: 'y', fix: 'f', evidence: { file: 'package-lock.json', line: 3 }, confidence: 'high', fixPrompt: `Fix only this NLeaks finding.\n${guardrail}` }] },
    ],
    findings: [],
  };
  const normalized = normalizeReport(legacy);
  const ids = normalized.findings.map((finding) => finding.id).sort();
  assert.deepEqual(ids, ['dep-cve-def456', 'dep-typosquat-abc123', 'dep-unresolved-ghi789']);
  for (const finding of normalized.findings) {
    assert.equal(finding.fixPrompt.split(guardrail).length - 1, 1, `${finding.id} should carry the guardrail once`);
    assert.ok(finding.fixPrompt.endsWith(guardrail));
  }
  // Normalizing a second time is idempotent for both IDs and prompts.
  const again = normalizeReport(normalized);
  for (const finding of again.findings) {
    assert.match(finding.id, /^dep-/);
    assert.equal(finding.fixPrompt.split(guardrail).length - 1, 1);
  }
});

test('Markdown export includes severity notes, blast radius, 3-step playbooks, Fix Prompts, and comparison info', () => {
  const previousReport = buildReport({
    id: 'prev',
    kind: 'repo',
    target: 'zip',
    source: 'zip',
    createdAt: '2026-01-01T00:00:00.000Z',
    raw: { keys: { findings: [rawFinding('keys', 'Fixed key issue', 'lib/key.ts', 3)] } },
  });
  const report = buildReport({
    id: 'md',
    kind: 'repo',
    target: 'zip',
    source: 'zip',
    createdAt: '2026-01-02T00:00:00.000Z',
    previousReport,
    raw: {
      auth: {
        findings: [{
          ...rawFinding('auth', 'Route is open', 'app/api/route.ts', 8),
          severityNote: 'High — fix this before launch.',
          blastRadius: 'Every visitor can read every customer row.',
          playbook: ['Require a session in the handler.', 'Scope the query to the signed-in user.', 'Call the API logged out and confirm 401.'],
          fixPrompt: 'Fix only this NLeaks finding. Add a session check in app/api/route.ts and return 401.',
        }],
      },
    },
  });
  const markdown = reportToMarkdown(report);
  assert.match(markdown, /\*\*Compared with previous scan:\*\* 1 new · 0 still open · 1 resolved/);
  assert.match(markdown, /#### 1\. \[HIGH\] Route is open · NEW/);
  assert.match(markdown, /\*\*Severity:\*\* High — fix this before launch\./);
  assert.match(markdown, /\*\*Blast radius:\*\* Every visitor can read every customer row\./);
  assert.match(markdown, /\*\*Fix in 3 steps:\*\*/);
  assert.match(markdown, /1\. Require a session in the handler\./);
  assert.match(markdown, /3\. Call the API logged out and confirm 401\./);
  assert.match(markdown, /Fix Prompt \(paste into Cursor, Claude Code, or OpenCode\):/);
  assert.match(markdown, /Fix only this NLeaks finding\. Add a session check/);
  assert.match(markdown, /Before editing, confirm you will not modify unrelated routes, auth middleware, database migrations, or existing tests\./);
  assert.match(markdown, /Suggested fix:/);
});

test('the demo report carries all extended fields on every finding and survives Markdown export', () => {
  const demo = buildDemoReport();
  assert.equal(demo.demo, true);
  assert.ok(demo.findings.length >= 8);
  for (const finding of demo.findings) {
    assert.ok(finding.severityNote, `${finding.title} needs a severity note`);
    assert.ok(finding.blastRadius, `${finding.title} needs a blast radius`);
    assert.equal(finding.playbook.length, 3, `${finding.title} needs a 3-step playbook`);
    assert.match(finding.fixPrompt, /Fix only this NLeaks finding\./, `${finding.title} needs a Fix Prompt`);
    assert.ok(finding.fixPrompt.endsWith('Before editing, confirm you will not modify unrelated routes, auth middleware, database migrations, or existing tests.'), `${finding.title} needs the editing guardrail`);
    assert.equal(finding.fingerprint.length, 16);
  }
  const markdown = reportToMarkdown(demo);
  assert.match(markdown, /\*\*Blast radius:\*\*/);
  assert.match(markdown, /\*\*Fix in 3 steps:\*\*/);
  assert.match(markdown, /Fix Prompt \(paste into Cursor, Claude Code, or OpenCode\):/);
  assert.match(markdown, /\*\*Severity:\*\*/);
});
