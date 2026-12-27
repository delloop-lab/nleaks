import test from 'node:test';
import assert from 'node:assert/strict';
import AdmZip from 'adm-zip';
import { openDatabase } from '../server/db.js';
import { reportToMarkdown, reportToSummary } from '../server/markdown.js';
import { buildReport, runAudit } from '../server/scanner/index.js';
import { computeProjectFingerprint, loadRepoFromZip, sanitizeArchiveName } from '../server/scanner/repo.js';
import { buildLeakyZip, buildZip } from './fixtures.js';

// ---------------------------------------------------------------------------
// Minimal .zip project fingerprint
// ---------------------------------------------------------------------------

test('project fingerprint prefers package.json name and ignores the archive filename', async () => {
  const zip = buildLeakyZip();
  const first = await loadRepoFromZip(zip, { archiveName: 'first-name.zip' });
  const second = await loadRepoFromZip(zip, { archiveName: 'completely-different.zip' });
  assert.equal(first.meta.projectKeySource, 'package-name');
  assert.match(first.meta.projectKey, /^pkg:[0-9a-f]{16}$/);
  assert.equal(first.meta.projectKey, second.meta.projectKey);

  // The archive name only changes the fallback key when there is no project metadata.
  const renamed = computeProjectFingerprint(first.files, 'renamed.zip');
  assert.equal(renamed.projectKeySource, 'package-name');
  assert.equal(renamed.projectKey, first.meta.projectKey);
});

test('project fingerprint falls back to manifest name, then structure, then sanitized filename', () => {
  const manifest = computeProjectFingerprint([
    { path: 'pyproject.toml', text: 'name = "billing-service"\nversion = "1.0.0"\n' },
    { path: 'src/app.py', text: 'print(1)\n' },
  ], 'one.zip');
  const manifestAgain = computeProjectFingerprint([
    { path: 'pyproject.toml', text: 'name = "billing-service"\nversion = "2.0.0"\n' },
    { path: 'src/other.py', text: 'print(2)\n' },
  ], 'two.zip');
  assert.equal(manifest.projectKeySource, 'manifest');
  assert.equal(manifest.projectKey, manifestAgain.projectKey);

  const structure = computeProjectFingerprint([
    { path: 'app/api/users/route.ts', text: 'a' },
    { path: 'app/api/notes/route.ts', text: 'b' },
    { path: 'package.json', text: '{"private":true}' },
  ], 'one.zip');
  const structureSame = computeProjectFingerprint([
    { path: 'app/api/orders/route.ts', text: 'c' },
    { path: 'package.json', text: '{"private":true}' },
  ], 'two.zip');
  assert.equal(structure.projectKeySource, 'structure');
  assert.equal(structure.projectKey, structureSame.projectKey);
  assert.match(structure.projectKey, /^structure:[0-9a-f]{16}$/);

  const otherStructure = computeProjectFingerprint([
    { path: 'src/index.ts', text: 'x' },
  ], 'one.zip');
  assert.notEqual(otherStructure.projectKey, structure.projectKey);

  const byName = computeProjectFingerprint([], '../My App Final!.zip');
  const sameName = computeProjectFingerprint([], 'C:\\tmp\\my app final!.zip');
  const otherName = computeProjectFingerprint([], 'other.zip');
  assert.equal(byName.projectKeySource, 'filename');
  assert.equal(byName.projectKey, sameName.projectKey);
  assert.notEqual(byName.projectKey, otherName.projectKey);
  assert.equal(sanitizeArchiveName('../My App Final!.zip'), 'my-app-final');
  assert.equal(sanitizeArchiveName(''), 'uploaded-repo');
});

test('renamed .zip uploads compare against the previous scan and warn about the name change', async () => {
  const createdAt = '2026-12-23T10:00:00.000Z';
  const first = await runAudit({
    id: 'firstzip1234',
    target: 'old-notes.zip',
    kind: 'repo',
    zipBuffer: buildLeakyZip(),
    createdAt,
  });
  assert.match(first.meta.projectKey, /^pkg:/);

  const second = await runAudit({
    id: 'secondzip123',
    target: 'renamed-notes.zip',
    kind: 'repo',
    zipBuffer: buildLeakyZip(),
    createdAt: '2026-12-24T10:00:00.000Z',
    findPrevious: ({ projectKey }) => (projectKey === first.meta.projectKey ? { ...first, id: first.id } : null),
  });
  assert.equal(second.comparison.available, true);
  assert.deepEqual(second.comparison.archiveRenamed, { from: 'old-notes.zip', to: 'renamed-notes.zip' });
  assert.equal(second.comparison.newCount, 0);
  assert.equal(second.comparison.resolvedCount, 0);

  const md = reportToMarkdown(second);
  assert.match(md, /\*\*Archive name changed:\*\* matched the previous scan by project fingerprint \(`old-notes\.zip` → `renamed-notes\.zip`\)\./);
});

test('database compares zip scans by project_key first and keeps filename fallback for legacy rows', () => {
  const db = openDatabase(':memory:');
  try {
    const report = { id: 'prev', meta: { projectKey: 'pkg:abc123' }, findings: [] };
    db.upsertScan({
      id: 'scan-old-key',
      target: 'original-name.zip',
      kind: 'repo',
      source: 'zip',
      report,
      createdAt: '2026-01-01T00:00:00.000Z',
      completedAt: '2026-01-01T00:01:00.000Z',
      durationMs: 10,
    });
    db.upsertScan({
      id: 'scan-legacy',
      target: 'legacy-name.zip',
      kind: 'repo',
      source: 'zip',
      report: { id: 'scan-legacy', findings: [] },
      createdAt: '2026-01-02T00:00:00.000Z',
      completedAt: '2026-01-02T00:01:00.000Z',
      durationMs: 10,
    });

    const byKey = db.getPreviousCompleted({ target: 'renamed-again.zip', kind: 'repo', excludeId: 'current', projectKey: 'pkg:abc123' });
    assert.equal(byKey.id, 'scan-old-key');

    // A legacy row without project_key is still found by filename.
    const byLegacyName = db.getPreviousCompleted({ target: 'legacy-name.zip', kind: 'repo', excludeId: 'current', projectKey: 'pkg:different' });
    assert.equal(byLegacyName.id, 'scan-legacy');

    // Excluding the current scan still works.
    const excluded = db.getPreviousCompleted({ target: 'original-name.zip', kind: 'repo', excludeId: 'scan-old-key', projectKey: 'pkg:abc123' });
    assert.equal(excluded, null);
  } finally {
    db.close();
  }
});

// ---------------------------------------------------------------------------
// Redacted shareable summary
// ---------------------------------------------------------------------------

test('redacted summary exposes only verdict, counts, and coverage', () => {
  const report = buildReport({
    id: 'secretreportid123',
    kind: 'repo',
    target: 'acme/private-customer-repo',
    source: 'github',
    meta: { repoName: 'acme/private-customer-repo', fileCount: 4 },
    durationMs: 50,
    createdAt: '2026-12-23T10:00:00.000Z',
    raw: {
      auth: {
        findings: [{
          id: 'auth-secret-finding',
          category: 'auth',
          severity: 'high',
          title: 'GET /api/top-secret-admin leaks customer records',
          what: 'What was found.',
          why: 'Why it matters.',
          fix: 'How to fix it.',
          evidence: { file: 'src/internal/top-secret/route.ts', line: 7, snippet: 'const secret = true;' },
          confidence: 'high',
        }],
        stats: { filesChecked: 2, routesChecked: 1 },
      },
      keys: { findings: [], stats: { filesScanned: 1 } },
      database: { skipped: true, skipReason: 'No schema files found in private-customer-repo.', stats: {} },
      forms: { findings: [], stats: { filesChecked: 2, forms: 0, webhooks: 0 } },
    },
  });

  const summary = reportToSummary(report);
  assert.match(summary, /^# NLeaks audit summary\n/);
  assert.match(summary, /Verdict: HOLD — Fix these before you launch\./);
  assert.match(summary, /Findings: 1 total \(0 critical, 1 high, 0 medium, 0 low\)/);
  assert.match(summary, /Coverage: 3\/6 categories checked/);
  assert.match(summary, /Incomplete categories: 3 of 6 \(skipped or partly checked\)/);

  for (const secret of [
    'secretreportid123',
    'acme/private-customer-repo',
    'private-customer-repo',
    'top-secret-admin',
    'src/internal/top-secret',
    'auth-secret-finding',
    'leaks customer records',
    'No schema files found',
  ]) {
    assert.equal(summary.includes(secret), false, `summary should not contain ${secret}`);
  }
  assert.equal(summary.includes('http'), false, 'summary should not contain URLs');
});

test('redacted summary covers zero-finding partial reports without naming the target', () => {
  const report = buildReport({
    id: 'partial1234567',
    kind: 'repo',
    target: 'acme/quiet-app',
    source: 'github',
    meta: { repoName: 'acme/quiet-app' },
    raw: {
      auth: { findings: [], stats: { filesChecked: 1, routesChecked: 1 } },
      keys: { findings: [], stats: { filesScanned: 1 } },
      exposure: { skipped: true, skipReason: 'Needs live URL', stats: {} },
      code: { findings: [], stats: { filesChecked: 1 } },
      database: { findings: [], stats: { tables: 1, foreignKeys: 0 } },
      forms: { findings: [], stats: { filesChecked: 1, forms: 0, webhooks: 0 } },
    },
  });
  const summary = reportToSummary(report);
  assert.match(summary, /Verdict: CLEAR SO FAR/);
  assert.match(summary, /Findings: 0 total \(0 critical, 0 high, 0 medium, 0 low\)/);
  assert.match(summary, /Coverage: 5\/6 categories checked/);
  assert.equal(summary.includes('quiet-app'), false);
  assert.equal(summary.includes('partial1234567'), false);
  assert.equal(summary.includes('Needs live URL'), false);
});

// ---------------------------------------------------------------------------
// ZIP decompression hardening
// ---------------------------------------------------------------------------

function zipWithForgedZeroUncompressedSize(files, forgedName) {
  const zip = new AdmZip();
  for (const [name, text] of Object.entries(files)) zip.addFile(name, Buffer.from(text, 'utf8'));
  const buffer = zip.toBuffer();
  const wanted = Buffer.from(forgedName, 'utf8');

  for (let i = 0; i + 46 <= buffer.length; i += 1) {
    const sig = buffer.readUInt32LE(i);
    if (sig === 0x02014b50) {
      const nameLen = buffer.readUInt16LE(i + 28);
      if (buffer.subarray(i + 46, i + 46 + nameLen).equals(wanted)) {
        buffer.writeUInt32LE(0, i + 24); // central directory uncompressed size
      }
    } else if (sig === 0x04034b50) {
      const nameLen = buffer.readUInt16LE(i + 26);
      if (buffer.subarray(i + 30, i + 30 + nameLen).equals(wanted)) {
        buffer.writeUInt32LE(0, i + 22); // local header uncompressed size
      }
    }
  }
  return buffer;
}

test('ZIP loader skips entries whose compressed bytes claim to inflate to zero bytes', async () => {
  const forged = zipWithForgedZeroUncompressedSize({
    'package.json': JSON.stringify({ name: 'forged-entry-app', dependencies: { lodash: '^4.17.21' } }),
    'src/app.ts': 'export const ok = true;\n',
  }, 'package.json');

  const repo = await loadRepoFromZip(forged, { archiveName: 'forged.zip' });
  const paths = repo.files.map((file) => file.path);
  assert.ok(paths.includes('src/app.ts'));
  assert.equal(paths.includes('package.json'), false, 'the forged zero-size entry should be skipped without inflating it');
  assert.equal(repo.meta.projectKeySource, 'structure');
});

test('ZIP loader drops traversal, absolute, and drive-letter entry paths', async () => {
  const zip = new AdmZip();
  zip.addFile('package.json', Buffer.from(JSON.stringify({ name: 'traversal-test' }), 'utf8'));
  zip.addFile('src/safe.ts', Buffer.from('export const safe = true;\n', 'utf8'));
  // AdmZip sanitizes names passed to addFile, so write the raw malicious names back afterward.
  const rawEntries = [
    ['../../escape.ts', 'export const evil = 1;\n'],
    ['/etc/passwd', 'root:x:0:0\n'],
    ['C:/Windows/win.ini', '[fonts]\n'],
    ['src\\..\\..\\win.ts', 'export const evil = 2;\n'],
  ];
  rawEntries.forEach(([name, text], index) => {
    const entry = zip.addFile(`raw-${index}.txt`, Buffer.from(text, 'utf8'));
    entry.entryName = name;
  });
  const repo = await loadRepoFromZip(zip.toBuffer(), { archiveName: 'traversal.zip' });
  const paths = repo.files.map((file) => file.path);
  assert.ok(paths.includes('package.json'));
  assert.ok(paths.includes('src/safe.ts'));
  for (const bad of ['escape.ts', 'etc/passwd', 'Windows/win.ini', 'win.ts']) {
    assert.equal(paths.some((p) => p.endsWith(bad) || p.includes('..')), false, `${bad} should not be loaded`);
  }
  assert.equal(paths.some((p) => p.startsWith('/') || /^[A-Za-z]:/.test(p)), false);
});

test('ZIP loader rejects archives with too many entries', async () => {
  const zip = new AdmZip();
  for (let i = 0; i < 20001; i += 1) zip.addFile(`f${i}.ts`, Buffer.from('x'));
  await assert.rejects(
    () => loadRepoFromZip(zip.toBuffer(), { archiveName: 'many.zip' }),
    (error) => error.code === 'ENLEAKS_BAD_ZIP' && /too many files/i.test(error.message),
  );
});

test('ZIP loader still handles a normal zip with an empty file', async () => {
  const zip = new AdmZip();
  zip.addFile('package.json', Buffer.from(JSON.stringify({ name: 'empty-file-app' }), 'utf8'));
  zip.addFile('src/empty.txt', Buffer.alloc(0));
  zip.addFile('src/app.ts', Buffer.from('export const ok = true;\n', 'utf8'));
  const repo = await loadRepoFromZip(zip.toBuffer(), { archiveName: 'normal.zip' });
  const paths = repo.files.map((file) => file.path);
  assert.ok(paths.includes('package.json'));
  assert.ok(paths.includes('src/app.ts'));
  assert.equal(paths.includes('src/empty.txt'), false);
});
