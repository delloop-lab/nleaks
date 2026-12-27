import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import AdmZip from 'adm-zip';
import { scanHygiene } from '../server/scanner/hygiene.js';
import { scanGitHistory } from '../server/scanner/history.js';
import {
  createRepo,
  isArtifactPath,
  isGitHistoryPath,
  isIgnoredRepoPath,
  loadRepoFromDirectory,
  loadRepoFromZip,
  shouldIgnoreFile,
} from '../server/scanner/repo.js';
import { STRIPE_RAW } from './fixtures.js';

// ---------------------------------------------------------------------------
// Hygiene: artifacts, agent configs, weak .gitignore
// ---------------------------------------------------------------------------

test('live credentials in agent/MCP/editor configs are flagged as critical and the raw value never appears', () => {
  const repo = createRepo([
    {
      path: '.cursor/mcp.json',
      text: `{\n  "mcpServers": {\n    "github": {\n      "command": "npx",\n      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "${STRIPE_RAW}" }\n    }\n  }\n}\n`,
    },
    {
      path: '.claude/settings.local.json',
      text: `{\n  "env": { "OPENAI_API_KEY": "${STRIPE_RAW}extra" }\n}\n`,
    },
    {
      path: '.vscode/settings.json',
      text: `{\n  "github.token": "\${GITHUB_TOKEN}",\n  "editor.tabSize": 2\n}\n`,
    },
    { path: 'src/app.ts', text: 'export const app = true;' },
  ]);
  const result = scanHygiene(repo.files);
  const configFindings = result.findings.filter((finding) => finding.id.startsWith('keys-agent-config-'));
  assert.equal(configFindings.length, 2);
  assert.equal(result.stats.editorConfigsChecked, 3);
  assert.equal(result.stats.editorConfigsWithSecrets, 2);
  assert.deepEqual([...result.secretConfigPaths].sort(), ['.claude/settings.local.json', '.cursor/mcp.json']);

  for (const finding of configFindings) {
    assert.equal(finding.category, 'keys');
    assert.equal(finding.severity, 'critical');
    assert.match(finding.title, /AI\/MCP editor config contains a live credential|editor config contains a live credential/);
    assert.ok(finding.evidence.snippet.includes('values hidden'));
    assert.ok(finding.blastRadius.length > 30);
    assert.equal(finding.playbook.length, 3);
    assert.ok(finding.fixPrompt.startsWith('Fix only this NLeaks finding.'));
  }
  assert.equal(JSON.stringify(result).includes(STRIPE_RAW), false, 'raw secret values must never be serialized');
  assert.match(result.checks[0], /Checked 3 editor\/MCP config files for embedded tokens; 2 contained credentials\./);
});

test('SQLite dumps in the repo are flagged, with higher severity inside public/deployed folders', () => {
  const repo = createRepo([
    { path: 'data/app.sqlite', buffer: Buffer.alloc(4096, 1) },
    { path: 'public/uploads/users.db', buffer: Buffer.alloc(8192, 2) },
    { path: 'src/app.ts', text: 'export const app = true;' },
  ]);
  const result = scanHygiene(repo.files);
  const dumps = result.findings.filter((finding) => finding.id.startsWith('keys-local-sqlite-'));
  assert.equal(dumps.length, 2);
  assert.equal(result.stats.sqliteDumps, 2);

  const publicDump = dumps.find((finding) => finding.evidence.file === 'public/uploads/users.db');
  assert.equal(publicDump.severity, 'high');
  assert.match(publicDump.title, /ships in your public files/);
  assert.match(publicDump.what, /8 KB/);
  assert.match(publicDump.fixCode, /\*\.sqlite/);
  assert.equal(publicDump.playbook.length, 3);

  const localDump = dumps.find((finding) => finding.evidence.file === 'data/app.sqlite');
  assert.equal(localDump.severity, 'medium');
  assert.match(localDump.title, /committed to the repo/);
  assert.ok(localDump.blastRadius.includes('repo or archive access'));
});

test('OS junk files are reported as one low-severity hygiene finding', () => {
  const repo = createRepo([
    { path: '.DS_Store', buffer: Buffer.alloc(32, 1) },
    { path: 'src/Thumbs.db', buffer: Buffer.alloc(64, 2) },
    { path: 'public/desktop.ini', buffer: Buffer.alloc(16, 3) },
    { path: 'src/app.ts', text: 'export const app = true;' },
  ]);
  const result = scanHygiene(repo.files);
  const junk = result.findings.filter((finding) => finding.id.startsWith('keys-os-junk-'));
  assert.equal(junk.length, 1);
  assert.equal(junk[0].severity, 'low');
  assert.match(junk[0].title, /Finder and Explorer junk files/);
  assert.match(junk[0].what, /3 operating-system metadata files/);
  assert.equal(result.stats.osJunkFiles, 3);
  assert.ok(junk[0].evidence.snippet.includes('.DS_Store'));
});

test('a weak .gitignore is flagged for missing env files, dependencies, OS junk, and local databases', () => {
  const repo = createRepo([
    { path: '.gitignore', text: '# deps\nnode_modules/\n' },
    { path: 'src/app.ts', text: 'export const app = true;' },
  ]);
  const result = scanHygiene(repo.files);
  const weak = result.findings.find((finding) => finding.id.startsWith('keys-gitignore-weak-'));
  assert.ok(weak);
  assert.equal(weak.severity, 'medium');
  assert.match(weak.what, /`\.env`/);
  assert.match(weak.what, /`\.env\.local`/);
  assert.match(weak.what, /`\.DS_Store`/);
  assert.match(weak.what, /`\*\.sqlite \/ \*\.db`/);
  assert.equal(weak.what.includes('`node_modules`'), false);
  assert.equal(result.stats.gitignore, 'present');
  assert.equal(result.stats.gitignoreWeak, true);
  assert.deepEqual(result.stats.gitignoreMissing, ['.env', '.env.local', '.DS_Store', '*.sqlite / *.db']);
  assert.match(weak.blastRadius, /git add \./);
});

test('a complete .gitignore passes, and a missing .gitignore is noted without adding a finding', () => {
  const complete = createRepo([
    { path: '.gitignore', text: '.env\n.env.*\n!.env.example\nnode_modules/\n.DS_Store\n*.sqlite\n*.db\n' },
    { path: 'src/app.ts', text: 'export const app = true;' },
  ]);
  const ok = scanHygiene(complete.files);
  assert.equal(ok.findings.filter((finding) => finding.id.startsWith('keys-gitignore-weak-')).length, 0);
  assert.equal(ok.stats.gitignore, 'present');
  assert.equal(ok.stats.gitignoreWeak, false);

  const missing = createRepo([{ path: 'src/app.ts', text: 'export const app = true;' }]);
  const note = scanHygiene(missing.files);
  assert.equal(note.stats.gitignore, 'missing');
  assert.ok(note.checks.some((check) => /No root \.gitignore was present to review\./.test(check)));
  assert.equal(note.findings.some((finding) => finding.id.startsWith('keys-gitignore-weak-')), false);
});

// ---------------------------------------------------------------------------
// Repo loaders: artifacts, lockfiles, and Git history paths
// ---------------------------------------------------------------------------

test('ignore helpers keep lockfiles and artifacts, and still skip node_modules and .git internals', () => {
  for (const name of ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock']) {
    assert.equal(shouldIgnoreFile(name), false, `${name} should be loaded`);
    assert.equal(isIgnoredRepoPath(name), false);
  }
  for (const artifact of ['.DS_Store', 'src/.DS_Store', 'Thumbs.db', 'data/app.sqlite', 'data/app.db', 'data/app.db-wal']) {
    assert.equal(isArtifactPath(artifact), true, `${artifact} is an artifact`);
    assert.equal(shouldIgnoreFile(artifact), false);
    assert.equal(isIgnoredRepoPath(artifact), false);
  }
  assert.equal(isArtifactPath('src/app.ts'), false);

  assert.equal(isIgnoredRepoPath('.git/config'), true);
  assert.equal(isIgnoredRepoPath('.git/HEAD'), true);
  assert.equal(isIgnoredRepoPath('node_modules/next/index.js'), true);
  assert.equal(isIgnoredRepoPath('dist/app.js'), true);
  assert.equal(shouldIgnoreFile('debug.log'), true);
  assert.equal(shouldIgnoreFile('logo.png'), true);
  assert.equal(shouldIgnoreFile('src/app.ts'), false);

  assert.equal(isGitHistoryPath('.git/logs/HEAD'), true);
  assert.equal(isGitHistoryPath('.git/logs/refs/heads/main'), true);
  assert.equal(isGitHistoryPath('.git/COMMIT_EDITMSG'), true);
  assert.equal(isGitHistoryPath('.git/ORIG_HEAD'), true);
  assert.equal(isGitHistoryPath(`.git/objects/ab/${'a'.repeat(38)}`), true);
  assert.equal(isGitHistoryPath('.git/objects/pack/.nleaks-packed'), true);
  assert.equal(isGitHistoryPath('.git/objects/pack/pack-123.pack'), false);
  assert.equal(isGitHistoryPath('.git/config'), false);
});

test('createRepo keeps lockfiles and turns SQLite/OS junk into artifact entries with sizes', () => {
  const repo = createRepo([
    { path: 'package-lock.json', text: '{"lockfileVersion":3,"packages":{}}' },
    { path: 'data/app.sqlite', buffer: Buffer.alloc(2048, 7) },
    { path: '.DS_Store', buffer: Buffer.alloc(96, 1) },
    { path: '.vscode/mcp.json', text: '{"mcpServers":{}}' },
    { path: 'node_modules/pkg/index.js', text: 'module.exports = 1;' },
    { path: '.git/config', text: '[core]\n' },
    { path: 'src/app.ts', text: 'export const app = true;' },
  ]);
  const paths = repo.files.map((file) => file.path).sort();
  assert.deepEqual(paths, ['.DS_Store', '.vscode/mcp.json', 'data/app.sqlite', 'package-lock.json', 'src/app.ts']);
  const byPath = Object.fromEntries(repo.files.map((file) => [file.path, file]));
  assert.equal(byPath['data/app.sqlite'].kind, 'artifact');
  assert.equal(byPath['data/app.sqlite'].artifactSize, 2048);
  assert.match(byPath['data/app.sqlite'].text, /Artifact file/);
  assert.equal(byPath['.DS_Store'].artifactSize, 96);
  assert.equal(byPath['package-lock.json'].kind, 'json');
  assert.equal(byPath['.vscode/mcp.json'].isTest, false);
});

function gitBlob(text) {
  return zlib.deflateSync(Buffer.from(`blob ${Buffer.byteLength(text)}\0${text}`, 'utf8'));
}

test('ZIP loader decodes loose Git objects, keeps reflogs, marks packed history, and loads artifacts and lockfiles', async () => {
  const objectSha = 'a'.repeat(38);
  const traceObjectSha = 'e'.repeat(38);
  const zip = new AdmZip();
  zip.addFile(`.git/objects/ab/${objectSha}`, gitBlob(`export const key = "${STRIPE_RAW}";\n`));
  zip.addFile(`.git/objects/ef/${traceObjectSha}`, gitBlob('export const harmless = 1;\n'));
  zip.addFile('.git/objects/pack/pack-1234567890abcdef.pack', Buffer.from('PACK-DATA'));
  zip.addFile('.git/logs/HEAD', Buffer.from(`0000000000000000000000000000000000000000 ${'1'.repeat(40)} Ada <ada@example.com> 1700000000 +0000\tcommit: add keys\n`));
  zip.addFile('.git/config', Buffer.from('[core]\n'));
  zip.addFile('data/app.sqlite', Buffer.alloc(4096, 5));
  zip.addFile('.DS_Store', Buffer.alloc(128, 1));
  zip.addFile('package-lock.json', Buffer.from(JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodahs': { version: '4.17.21' } } })));
  zip.addFile('node_modules/next/index.js', Buffer.from('module.exports = 1;'));
  zip.addFile('src/app.ts', Buffer.from('export const app = true;'));

  const repo = await loadRepoFromZip(zip.toBuffer());
  const paths = repo.files.map((file) => file.path).sort();
  assert.ok(paths.includes(`.git/objects/ab/${objectSha}`));
  assert.ok(paths.includes(`.git/objects/ef/${traceObjectSha}`), 'harmless loose objects are decoded too so history checks can count them');
  assert.ok(paths.includes('.git/objects/pack/.nleaks-packed'));
  assert.ok(paths.includes('.git/logs/HEAD'));
  assert.ok(paths.includes('data/app.sqlite'));
  assert.ok(paths.includes('.DS_Store'));
  assert.ok(paths.includes('package-lock.json'));
  assert.ok(paths.includes('src/app.ts'));
  assert.equal(paths.includes('.git/config'), false);
  assert.equal(paths.some((file) => file.startsWith('node_modules/')), false);
  assert.equal(paths.includes('.git/objects/pack/pack-1234567890abcdef.pack'), false, 'raw pack files are replaced by a marker');

  const object = repo.files.find((file) => file.path === `.git/objects/ab/${objectSha}`);
  assert.match(object.text, /^GITOBJ:blob\n/);
  assert.ok(object.text.includes(STRIPE_RAW));

  const history = scanGitHistory(repo.files);
  assert.equal(history.stats.gitObjects, 2);
  assert.equal(history.stats.blobs, 2);
  assert.equal(history.stats.packedHistory, true);
  assert.equal(history.stats.historicalSecrets, 1);
  assert.equal(history.findings.length, 1);
  assert.equal(history.findings[0].category, 'keys');
  assert.equal(history.findings[0].evidence.file, `.git/objects/ab/${objectSha}`);
  assert.equal(JSON.stringify(history).includes(STRIPE_RAW), false);
});

test('directory loader reads .git history from disk and applies the same artifact and lockfile rules', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'nleaks-loader-test-'));
  try {
    const objectSha = 'f'.repeat(38);
    const write = async (rel, data) => {
      const absolute = path.join(root, ...rel.split('/'));
      await fs.mkdir(path.dirname(absolute), { recursive: true });
      await fs.writeFile(absolute, data);
    };
    await write(`.git/objects/ff/${objectSha}`, gitBlob(`export const key = "${STRIPE_RAW}";\n`));
    await write('.git/logs/HEAD', `0000000000000000000000000000000000000000 ${'2'.repeat(40)} Ada <ada@example.com> 1700000000 +0000\tcommit: init\n`);
    await write('.git/objects/pack/pack-abcdef.pack', Buffer.from('PACK'));
    await write('.git/config', '[core]\n');
    await write('data/app.sqlite', Buffer.alloc(1024, 3));
    await write('.DS_Store', Buffer.alloc(64, 1));
    await write('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: {} }));
    await write('node_modules/pkg/index.js', 'module.exports = 1;');
    await write('src/app.ts', 'export const app = true;');

    const repo = await loadRepoFromDirectory(root);
    const paths = repo.files.map((file) => file.path).sort();
    assert.ok(paths.includes(`.git/objects/ff/${objectSha}`));
    assert.ok(paths.includes('.git/logs/HEAD'));
    assert.ok(paths.includes('.git/objects/pack/.nleaks-packed'));
    assert.ok(paths.includes('data/app.sqlite'));
    assert.ok(paths.includes('.DS_Store'));
    assert.ok(paths.includes('package-lock.json'));
    assert.ok(paths.includes('src/app.ts'));
    assert.equal(paths.includes('.git/config'), false);
    assert.equal(paths.some((file) => file.startsWith('node_modules/')), false);

    const history = scanGitHistory(repo.files);
    assert.equal(history.stats.gitObjects, 1);
    assert.equal(history.stats.packedHistory, true);
    assert.equal(history.stats.historicalSecrets, 1);
    assert.equal(history.findings[0].severity, 'critical');
    assert.equal(JSON.stringify(history).includes(STRIPE_RAW), false);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
