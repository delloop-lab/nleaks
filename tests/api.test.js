import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { STRIPE_MIDDLE, STRIPE_RAW, buildLeakyZip } from './fixtures.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function startServer(extraEnv = {}) {
  const port = await getFreePort();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nleaks-api-'));
  const child = spawn(process.execPath, ['server/index.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      NLEAKS_DB_PATH: path.join(dir, 'test.db'),
      NLEAKS_RATE_MAX: '1000',
      NLEAKS_ALLOW_PRIVATE: 'true',
      NLEAKS_CONCURRENCY: '2',
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  child.stdout.on('data', (chunk) => { logs += chunk; });
  child.stderr.on('data', (chunk) => { logs += chunk; });
  const base = `http://127.0.0.1:${port}`;

  const deadline = Date.now() + 15000;
  let up = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`server exited early (${child.exitCode}):\n${logs}`);
    try {
      const res = await fetch(`${base}/api/health`);
      if (res.ok) {
        up = true;
        break;
      }
    } catch {
      // not listening yet
    }
    await sleep(120);
  }
  if (!up) {
    child.kill();
    throw new Error(`server did not start in time:\n${logs}`);
  }

  return {
    base,
    child,
    logs: () => logs,
    async stop() {
      if (child.exitCode === null) {
        child.kill();
        await Promise.race([once(child, 'exit'), sleep(4000)]);
        if (child.exitCode === null) child.kill('SIGKILL');
      }
      await fs.promises.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
    },
  };
}

async function postScan(base, target) {
  return fetch(`${base}/api/scans`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target }),
  });
}

async function waitForScan(base, id, timeoutMs = 20000) {
  const started = Date.now();
  const seenStages = new Set();
  while (Date.now() - started < timeoutMs) {
    const res = await fetch(`${base}/api/scans/${id}`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const data = await res.json();
    if (data.stage) seenStages.add(data.stage);
    if (data.status === 'complete' || data.status === 'error') {
      return { data, seenStages, elapsedMs: Date.now() - started };
    }
    await sleep(120);
  }
  throw new Error(`scan ${id} did not finish within ${timeoutMs} ms`);
}

async function withFixtureServer(handler, run) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    return await run(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

let main;
let fixtureMethods = [];

before(async () => {
  main = await startServer();
});

after(async () => {
  if (main) await main.stop();
});

// ---------------------------------------------------------------------------
// Health, validation, security headers
// ---------------------------------------------------------------------------

test('GET /api/health reports the service with safe headers', async () => {
  const res = await fetch(`${main.base}/api/health`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
  assert.equal(res.headers.get('x-powered-by'), null);
  const csp = res.headers.get('content-security-policy') ?? '';
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.name, 'nleaks');
  assert.equal(typeof data.active, 'number');
  assert.equal(typeof data.queued, 'number');
});

test('POST /api/scans rejects missing, malformed, and non-http targets with 400 JSON', async () => {
  const cases = [
    [{}, /Paste your live URL/i],
    [{ target: '' }, /Paste your live URL/i],
    [{ target: 'ftp://example.com' }, /Only http and https/i],
    [{ target: 'https://github.com/octocat' }, /owner and a repository/i],
    [{ target: 'https://github.com/octocat/Hello-World/blob/master/README.md' }, /main GitHub repository link/i],
    [{ target: 'https://user:pass@example.com' }, /username or password/i],
  ];
  for (const [body, pattern] of cases) {
    const res = await fetch(`${main.base}/api/scans`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    assert.equal(res.status, 400, `expected 400 for ${JSON.stringify(body)}`);
    const data = await res.json();
    assert.match(data.error, pattern);
  }

  const malformed = await fetch(`${main.base}/api/scans`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{"target": ',
  });
  assert.equal(malformed.status, 400);
  assert.match((await malformed.json()).error, /not valid JSON/i);
});

test('unknown API routes and unknown scan ids return JSON 404s', async () => {
  for (const url of ['/api/nope', '/api/scans/not-a-real-id', '/api/scans/ab', '/api/scans/%20%20']) {
    const res = await fetch(`${main.base}${url}`);
    assert.equal(res.status, 404, `${url} should be 404`);
    assert.match(res.headers.get('content-type'), /application\/json/);
    const data = await res.json();
    assert.ok(data.error);
  }
  const exportMissing = await fetch(`${main.base}/api/scans/unknownscan123/export.md`);
  assert.equal(exportMissing.status, 404);
  assert.match(await exportMissing.text(), /does not exist/);
  const summaryMissing = await fetch(`${main.base}/api/scans/unknownscan123/summary`);
  assert.equal(summaryMissing.status, 404);
  assert.match(await summaryMissing.text(), /does not exist/);
});

// ---------------------------------------------------------------------------
// Demo report
// ---------------------------------------------------------------------------

test('GET /api/scans/demo returns the sample report and its Markdown export', async () => {
  const res = await fetch(`${main.base}/api/scans/demo`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.id, 'demo');
  assert.equal(data.status, 'complete');
  assert.equal(data.percent, 100);
  assert.equal(data.report.id, 'demo');
  assert.equal(data.report.demo, true);
  assert.equal(data.report.verdict.stamp, 'HOLD');
  assert.equal(data.report.categories.length, 6);
  assert.deepEqual(data.report.categories.map((category) => category.id), ['auth', 'keys', 'exposure', 'code', 'database', 'forms']);
  assert.ok(data.report.findings.length >= 8);
  assert.ok(data.report.categories.every((category) => category.findings.length > 0));

  const md = await fetch(`${main.base}/api/scans/demo/export.md`);
  assert.equal(md.status, 200);
  assert.match(md.headers.get('content-type'), /text\/markdown; charset=utf-8/);
  assert.match(md.headers.get('content-disposition'), /attachment; filename="nleaks-demo-report\.md"/);
  const body = await md.text();
  assert.ok(body.startsWith('# NLeaks pre-launch audit'));
  assert.match(body, /This is the sample report/);
  assert.match(body, /## What NLeaks checked/);
  assert.equal(/sk_live_[A-Za-z0-9]{12,}/.test(body), false);

  const summary = await fetch(`${main.base}/api/scans/demo/summary`);
  assert.equal(summary.status, 200);
  assert.match(summary.headers.get('content-type'), /text\/plain/);
  assert.equal(summary.headers.get('cache-control'), 'no-store');
  const summaryText = await summary.text();
  assert.match(summaryText, /Verdict: HOLD — Don’t launch yet\./);
  assert.match(summaryText, /Findings: \d+ total \(/);
  assert.match(summaryText, /Coverage: 6\/6 categories checked/);
  assert.equal(summaryText.includes(data.report.target), false, 'the summary must not reveal the target');
  assert.equal(summaryText.includes(data.report.findings[0].title), false, 'the summary must not reveal findings');
  assert.equal(summaryText.includes('demo'), false, 'the summary must not include the report id');
});

test('zip upload with a renamed archive compares by project fingerprint and warns about the rename', async () => {
  const zipBytes = buildLeakyZip();
  const uploadZip = async (name) => {
    const form = new FormData();
    form.append('file', new Blob([zipBytes], { type: 'application/zip' }), name);
    const res = await fetch(`${main.base}/api/scans/upload`, { method: 'POST', body: form });
    assert.equal(res.status, 202);
    const { id } = await res.json();
    const { data } = await waitForScan(main.base, id);
    assert.equal(data.status, 'complete', `scan failed: ${data.error}`);
    return data;
  };

  const first = await uploadZip('notes-first.zip');
  assert.equal(first.target, 'notes-first.zip');
  assert.equal(first.report.meta.projectKeySource, 'package-name');
  assert.match(first.report.meta.projectKey, /^pkg:[0-9a-f]{16}$/);

  const second = await uploadZip('notes-renamed.zip');
  assert.equal(second.target, 'notes-renamed.zip');
  assert.equal(second.report.meta.projectKey, first.report.meta.projectKey);
  assert.equal(second.report.comparison.available, true);
  assert.deepEqual(second.report.comparison.archiveRenamed, { from: 'notes-first.zip', to: 'notes-renamed.zip' });
  assert.equal(second.report.comparison.newCount, 0);
  assert.equal(second.report.comparison.existingCount, 6);
  assert.equal(second.report.comparison.resolvedCount, 0);

  const md = await (await fetch(`${main.base}/api/scans/${second.id}/export.md`)).text();
  assert.match(md, /\*\*Archive name changed:\*\* matched the previous scan by project fingerprint \(`notes-first\.zip` → `notes-renamed\.zip`\)\./);

  const summaryRes = await fetch(`${main.base}/api/scans/${second.id}/summary`);
  assert.equal(summaryRes.status, 200);
  const summary = await summaryRes.text();
  assert.match(summary, /Verdict: HOLD — Don’t launch yet\./);
  assert.match(summary, /Findings: 6 total \(2 critical, 4 high, 0 medium, 0 low\)/);
  assert.match(summary, /Coverage: 5\/6 categories checked/);
  for (const secret of [second.id, 'notes-renamed.zip', 'notes-first.zip', 'app/api/notes/route.ts', 'GET /api/notes does not check who is asking']) {
    assert.equal(summary.includes(secret), false, `summary should not contain ${secret}`);
  }
});

// ---------------------------------------------------------------------------
// Zip upload flow (the headline feature)
// ---------------------------------------------------------------------------

test('upload validation: missing file and non-zip files are rejected with helpful messages', async () => {
  const empty = new FormData();
  empty.append('note', 'no file attached');
  const missing = await fetch(`${main.base}/api/scans/upload`, { method: 'POST', body: empty });
  assert.equal(missing.status, 400);
  assert.match((await missing.json()).error, /Choose a \.zip file/i);

  const fake = new FormData();
  fake.append('file', new Blob(['this is plain text, not a zip'], { type: 'application/zip' }), 'repo.zip');
  const notZip = await fetch(`${main.base}/api/scans/upload`, { method: 'POST', body: fake });
  assert.equal(notZip.status, 400);
  assert.match((await notZip.json()).error, /not a \.zip archive/i);
});

test('zip upload: scans end to end, returns a masked report, and exports Markdown', async () => {
  const form = new FormData();
  form.append('file', new Blob([buildLeakyZip()], { type: 'application/zip' }), 'notes-app.zip');
  const upload = await fetch(`${main.base}/api/scans/upload`, { method: 'POST', body: form });
  assert.equal(upload.status, 202);
  const created = await upload.json();
  assert.match(created.id, /^[A-Za-z0-9_-]{16}$/);
  assert.equal(created.status, 'queued');

  const { data, seenStages } = await waitForScan(main.base, created.id);
  assert.equal(data.status, 'complete', `scan failed: ${data.error}`);
  assert.equal(data.id, created.id);
  assert.equal(data.kind, 'repo');
  assert.equal(data.source, 'zip');
  assert.equal(data.target, 'notes-app.zip');
  assert.equal(data.stage, 'done');
  assert.equal(data.percent, 100);
  assert.ok(data.durationMs >= 0);
  assert.equal(data.error, undefined);
  assert.ok(seenStages.has('done'));

  const { report } = data;
  assert.equal(report.id, created.id);
  assert.equal(report.kind, 'repo');
  assert.equal(report.source, 'zip');
  assert.equal(report.verdict.status, 'not-ready');
  assert.equal(report.verdict.stamp, 'HOLD');
  assert.equal(report.verdict.headline, 'Don’t launch yet.');
  assert.deepEqual(report.counts, { critical: 2, high: 4, medium: 0, low: 0, total: 6 });
  assert.equal(report.findings.length, 6);
  assert.equal(report.meta.repoName, 'notes-app.zip');
  assert.equal(report.meta.fileCount, 8);
  assert.equal(report.meta.source, 'zip');

  // The ordered event log shows every stage of the audit, including the final step.
  assert.ok(Array.isArray(data.events));
  const eventDetails = data.events.map((event) => event.detail);
  assert.ok(eventDetails.length >= 8, `expected a detailed event log, got ${eventDetails.length}`);
  assert.ok(eventDetails.some((detail) => /Reading your \.zip archive/.test(detail)));
  assert.ok(eventDetails.some((detail) => /Auth read \d+ API route handler/.test(detail)));
  assert.ok(eventDetails.some((detail) => /Key scan read \d+ files/.test(detail)));
  assert.ok(eventDetails.some((detail) => /Form & webhook scan read/.test(detail)));
  assert.ok(eventDetails.some((detail) => /Audit complete/.test(detail)));
  assert.ok(data.events.every((event) => event.stage && event.detail && Number.isInteger(event.percent)));

  const byId = Object.fromEntries(report.categories.map((category) => [category.id, category]));
  assert.deepEqual(report.categories.map((category) => category.id), ['auth', 'keys', 'exposure', 'code', 'database', 'forms']);
  assert.deepEqual(report.categories.map((category) => category.status), ['fail', 'fail', 'skipped', 'pass', 'fail', 'fail']);
  assert.equal(byId.exposure.skippedReason.length > 20, true);
  assert.equal(byId.exposure.findings.length, 0);
  assert.equal(byId.code.findings.length, 0);
  assert.ok(byId.auth.findings.some((finding) => finding.title === 'GET /api/notes does not check who is asking'));
  assert.ok(byId.auth.findings.some((finding) => /Row Level Security/.test(finding.title)));
  assert.ok(byId.keys.findings.some((finding) => /Stripe live secret key/i.test(finding.title)));
  assert.equal(byId.database.findings[0].title, 'Note.authorId has no database index');
  assert.ok(byId.forms.findings.some((finding) => /says “sent” even when the request fails/.test(finding.title)));
  assert.ok(byId.forms.findings.some((finding) => finding.title === 'Your webhook accepts requests from anyone'));
  assert.ok(byId.auth.checks.length > 0);
  assert.ok(byId.keys.checks.length > 0);
  assert.ok(byId.database.checks.length > 0);
  assert.ok(byId.forms.checks.length > 0);

  // The API response and the export never contain the raw key — only the masked snippet.
  const raw = JSON.stringify(data);
  assert.equal(raw.includes(STRIPE_RAW), false);
  assert.equal(raw.includes(STRIPE_MIDDLE), false);
  assert.ok(raw.includes('sk_liv••••••••••cdef'));

  const md = await fetch(`${main.base}/api/scans/${created.id}/export.md`);
  assert.equal(md.status, 200);
  assert.match(md.headers.get('content-type'), /text\/markdown; charset=utf-8/);
  assert.equal(md.headers.get('content-disposition'), `attachment; filename="nleaks-report-${created.id}.md"`);
  const markdown = await md.text();
  assert.ok(markdown.startsWith('# NLeaks pre-launch audit'));
  assert.match(markdown, /## Verdict: HOLD — Don’t launch yet\./);
  assert.match(markdown, /### 01 · Access & auth — ISSUES/);
  assert.match(markdown, /## What NLeaks checked/);
  assert.match(markdown, /#### 1\. \[HIGH\] GET \/api\/notes does not check who is asking/);
  assert.match(markdown, new RegExp(`/scan/${created.id}`));
  assert.match(markdown, /\*\*Took:\*\* (\d+ ms|\d+\.\d s)/);
  assert.equal(markdown.includes(STRIPE_RAW), false);
  assert.equal(markdown.includes(STRIPE_MIDDLE), false);
  assert.ok(markdown.includes('sk_liv••••••••••cdef'));
});

// ---------------------------------------------------------------------------
// Live URL flow
// ---------------------------------------------------------------------------

test('live URL scan: a leaky local site is audited read-only and reported honestly', async () => {
  fixtureMethods = [];
  let base;
  await withFixtureServer((req, res) => {
    fixtureMethods.push(req.method);
    const url = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html lang="en"><head><title>API Fixture Site</title></head><body>
        <h1>Fixture</h1>
        <script>window.__KEY = "${STRIPE_RAW}";</script>
        <form action="/api/contact" method="post"><input name="email" type="email" required><button type="submit">Send</button></form>
      </body></html>`);
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/users') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify([{ id: 1, name: 'Ada', email: 'ada@example.com' }]));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/.env') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`STRIPE_SECRET_KEY=${STRIPE_RAW}\nAPP_SECRET=realsecretpw12345\n`);
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  }, async (fixtureBase) => {
    base = fixtureBase;
    const start = await postScan(main.base, base);
    assert.equal(start.status, 202);
    const { id, status } = await start.json();
    assert.equal(status, 'queued');

    const { data } = await waitForScan(main.base, id);
    assert.equal(data.status, 'complete', `live scan failed: ${data.error}`);
    assert.equal(data.kind, 'site');
    assert.equal(data.source, 'url');
    assert.equal(data.target, `${base}/`);
    const { report } = data;
    assert.equal(report.kind, 'site');
    assert.equal(report.verdict.status, 'not-ready');
    assert.equal(report.verdict.stamp, 'HOLD');
    assert.equal(report.meta.finalUrl, `${base}/`);
    assert.equal(report.meta.pageTitle, 'API Fixture Site');

    const byId = Object.fromEntries(report.categories.map((category) => [category.id, category]));
    assert.equal(byId.auth.status, 'fail');
    assert.ok(byId.auth.findings.some((finding) => finding.title === 'Your user list is open to anyone'));
    assert.equal(byId.keys.status, 'fail');
    assert.ok(byId.keys.findings.some((finding) => finding.title === 'Your .env file is public'));
    assert.equal(byId.database.status, 'skipped');
    assert.ok(byId.database.skippedReason.length > 20);
    assert.equal(byId.database.findings.length, 0);
    assert.equal(byId.forms.status, 'fail');
    assert.ok(byId.forms.findings.some((finding) => /submits to a URL that returns 404/.test(finding.title)));

    // Every read-only interaction is logged in order, not just the latest status.
    assert.ok(Array.isArray(data.events));
    const details = data.events.map((event) => event.detail);
    assert.ok(details.length >= 25, `expected every probe to be logged, got ${details.length}`);
    assert.ok(details.some((detail) => /^GET \/ → 200 OK · HTML/.test(detail)), 'homepage request');
    assert.ok(details.some((detail) => /^GET \/api\/users → 200 OK · private data exposed!/.test(detail)), 'open API probe');
    assert.ok(details.some((detail) => /^GET \/api\/orders → 404$/.test(detail)), 'protected or missing API probe');
    assert.ok(details.some((detail) => /^GET \/.env → 200 OK · env file readable!/.test(detail)), '.env probe hit');
    assert.ok(details.some((detail) => /^GET \/\.git\/config → 404$/.test(detail)), '.git probe');
    assert.ok(details.some((detail) => /^OPTIONS \/api\/contact → 404 · form endpoint missing!/.test(detail)), 'form action probe');
    assert.ok(details.some((detail) => /Email DNS checks skipped/.test(detail)), 'skipped DNS is explained');
    assert.ok(details.some((detail) => /Audit complete/.test(detail)), 'completion event');
    assert.ok(data.events.every((event) => event.stage && event.detail && Number.isInteger(event.percent)));
    const homeIndex = details.findIndex((detail) => /^GET \/ →/.test(detail));
    const usersIndex = details.findIndex((detail) => /^GET \/api\/users →/.test(detail));
    assert.ok(homeIndex >= 0 && usersIndex > homeIndex, 'events stay in the order the work happened');

    const raw = JSON.stringify(report);
    assert.equal(raw.includes(STRIPE_RAW), false);
    assert.equal(raw.includes(STRIPE_MIDDLE), false);
    assert.equal(raw.includes('ada@example.com'), false);
    assert.equal(JSON.stringify(data.events).includes(STRIPE_RAW), false, 'the event log never carries secret values or private data');
    assert.deepEqual(fixtureMethods.filter((method) => method !== 'GET' && method !== 'OPTIONS'), []);
  });
});

test('live URL scan: an unreachable target ends in a clear error state', async () => {
  // Reserve a port, then close it so connections are refused.
  const closedPort = await getFreePort();
  const start = await postScan(main.base, `http://127.0.0.1:${closedPort}/`);
  assert.equal(start.status, 202);
  const { id } = await start.json();
  const { data } = await waitForScan(main.base, id);
  assert.equal(data.status, 'error');
  assert.equal(data.stage, 'error');
  assert.ok(data.error);
  assert.match(data.error, /Could not reach that site|took too long|private or local/i);
  assert.equal(data.report, undefined);

  // The failed scan's export is a 404 rather than an empty file.
  const md = await fetch(`${main.base}/api/scans/${id}/export.md`);
  assert.equal(md.status, 404);
});

// ---------------------------------------------------------------------------
// Rate limiting (separate instance with a low limit)
// ---------------------------------------------------------------------------

test('scan creation is rate limited per IP with 429 and Retry-After, and spoofed X-Forwarded-For is ignored by default', async () => {
  const limited = await startServer({ NLEAKS_RATE_MAX: '2' });
  try {
    const withSpoofedIp = (ip) => fetch(`${limited.base}/api/scans`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip },
      body: JSON.stringify({ target: '' }),
    });
    const first = await withSpoofedIp('203.0.113.10');
    const second = await withSpoofedIp('203.0.113.11');
    assert.equal(first.status, 400);
    assert.equal(second.status, 400);

    const third = await withSpoofedIp('203.0.113.12');
    assert.equal(third.status, 429);
    const retryAfter = Number(third.headers.get('retry-after'));
    assert.ok(Number.isFinite(retryAfter) && retryAfter >= 1);
    assert.match((await third.json()).error, /scanning quickly/i);

    // Health checks are not rate limited.
    const health = await fetch(`${limited.base}/api/health`);
    assert.equal(health.status, 200);
  } finally {
    await limited.stop();
  }
});

test('upload queue cap rejects excess pending zip bytes with 503', async () => {
  const capped = await startServer({ NLEAKS_MAX_PENDING_UPLOAD_MB: '0.000001' });
  try {
    const form = new FormData();
    form.append('file', new Blob([buildLeakyZip()], { type: 'application/zip' }), 'notes.zip');
    const res = await fetch(`${capped.base}/api/scans/upload`, { method: 'POST', body: form });
    assert.equal(res.status, 503);
    assert.match((await res.json()).error, /large uploads/i);
  } finally {
    await capped.stop();
  }
});

// ---------------------------------------------------------------------------
// Static frontend + SPA fallback
// ---------------------------------------------------------------------------

test('the built frontend is served, SPA routes fall back to index.html, and missing assets 404', async () => {
  const home = await fetch(`${main.base}/`);
  assert.equal(home.status, 200);
  assert.match(home.headers.get('content-type'), /text\/html/);
  const html = await home.text();
  assert.ok(html.includes('<div id="root"></div>'));
  assert.ok(html.includes('asset'));

  for (const route of ['/demo', '/scan/abc123', '/some/unknown/page']) {
    const res = await fetch(`${main.base}${route}`);
    assert.equal(res.status, 200, `${route} should serve the SPA shell`);
    assert.match(await res.text(), /<div id="root"><\/div>/);
  }

  for (const missing of ['/assets/definitely-missing-file.js', '/assets/missing.css', '/favicon-missing.png']) {
    const res = await fetch(`${main.base}${missing}`);
    assert.equal(res.status, 404, `${missing} should 404`);
    const text = await res.text();
    assert.match(text, /Not found\./);
    assert.equal(text.includes('<div id="root">'), false);
  }

  const logo = await fetch(`${main.base}/long_logo.png`);
  assert.equal(logo.status, 200);
  assert.match(logo.headers.get('content-type'), /image\/png/);
  const logoBytes = Buffer.from(await logo.arrayBuffer());
  assert.ok(logoBytes.length > 1000);
});
