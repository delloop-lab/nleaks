import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const TOKEN = 'beta-stats-token-123';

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nleaks-admin-'));
  const dbPath = path.join(dir, 'test.db');
  const child = spawn(process.execPath, ['server/index.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      NLEAKS_DB_PATH: dbPath,
      NLEAKS_RATE_MAX: '1000',
      NLEAKS_TRUST_PROXY: '1',
      NLEAKS_VISIT_SALT: 'test-visit-salt',
      NLEAKS_STATS_TOKEN: TOKEN,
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
    dbPath,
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

function seedScans(dbPath) {
  const writer = new DatabaseSync(dbPath);
  try {
    writer.exec('PRAGMA busy_timeout = 3000;');
    const insert = writer.prepare(`
      INSERT INTO scans (id, target, kind, source, status, stage, detail, percent, events_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insert.run('scan_complete_1', 'https://example.com', 'site', 'url', 'complete', 'done', 'Audit complete.', 100, '[]', '2026-12-31T00:00:00.000Z');
    insert.run('scan_error_1', 'https://example.org', 'site', 'url', 'error', 'error', 'Scan failed.', 10, '[]', '2026-12-31T00:00:01.000Z');
  } finally {
    writer.close();
  }
}

test('stats endpoint is disabled with a clear message when no token is configured', async () => {
  const server = await startServer({ NLEAKS_STATS_TOKEN: '' });
  try {
    const res = await fetch(`${server.base}/api/stats`, {
      headers: { Authorization: 'Bearer anything' },
    });
    assert.equal(res.status, 503);
    const body = await res.json();
    assert.match(body.error, /NLEAKS_STATS_TOKEN/);
  } finally {
    await server.stop();
  }
});

test('admin page and stats API show beta visits and scans behind a bearer token', async () => {
  const server = await startServer();
  try {
    const hit = async (query, ip) => {
      const res = await fetch(`${server.base}/api/pixel.gif?${query}`, {
        headers: { 'X-Forwarded-For': ip },
      });
      assert.equal(res.status, 200);
      await res.arrayBuffer();
    };

    await hit('source=app&page=home', '203.0.113.10');
    await hit('source=app&page=home', '203.0.113.10');
    await hit('source=app&page=demo', '203.0.113.10');
    await hit('source=waitlist&page=waitlist', '203.0.113.20');
    seedScans(server.dbPath);

    const missing = await fetch(`${server.base}/api/stats`);
    assert.equal(missing.status, 401);
    assert.match(missing.headers.get('www-authenticate') ?? '', /^Bearer/);

    const wrong = await fetch(`${server.base}/api/stats`, {
      headers: { Authorization: 'Bearer wrong-token' },
    });
    assert.equal(wrong.status, 401);

    const queryOnly = await fetch(`${server.base}/api/stats?token=${encodeURIComponent(TOKEN)}`);
    assert.equal(queryOnly.status, 401);

    const res = await fetch(`${server.base}/api/stats`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const body = await res.json();
    assert.ok(typeof body.generatedAt === 'string' && body.generatedAt.length > 0);
    assert.equal(body.visits.views, 4);
    assert.equal(body.visits.uniqueVisitors, 2);
    assert.deepEqual(body.visits.bySource, [
      { source: 'app', page: 'demo', views: 1, uniqueVisitors: 1 },
      { source: 'app', page: 'home', views: 2, uniqueVisitors: 1 },
      { source: 'waitlist', page: 'waitlist', views: 1, uniqueVisitors: 1 },
    ]);
    assert.equal(body.scans.total, 2);
    assert.deepEqual(body.scans.byStatus, [
      { status: 'complete', count: 1 },
      { status: 'error', count: 1 },
    ]);

    const page = await fetch(`${server.base}/admin`);
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-type') ?? '', /^text\/html/);
    assert.match(page.headers.get('content-security-policy') ?? '', /script-src 'self'/);
    const html = await page.text();
    assert.match(html, /<script src="\/admin\.js" defer><\/script>/);
    assert.match(html, /Visits &amp; scans/);
    assert.equal(html.includes(TOKEN), false);

    const script = await fetch(`${server.base}/admin.js`);
    assert.equal(script.status, 200);
    assert.match(script.headers.get('content-type') ?? '', /^application\/javascript/);
    const source = await script.text();
    assert.match(source, /fetch\('\/api\/stats'/);
    assert.match(source, /Authorization/);
    assert.equal(source.includes(TOKEN), false);
  } finally {
    await server.stop();
  }
});
