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
import { openDatabase } from '../server/db.js';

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nleaks-pixel-'));
  const dbPath = path.join(dir, 'test.db');
  const child = spawn(process.execPath, ['server/index.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      NLEAKS_DB_PATH: dbPath,
      NLEAKS_RATE_MAX: '1000',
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

test('database records page views and reports totals by source and page', () => {
  const db = openDatabase(':memory:');
  try {
    const at = '2026-12-31T00:00:00.000Z';
    db.recordPageView({ source: 'app', page: 'home', visitorHash: 'aaa', createdAt: at });
    db.recordPageView({ source: 'app', page: 'home', visitorHash: 'bbb', createdAt: at });
    db.recordPageView({ source: 'waitlist', page: 'waitlist', visitorHash: 'aaa', createdAt: at });

    const stats = db.pageViewStats();
    assert.equal(stats.views, 3);
    assert.equal(stats.uniqueVisitors, 2);
    assert.deepEqual(stats.bySource, [
      { source: 'app', page: 'home', views: 2, uniqueVisitors: 2 },
      { source: 'waitlist', page: 'waitlist', views: 1, uniqueVisitors: 1 },
    ]);
  } finally {
    db.close();
  }
});

test('waitlist embeds the hosted pixel URL', () => {
  const html = fs.readFileSync(path.join(ROOT, 'waitlist', 'index.html'), 'utf8');
  assert.match(
    html,
    /src="https:\/\/nleaks-bh-3c01bc548661997373c72695\.pages\.dev\/api\/pixel\.gif\?source=waitlist&amp;page=waitlist"/,
  );
});

test('pixel endpoint returns a non-cached 1x1 GIF and logs sanitized visits without raw IPs', async () => {
  const server = await startServer({ NLEAKS_TRUST_PROXY: '1' });
  try {
    const hit = async (query, ip) => {
      const res = await fetch(`${server.base}/api/pixel.gif?${query}`, { headers: { 'X-Forwarded-For': ip } });
      const body = Buffer.from(await res.arrayBuffer());
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('content-type'), 'image/gif');
      assert.match(res.headers.get('cache-control') ?? '', /no-store/);
      assert.equal(Number(res.headers.get('content-length')), body.length);
      assert.ok(body.length > 20 && body.length < 100);
      assert.equal(body.subarray(0, 6).toString('ascii'), 'GIF89a');
    };

    await hit('source=app&page=home', '203.0.113.10');
    await hit('source=app&page=home', '203.0.113.11');
    await hit('source=app&page=demo', '203.0.113.10');
    await hit('source=waitlist&page=waitlist', '203.0.113.20');
    await hit('source=evil&page=%3Cscript%3E', '203.0.113.10');

    const reader = new DatabaseSync(server.dbPath, { readOnly: true });
    try {
      const rows = reader.prepare('SELECT source, page, visitor_hash FROM page_views ORDER BY id').all();
      assert.equal(rows.length, 5);
      assert.deepEqual(rows.map((row) => `${row.source}/${row.page}`), [
        'app/home',
        'app/home',
        'app/demo',
        'waitlist/waitlist',
        'other/other',
      ]);
      for (const row of rows) {
        assert.match(row.visitor_hash, /^[0-9a-f]{16}$/);
        assert.equal(row.visitor_hash.includes('203.0.113'), false);
      }
      assert.equal(rows[0].visitor_hash, rows[2].visitor_hash);
      assert.notEqual(rows[0].visitor_hash, rows[1].visitor_hash);
    } finally {
      reader.close();
    }

    const stats = spawn(process.execPath, ['scripts/stats.js'], {
      cwd: ROOT,
      env: { ...process.env, NLEAKS_DB_PATH: server.dbPath },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    stats.stdout.on('data', (chunk) => { stdout += chunk; });
    stats.stderr.on('data', (chunk) => { stderr += chunk; });
    const [code] = await once(stats, 'exit');
    assert.equal(code, 0, stderr);
    assert.match(stdout, /Page views: 5 total · 3 approximate unique visitors/);
    assert.match(stdout, /app \/ home: 2 views · 2 unique/);
    assert.match(stdout, /waitlist \/ waitlist: 1 view · 1 unique/);
    assert.match(stdout, /Scans made: 0/);
  } finally {
    await server.stop();
  }
});
