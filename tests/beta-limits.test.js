import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nleaks-beta-'));
  const child = spawn(process.execPath, ['server/index.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      NLEAKS_DB_PATH: path.join(dir, 'test.db'),
      NLEAKS_RATE_MAX: '1000',
      NLEAKS_ALLOW_PRIVATE: 'true',
      NLEAKS_CONCURRENCY: '1',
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

test('beta mode allows live URL scans only and enforces the global daily scan cap', async () => {
  const server = await startServer({
    NLEAKS_BETA_MODE: '1',
    NLEAKS_DAILY_SCAN_LIMIT: '2',
  });
  try {
    const repoRes = await postScan(server.base, 'https://github.com/octocat/Hello-World');
    assert.equal(repoRes.status, 403);
    const repoBody = await repoRes.json();
    assert.match(repoBody.error, /hosted beta supports live URL scans only/i);

    const form = new FormData();
    form.append('file', new Blob([Buffer.from('PK\u0003\u0004test')]), 'repo.zip');
    const uploadRes = await fetch(`${server.base}/api/scans/upload`, { method: 'POST', body: form });
    assert.equal(uploadRes.status, 403);
    const uploadBody = await uploadRes.json();
    assert.match(uploadBody.error, /zip uploads are available when you self-host/i);

    const first = await postScan(server.base, 'http://127.0.0.1:9');
    assert.equal(first.status, 202);
    const second = await postScan(server.base, 'http://127.0.0.1:9');
    assert.equal(second.status, 202);

    const third = await postScan(server.base, 'http://127.0.0.1:9');
    assert.equal(third.status, 503);
    const thirdBody = await third.json();
    assert.match(thirdBody.error, /reached its scan limit for today/i);

    const health = await fetch(`${server.base}/api/health`);
    assert.equal(health.status, 200);
  } finally {
    await server.stop();
  }
});
