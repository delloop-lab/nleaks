import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDemoReport } from '../server/demo.js';
import { reportToPdf } from '../server/pdf.js';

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

async function startServer() {
  const port = await getFreePort();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nleaks-pdf-'));
  const child = spawn(process.execPath, ['server/index.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      NLEAKS_DB_PATH: path.join(dir, 'test.db'),
      NLEAKS_RATE_MAX: '1000',
      NLEAKS_ALLOW_PRIVATE: 'true',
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

function assertPdf(buffer) {
  assert.ok(Buffer.isBuffer(buffer), 'export should be a Buffer');
  assert.equal(buffer.subarray(0, 5).toString('latin1'), '%PDF-');
  assert.ok(buffer.length > 8000, `PDF looks too small to contain the report (${buffer.length} bytes)`);
  assert.ok(buffer.subarray(-32).toString('latin1').includes('%%EOF'), 'PDF should end cleanly');
}

test('reportToPdf builds a PDF for the sample report and for a clean report', async () => {
  const demo = await reportToPdf(buildDemoReport(), { origin: 'https://nleaks.example' });
  assertPdf(demo);

  const clean = await reportToPdf({
    id: 'clean12345',
    target: 'clean-app.zip',
    kind: 'repo',
    source: 'zip',
    createdAt: '2026-01-01T00:00:00.000Z',
    verdict: {
      status: 'ready',
      stamp: 'CLEAR',
      headline: 'Looks ready to launch.',
      subline: 'No issues found in the checks that ran.',
      coverage: { ran: 6, total: 6, complete: true, skipped: [], partial: [] },
    },
    counts: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
    categories: [
      { id: 'auth', number: '01', name: 'Access & auth', status: 'pass', summary: 'Routes and access rules look guarded.', findings: [] },
    ],
    findings: [],
  });
  assertPdf(clean);
});

test('GET /api/scans/demo/export.pdf downloads the PDF handoff', async () => {
  const res = await fetch(`${main.base}/api/scans/demo/export.pdf`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /^application\/pdf/);
  assert.equal(res.headers.get('content-disposition'), 'attachment; filename="nleaks-demo-report.pdf"');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const buffer = Buffer.from(await res.arrayBuffer());
  assertPdf(buffer);
  assert.equal(Number(res.headers.get('content-length')), buffer.length);

  const missing = await fetch(`${main.base}/api/scans/unknownscan123/export.pdf`);
  assert.equal(missing.status, 404);
  assert.match(await missing.text(), /does not exist/);
});

let main;

before(async () => {
  main = await startServer();
});

after(async () => {
  await main?.stop();
});
