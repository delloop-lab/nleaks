import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import multer from 'multer';
import { openDatabase } from './db.js';
import { ADMIN_PAGE_HTML, ADMIN_PAGE_JS } from './admin-page.js';
import { buildDemoReport } from './demo.js';
import { reportToMarkdown, reportToSummary } from './markdown.js';
import { reportToPdf } from './pdf.js';
import { MAX_DOWNLOAD_BYTES } from './scanner/repo.js';
import { NLeaksFetchError } from './scanner/safe-fetch.js';
import { normalizeReport, runAudit } from './scanner/index.js';
import { InputError, classifyTarget, cleanUploadName, looksLikeZip } from './target.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENV_FILE = path.join(__dirname, '..', '.env');
if (fs.existsSync(ENV_FILE) && typeof process.loadEnvFile === 'function') {
  process.loadEnvFile(ENV_FILE);
}
const DIST_DIR = path.join(__dirname, '..', 'dist');
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const MAX_UPLOAD_BYTES = MAX_DOWNLOAD_BYTES;
const MAX_CONCURRENT = Math.max(1, Number(process.env.NLEAKS_CONCURRENCY) || 2);
const MAX_QUEUE = 40;
// Uploads wait in memory until a scan slot opens; cap total queued zip bytes so a burst of
// large uploads cannot exhaust the process.
const MAX_PENDING_UPLOAD_BYTES = Math.max(0.000001, Number(process.env.NLEAKS_MAX_PENDING_UPLOAD_MB) || 220) * 1024 * 1024;
const MAX_RATE_KEYS = 10000;
const BETA_MODE = /^(1|true|yes|on)$/i.test(String(process.env.NLEAKS_BETA_MODE ?? '').trim());
const DAILY_SCAN_LIMIT = Math.max(0, Math.floor(Number(process.env.NLEAKS_DAILY_SCAN_LIMIT) || 0));
const BETA_REPO_MESSAGE = 'The hosted beta supports live URL scans only. GitHub repo and .zip scans are available when you self-host NLeaks, or when the full hosted version opens.';
const BETA_UPLOAD_MESSAGE = 'The hosted beta supports live URL scans only. .zip uploads are available when you self-host NLeaks, or when the full hosted version opens.';
const DAILY_LIMIT_MESSAGE = 'The hosted beta has reached its scan limit for today. Try again tomorrow, or self-host NLeaks for unlimited scans.';
const PIXEL_GIF = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
const VISIT_HASH_SALT = process.env.NLEAKS_VISIT_SALT || 'nleaks-visits-v1';
const PIXEL_ENABLED = !/^(0|false|off|no)$/i.test(String(process.env.NLEAKS_PIXEL ?? '').trim());
const PIXEL_SOURCES = new Set(['app', 'waitlist']);
const PIXEL_PAGES = new Set(['home', 'scan', 'demo', 'waitlist', 'other']);
const PIXEL_HEADERS = {
  'Content-Type': 'image/gif',
  'Content-Length': String(PIXEL_GIF.length),
  'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
  Pragma: 'no-cache',
  Expires: '0',
};
const STATS_TOKEN = String(process.env.NLEAKS_STATS_TOKEN ?? '').trim();

function visitHash(ip) {
  return crypto.createHmac('sha256', VISIT_HASH_SALT).update(String(ip || 'unknown')).digest('hex').slice(0, 16);
}

function statsTokenMatches(candidate) {
  if (!STATS_TOKEN || typeof candidate !== 'string' || !candidate) return false;
  const expected = Buffer.from(STATS_TOKEN);
  const supplied = Buffer.from(candidate);
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}

function bearerToken(req) {
  const match = /^Bearer\s+(.+)$/i.exec(String(req.get('authorization') ?? '').trim());
  return match ? match[1].trim() : '';
}

function startOfUtcDayIso(now = new Date()) {
  const start = new Date(now);
  start.setUTCHours(0, 0, 0, 0);
  return start.toISOString();
}

function assertDailyCapacity() {
  if (DAILY_SCAN_LIMIT <= 0) return;
  if (db.countScansSince(startOfUtcDayIso()) >= DAILY_SCAN_LIMIT) {
    throw new InputError(DAILY_LIMIT_MESSAGE, 503);
  }
}

const db = openDatabase();
db.markInterrupted();

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

const ID_PATTERN = /^[A-Za-z0-9_-]{8,40}$/;

function newScanId() {
  return crypto.randomBytes(12).toString('base64url');
}

// ---------------------------------------------------------------------------
// Simple in-memory sliding-window rate limit for scan creation
// ---------------------------------------------------------------------------

function createRateLimiter({ windowMs, max }) {
  const hits = new Map();
  const timer = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, times] of hits) {
      const fresh = times.filter((time) => time > cutoff);
      if (fresh.length === 0) hits.delete(key);
      else hits.set(key, fresh);
    }
  }, Math.min(windowMs, 60_000));
  timer.unref?.();
  return (req, res, next) => {
    const key = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const cutoff = now - windowMs;
    if (!hits.has(key) && hits.size >= MAX_RATE_KEYS) {
      for (const [entryKey, entryTimes] of hits) {
        if (!entryTimes.some((time) => time > cutoff)) hits.delete(entryKey);
      }
      if (hits.size >= MAX_RATE_KEYS) {
        const oldest = hits.keys().next().value;
        if (oldest !== undefined) hits.delete(oldest);
      }
    }
    const times = (hits.get(key) ?? []).filter((time) => time > cutoff);
    if (times.length >= max) {
      const retryAfter = Math.max(1, Math.ceil((times[0] + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({ error: `You’re scanning quickly. Wait ${Math.ceil(retryAfter / 60)} minute${Math.ceil(retryAfter / 60) === 1 ? '' : 's'} and try again.` });
    }
    times.push(now);
    hits.set(key, times);
    next();
  };
}

const scanLimiter = createRateLimiter({
  windowMs: Math.max(10_000, Number(process.env.NLEAKS_RATE_WINDOW_MS) || 10 * 60 * 1000),
  max: Math.max(1, Number(process.env.NLEAKS_RATE_MAX) || 20),
});

// ---------------------------------------------------------------------------
// Scan queue
// ---------------------------------------------------------------------------

/** @type {Map<string, {target:string, kind:'site'|'repo', source:string, zipBuffer?:Buffer}>} */
const jobs = new Map();
const queue = [];
let active = 0;
let pendingUploadBytes = 0;

function assertEnqueueCapacity(zipBytes = 0) {
  if (queue.length >= MAX_QUEUE) {
    throw new InputError('NLeaks is busy right now. Wait a minute and try again.', 503);
  }
  if (zipBytes > 0 && pendingUploadBytes + zipBytes > MAX_PENDING_UPLOAD_BYTES) {
    throw new InputError('NLeaks has too many large uploads waiting right now. Wait a minute and try again.', 503);
  }
}

function enqueue(job) {
  assertEnqueueCapacity(job.zipBuffer?.length ?? 0);
  if (job.zipBuffer) pendingUploadBytes += job.zipBuffer.length;
  jobs.set(job.id, job);
  queue.push(job.id);
  pump();
}

function pump() {
  while (active < MAX_CONCURRENT && queue.length > 0) {
    const id = queue.shift();
    active += 1;
    runScan(id)
      .catch((error) => {
        console.error(`[nleaks] scan ${id} crashed:`, error);
      })
      .finally(() => {
        active -= 1;
        pump();
      });
  }
}

async function runScan(id) {
  const job = jobs.get(id);
  jobs.delete(id);
  if (!job) return;
  if (job.zipBuffer) pendingUploadBytes = Math.max(0, pendingUploadBytes - job.zipBuffer.length);
  const row = db.getScan(id);
  if (!row) return;
  const createdAt = row.created_at;

  try {
    db.updateProgress(id, 'running', 'prepare', 'Starting the audit…', 3);
    const loadPrevious = (info = {}) => {
      const previousRow = db.getPreviousCompleted({
        target: info.target ?? job.target,
        kind: job.kind,
        excludeId: id,
        projectKey: info.projectKey ?? null,
      });
      if (!previousRow?.report_json) return null;
      try {
        return { ...JSON.parse(previousRow.report_json), id: previousRow.id, createdAt: previousRow.completed_at ?? previousRow.created_at };
      } catch {
        return null;
      }
    };
    // Zip scans look up history after the archive is read, using its project fingerprint.
    const previousReport = job.source === 'zip' ? null : loadPrevious();
    const report = await runAudit({
      id,
      target: job.target,
      kind: job.kind,
      source: job.source,
      zipBuffer: job.zipBuffer,
      createdAt,
      previousReport,
      findPrevious: job.source === 'zip' ? loadPrevious : null,
      update: (stage, detail, percent) => {
        db.updateProgress(id, 'running', stage, detail, percent);
      },
    });
    report.source = job.source;
    db.completeScan(id, report, new Date().toISOString(), report.durationMs);
  } catch (error) {
    const message = error instanceof NLeaksFetchError
      ? error.message
      : 'Something went wrong during the audit. Try again — if it keeps failing, the target may be blocking automated checks.';
    if (!(error instanceof NLeaksFetchError)) console.error(`[nleaks] scan ${id} failed:`, error);
    db.failScan(id, message, new Date().toISOString());
  }
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

function trustProxySetting(value) {
  if (value == null) return false;
  const trimmed = String(value).trim();
  if (!trimmed || /^(false|0|off|no)$/i.test(trimmed)) return false;
  if (/^(true|on|yes)$/i.test(trimmed)) return true;
  if (/^\d+$/.test(trimmed)) return Number(trimmed);
  return trimmed;
}

const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ');

const app = express();
app.disable('x-powered-by');
// Only trust X-Forwarded-For when explicitly configured for a reverse proxy. Trusting it
// by default would let direct clients spoof their IP and bypass the rate limiter.
app.set('trust proxy', trustProxySetting(process.env.NLEAKS_TRUST_PROXY));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
  next();
});

const api = express.Router();
api.use(express.json({ limit: '16kb' }));

api.get('/health', (req, res) => {
  res.json({ ok: true, name: 'nleaks', active, queued: queue.length });
});

api.get('/pixel.gif', (req, res) => {
  if (PIXEL_ENABLED) {
    try {
      const rawSource = String(req.query.source ?? '').trim().toLowerCase();
      const rawPage = String(req.query.page ?? '').trim().toLowerCase();
      const source = PIXEL_SOURCES.has(rawSource) ? rawSource : 'other';
      const page = PIXEL_PAGES.has(rawPage) ? rawPage : 'other';
      db.recordPageView({
        source,
        page,
        visitorHash: visitHash(req.ip || req.socket?.remoteAddress || 'unknown'),
      });
    } catch (error) {
      // A visit counter must never stop a page from loading.
      console.error('[nleaks] visit pixel failed to record:', error);
    }
  }
  res.writeHead(200, PIXEL_HEADERS);
  res.end(PIXEL_GIF);
});

api.get('/stats', (req, res) => {
  if (!STATS_TOKEN) {
    return res.status(503).json({ error: 'Visit statistics are not enabled. Set NLEAKS_STATS_TOKEN on the server.' });
  }
  if (!statsTokenMatches(bearerToken(req))) {
    res.setHeader('WWW-Authenticate', 'Bearer realm="nleaks-stats"');
    return res.status(401).json({ error: 'Enter the stats token to view visits and scans.' });
  }
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    generatedAt: new Date().toISOString(),
    visits: db.pageViewStats(),
    scans: db.scanStats(),
  });
});

api.post('/scans', scanLimiter, (req, res, next) => {
  try {
    const parsed = classifyTarget(req.body?.target);
    if (BETA_MODE && parsed.kind === 'repo') {
      throw new InputError(BETA_REPO_MESSAGE, 403);
    }
    assertDailyCapacity();
    assertEnqueueCapacity();
    const id = newScanId();
    const createdAt = new Date().toISOString();
    db.createScan({ id, target: parsed.target, kind: parsed.kind, source: parsed.source, createdAt });
    enqueue({ id, target: parsed.target, kind: parsed.kind, source: parsed.source });
    res.status(202).json({ id, status: 'queued' });
  } catch (error) {
    next(error);
  }
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES, files: 1, fields: 4, fieldSize: 4 * 1024 },
});

api.post('/scans/upload',
  (req, res, next) => {
    if (!BETA_MODE) return next();
    return next(new InputError(BETA_UPLOAD_MESSAGE, 403));
  },
  (req, res, next) => {
    try {
      assertDailyCapacity();
      next();
    } catch (error) {
      next(error);
    }
  },
  scanLimiter,
  (req, res, next) => {
  upload.single('file')(req, res, (error) => {
    if (error) {
      if (error instanceof multer.MulterError) {
        if (error.code === 'LIMIT_FILE_SIZE') {
          return next(new InputError('That .zip is larger than 55 MB. Remove node_modules and build folders, then try again.'));
        }
        return next(new InputError('Upload one .zip file of your repository (without node_modules).'));
      }
      return next(new InputError('That upload could not be read. Try sending the .zip again.'));
    }
    try {
      const buffer = req.file?.buffer;
      if (!req.file || !buffer || buffer.length === 0) {
        throw new InputError('Choose a .zip file of your repository first.');
      }
      if (!looksLikeZip(buffer)) {
        throw new InputError('That file is not a .zip archive. Zip your repo folder (skip node_modules) and upload the .zip.');
      }
      const target = cleanUploadName(req.file.originalname);
      assertEnqueueCapacity(buffer.length);
      assertDailyCapacity();
      const id = newScanId();
      const createdAt = new Date().toISOString();
      db.createScan({ id, target, kind: 'repo', source: 'zip', createdAt });
      enqueue({ id, target, kind: 'repo', source: 'zip', zipBuffer: buffer });
      res.status(202).json({ id, status: 'queued' });
    } catch (uploadError) {
      next(uploadError);
    }
  });
  },
);

function parseEvents(raw) {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((event) => event && typeof event.detail === 'string');
  } catch {
    return [];
  }
}

function publicScan(row) {
  return {
    id: row.id,
    status: row.status,
    stage: row.stage,
    detail: row.detail,
    percent: row.percent,
    events: parseEvents(row.events_json),
    target: row.target,
    kind: row.kind,
    source: row.source,
    createdAt: row.created_at,
    completedAt: row.completed_at,
    durationMs: row.duration_ms,
    error: row.error || undefined,
  };
}

api.get('/scans/:id', (req, res) => {
  const { id } = req.params;
  if (id === 'demo') {
    const report = buildDemoReport();
    return res.json({
      id: 'demo',
      status: 'complete',
      stage: 'done',
      detail: 'Audit complete.',
      percent: 100,
      events: [],
      target: report.target,
      kind: report.kind,
      source: report.source,
      createdAt: report.createdAt,
      completedAt: report.createdAt,
      durationMs: report.durationMs,
      report,
    });
  }
  if (!ID_PATTERN.test(id)) {
    return res.status(404).json({ error: 'That report does not exist. Check the link, or run a new scan.' });
  }
  const row = db.getScan(id);
  if (!row) {
    return res.status(404).json({ error: 'That report does not exist. Check the link, or run a new scan.' });
  }
  const payload = publicScan(row);
  if (row.status === 'complete' && row.report_json) {
    try {
      payload.report = normalizeReport(JSON.parse(row.report_json));
    } catch {
      payload.status = 'error';
      payload.error = 'That report could not be read. Run the scan again.';
    }
  }
  res.setHeader('Cache-Control', 'no-store');
  res.json(payload);
});

function loadStoredReport(id) {
  if (id === 'demo') return buildDemoReport();
  if (!ID_PATTERN.test(id)) return null;
  const row = db.getScan(id);
  if (row?.status !== 'complete' || !row.report_json) return null;
  try {
    return normalizeReport(JSON.parse(row.report_json));
  } catch {
    return null;
  }
}

api.get('/scans/:id/export.md', (req, res) => {
  const { id } = req.params;
  const report = loadStoredReport(id);
  if (!report) {
    return res.status(404).type('text/plain').send('That report does not exist, or the scan has not finished yet.');
  }
  const origin = `${req.protocol}://${req.get('host')}`;
  const markdown = reportToMarkdown(report, { origin });
  const filename = id === 'demo' ? 'nleaks-demo-report.md' : `nleaks-report-${id}.md`;
  res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('Cache-Control', 'no-store');
  res.send(markdown);
});

api.get('/scans/:id/export.pdf', async (req, res, next) => {
  const { id } = req.params;
  const report = loadStoredReport(id);
  if (!report) {
    return res.status(404).type('text/plain').send('That report does not exist, or the scan has not finished yet.');
  }
  const origin = `${req.protocol}://${req.get('host')}`;
  const filename = id === 'demo' ? 'nleaks-demo-report.pdf' : `nleaks-report-${id}.pdf`;
  try {
    const pdf = await reportToPdf(report, { origin });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Content-Length', String(pdf.length));
    res.setHeader('Cache-Control', 'no-store');
    res.send(pdf);
  } catch (error) {
    next(error);
  }
});

api.get('/scans/:id/summary', (req, res) => {
  const { id } = req.params;
  const report = loadStoredReport(id);
  if (!report) {
    return res.status(404).type('text/plain').send('That report does not exist, or the scan has not finished yet.');
  }
  res.setHeader('Cache-Control', 'no-store');
  res.type('text/plain; charset=utf-8').send(reportToSummary(report));
});

api.use((req, res) => {
  res.status(404).json({ error: 'Not found.' });
});

app.use('/api', api);

app.get('/admin', (req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.type('html').send(ADMIN_PAGE_HTML);
});

app.get('/admin.js', (req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.type('application/javascript; charset=utf-8').send(ADMIN_PAGE_JS);
});

// ---------------------------------------------------------------------------
// Static frontend (built with Vite) + SPA fallback
// ---------------------------------------------------------------------------

const indexHtmlPath = path.join(DIST_DIR, 'index.html');
app.use(express.static(DIST_DIR, {
  index: false,
  setHeaders(res, filePath) {
    if (filePath.includes(`${path.sep}assets${path.sep}`)) {
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    }
  },
}));

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  // A missing asset should be a real 404, not the app shell.
  if (req.path.startsWith('/assets/') || /\.[a-z0-9]{2,8}$/i.test(req.path)) {
    return res.status(404).type('text/plain').send('Not found.');
  }
  if (!fs.existsSync(indexHtmlPath)) {
    return res.status(503).type('text/plain').send('The NLeaks frontend has not been built yet. Run "npm run build" (or use "npm run dev" while developing).');
  }
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(indexHtmlPath);
});

// Central error handler for API routes.
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error instanceof InputError) {
    return res.status(error.status).json({ error: error.message });
  }
  if (error?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'That request body was not valid JSON.' });
  }
  if (error?.type === 'entity.too.large') {
    return res.status(413).json({ error: 'That request is too large.' });
  }
  console.error('[nleaks] request failed:', error);
  const status = Number.isInteger(error?.status) && error.status >= 400 && error.status < 600 ? error.status : 500;
  res.status(status).json({ error: 'Something went wrong on our side. Try again in a moment.' });
});

const server = app.listen(PORT, HOST, () => {
  console.log(`\n  NLeaks pre-launch auditor`);
  console.log(`  → http://localhost:${PORT}\n`);
});

function shutdown() {
  server.close(() => {
    try {
      db.close();
    } catch {
      // already closed
    }
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 2500).unref?.();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

export { app, server };
