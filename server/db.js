import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_DB_PATH = path.join(__dirname, '..', 'data', 'nleaks.db');

export function openDatabase(dbPath = process.env.NLEAKS_DB_PATH || DEFAULT_DB_PATH) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA busy_timeout = 3000;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      target TEXT NOT NULL,
      kind TEXT NOT NULL,
      source TEXT,
      status TEXT NOT NULL,
      stage TEXT,
      detail TEXT,
      percent INTEGER NOT NULL DEFAULT 0,
      events_json TEXT NOT NULL DEFAULT '[]',
      report_json TEXT,
      error TEXT,
      created_at TEXT NOT NULL,
      completed_at TEXT,
      duration_ms INTEGER,
      project_key TEXT
    );
  `);

  // Older databases were created before the ordered event log and project fingerprint existed.
  const columns = db.prepare('PRAGMA table_info(scans)').all();
  if (!columns.some((column) => column.name === 'events_json')) {
    db.exec("ALTER TABLE scans ADD COLUMN events_json TEXT NOT NULL DEFAULT '[]'");
  }
  if (!columns.some((column) => column.name === 'project_key')) {
    db.exec('ALTER TABLE scans ADD COLUMN project_key TEXT');
  }
  db.exec('CREATE INDEX IF NOT EXISTS idx_scans_project_key ON scans(project_key, kind, status)');
  db.exec(`
    CREATE TABLE IF NOT EXISTS page_views (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source TEXT NOT NULL,
      page TEXT NOT NULL,
      visitor_hash TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_page_views_created_at ON page_views(created_at);
  `);

  const MAX_EVENTS = 300;
  const clampPercent = (value) => Math.max(0, Math.min(100, Math.round(Number(value) || 0)));
  const cleanDetail = (value) => String(value ?? '').replace(/\s+/g, ' ').trim().slice(0, 280);

  function readEvents(row) {
    if (!row?.events_json) return [];
    try {
      const parsed = JSON.parse(row.events_json);
      if (!Array.isArray(parsed)) return [];
      return parsed
        .filter((event) => event && typeof event.detail === 'string')
        .slice(-MAX_EVENTS);
    } catch {
      return [];
    }
  }

  function withEvent(events, stage, detail, percent, at = new Date().toISOString()) {
    const text = cleanDetail(detail);
    if (!text) return events;
    const last = events[events.length - 1];
    if (last && last.detail === text && last.stage === stage) return events;
    return [...events, { stage: stage || '', detail: text, percent: clampPercent(percent), at }].slice(-MAX_EVENTS);
  }

  const stmt = {
    insert: db.prepare(`
      INSERT INTO scans (id, target, kind, source, status, stage, detail, percent, events_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `),
    updateProgress: db.prepare('UPDATE scans SET status = ?, stage = ?, detail = ?, percent = ?, events_json = ? WHERE id = ?'),
    complete: db.prepare(`
      UPDATE scans SET status = 'complete', stage = 'done', detail = ?, percent = 100, events_json = ?,
        report_json = ?, error = NULL, completed_at = ?, duration_ms = ?, project_key = ? WHERE id = ?
    `),
    fail: db.prepare(`
      UPDATE scans SET status = 'error', stage = 'error', detail = ?, events_json = ?, error = ?, completed_at = ? WHERE id = ?
    `),
    get: db.prepare('SELECT * FROM scans WHERE id = ?'),
    countSince: db.prepare('SELECT COUNT(*) AS count FROM scans WHERE created_at >= ?'),
    previousComplete: db.prepare(`
      SELECT id, target, kind, source, report_json, created_at, completed_at
      FROM scans
      WHERE status = 'complete' AND kind = ? AND target = ? AND id != ? AND report_json IS NOT NULL
      ORDER BY completed_at DESC, created_at DESC
      LIMIT 1
    `),
    previousCompleteByKey: db.prepare(`
      SELECT id, target, kind, source, report_json, created_at, completed_at
      FROM scans
      WHERE status = 'complete' AND kind = ? AND project_key = ? AND id != ? AND report_json IS NOT NULL
      ORDER BY completed_at DESC, created_at DESC
      LIMIT 1
    `),
    interrupt: db.prepare(`
      UPDATE scans SET status = 'error', stage = 'error', detail = ?, error = ?, completed_at = ?
      WHERE status IN ('queued', 'running')
    `),
    upsert: db.prepare(`
      INSERT INTO scans (id, target, kind, source, status, stage, detail, percent, report_json, created_at, completed_at, duration_ms, project_key)
      VALUES (?, ?, ?, ?, 'complete', 'done', ?, 100, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        target = excluded.target, kind = excluded.kind, source = excluded.source, status = 'complete',
        stage = 'done', detail = excluded.detail, percent = 100, report_json = excluded.report_json,
        created_at = excluded.created_at, completed_at = excluded.completed_at, duration_ms = excluded.duration_ms,
        project_key = excluded.project_key
    `),
    insertPageView: db.prepare(`
      INSERT INTO page_views (source, page, visitor_hash, created_at)
      VALUES (?, ?, ?, ?)
    `),
    pageViewTotals: db.prepare(`
      SELECT COUNT(*) AS views, COUNT(DISTINCT visitor_hash) AS unique_visitors
      FROM page_views
    `),
    pageViewsBySource: db.prepare(`
      SELECT source, page, COUNT(*) AS views, COUNT(DISTINCT visitor_hash) AS unique_visitors
      FROM page_views
      GROUP BY source, page
      ORDER BY source, page
    `),
    scanTotals: db.prepare('SELECT COUNT(*) AS total FROM scans'),
    scansByStatus: db.prepare(`
      SELECT status, COUNT(*) AS count
      FROM scans
      GROUP BY status
      ORDER BY status
    `),
  };

  return {
    raw: db,
    createScan({ id, target, kind, source, createdAt }) {
      const events = withEvent([], 'queued', 'Waiting for a free slot…', 0, createdAt);
      stmt.insert.run(id, target, kind, source ?? null, 'queued', 'queued', 'Waiting for a free slot…', 0, JSON.stringify(events), createdAt);
    },
    updateProgress(id, status, stage, detail, percent) {
      const row = stmt.get.get(id);
      if (!row) return;
      const nextPercent = percent == null || Number.isNaN(Number(percent)) ? row.percent : clampPercent(percent);
      const events = withEvent(readEvents(row), stage, detail, nextPercent);
      stmt.updateProgress.run(status, stage, cleanDetail(detail) || row.detail, nextPercent, JSON.stringify(events), id);
    },
    completeScan(id, report, completedAt, durationMs) {
      const row = stmt.get.get(id);
      const events = withEvent(readEvents(row), 'done', 'Audit complete. Your report is ready.', 100, completedAt);
      stmt.complete.run('Audit complete.', JSON.stringify(events), JSON.stringify(report), completedAt, durationMs, report?.meta?.projectKey ?? null, id);
    },
    failScan(id, message, completedAt) {
      const row = stmt.get.get(id);
      const events = withEvent(readEvents(row), 'error', message, row?.percent ?? 0, completedAt);
      stmt.fail.run(message, JSON.stringify(events), message, completedAt, id);
    },
    markInterrupted() {
      stmt.interrupt.run(
        'This scan was interrupted when the server restarted. Run it again.',
        'This scan was interrupted when the server restarted. Run it again.',
        new Date().toISOString(),
      );
    },
    getScan(id) {
      return stmt.get.get(id) ?? null;
    },
    countScansSince(sinceIso) {
      const row = stmt.countSince.get(sinceIso);
      return Number(row?.count ?? 0);
    },
    getPreviousCompleted({ target, kind, excludeId, projectKey = null } = {}) {
      // Prefer the project fingerprint so a renamed archive still compares against its history;
      // fall back to the stored target (legacy scans have no project_key).
      if (projectKey) {
        const byKey = stmt.previousCompleteByKey.get(kind, projectKey, excludeId);
        if (byKey) return byKey;
      }
      return stmt.previousComplete.get(kind, target, excludeId) ?? null;
    },
    upsertScan({ id, target, kind, source, report, createdAt, completedAt, durationMs }) {
      stmt.upsert.run(
        id,
        target,
        kind,
        source ?? null,
        'Audit complete.',
        JSON.stringify(report),
        createdAt,
        completedAt,
        durationMs,
        report?.meta?.projectKey ?? null,
      );
    },
    recordPageView({ source, page, visitorHash = null, createdAt = new Date().toISOString() }) {
      stmt.insertPageView.run(source, page, visitorHash, createdAt);
    },
    pageViewStats() {
      const totals = stmt.pageViewTotals.get();
      return {
        views: Number(totals?.views ?? 0),
        uniqueVisitors: Number(totals?.unique_visitors ?? 0),
        bySource: stmt.pageViewsBySource.all().map((row) => ({
          source: row.source,
          page: row.page,
          views: Number(row.views ?? 0),
          uniqueVisitors: Number(row.unique_visitors ?? 0),
        })),
      };
    },
    scanStats() {
      const totals = stmt.scanTotals.get();
      return {
        total: Number(totals?.total ?? 0),
        byStatus: stmt.scansByStatus.all().map((row) => ({
          status: row.status,
          count: Number(row.count ?? 0),
        })),
      };
    },
    close() {
      db.close();
    },
  };
}
