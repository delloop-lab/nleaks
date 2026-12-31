import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openDatabase } from '../server/db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dbPath = process.env.NLEAKS_DB_PATH || path.join(__dirname, '..', 'data', 'nleaks.db');
const db = openDatabase(dbPath);

try {
  const visits = db.pageViewStats();
  const scansByStatus = db.raw.prepare(`
    SELECT status, COUNT(*) AS count FROM scans GROUP BY status ORDER BY status
  `).all();
  const totalScans = scansByStatus.reduce((sum, row) => sum + Number(row.count ?? 0), 0);

  console.log(`NLeaks stats — ${dbPath}`);
  console.log('');
  console.log(`Page views: ${visits.views} total · ${visits.uniqueVisitors} approximate unique visitors`);
  if (visits.bySource.length === 0) {
    console.log('  (no page views recorded yet)');
  } else {
    for (const row of visits.bySource) {
      console.log(`  ${row.source} / ${row.page}: ${row.views} view${row.views === 1 ? '' : 's'} · ${row.uniqueVisitors} unique`);
    }
  }
  console.log('');
  console.log(`Scans made: ${totalScans}`);
  if (scansByStatus.length === 0) {
    console.log('  (no scans recorded yet)');
  } else {
    for (const row of scansByStatus) {
      console.log(`  ${row.status}: ${row.count}`);
    }
  }
} finally {
  db.close();
}
