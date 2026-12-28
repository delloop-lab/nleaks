import test from 'node:test';
import assert from 'node:assert/strict';
import AdmZip from 'adm-zip';
import { runAudit } from '../server/scanner/index.js';

function tinyZip() {
  const zip = new AdmZip();
  zip.addFile('db/schema.sql', Buffer.from('CREATE TABLE users (id INTEGER PRIMARY KEY);\n'));
  zip.addFile('src/app.js', Buffer.from('export const app = true;\n'));
  return zip.toBuffer();
}

test('repo report checks use grammatical counts for flags, policies, protection, and constraints', async () => {
  const report = await runAudit({
    id: 'grammar-check',
    target: 'tiny.zip',
    kind: 'repo',
    zipBuffer: tinyZip(),
    createdAt: new Date().toISOString(),
  });

  const byId = Object.fromEntries(report.categories.map((category) => [category.id, category]));
  const allChecks = report.categories.flatMap((category) => category.checks ?? []).join('\n');

  assert.doesNotMatch(allChecks, /\bpolicys\b|\bflaggeds\b|\bunprotecteds\b|\bmissings\b/i);
  assert.ok(byId.auth.checks.some((check) => /Read 0 RLS\/storage policies/.test(check)));
  assert.ok(byId.auth.checks.some((check) => /\(0 flagged\)/.test(check)));
  assert.ok(byId.auth.checks.some((check) => /\(0 unprotected\)/.test(check)));
  assert.ok(byId.forms.checks.some((check) => /\(0 missing guards\)/.test(check)));
  assert.ok(byId.forms.checks.some((check) => /\(0 deduping handlers, 0 missing constraints\)/.test(check)));
});
