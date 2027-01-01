import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDemoReport } from '../server/demo.js';
import { reportToMarkdown } from '../server/markdown.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function read(relativePath) {
  return fs.readFileSync(path.join(ROOT, relativePath), 'utf8');
}

// Reduce JSX/HTML/Markdown to the visible prose so copy assertions match what
// visitors actually read, regardless of markup and line wrapping.
function plainCopy(source) {
  return source
    .replace(/\{\s*'\s*'\s*\}/g, ' ')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/[`*_]/g, '')
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .replace(/\s+([.,;:!?])/g, '$1')
    .trim();
}

const MARKETING_FILES = [
  'index.html',
  'waitlist/index.html',
  'src/pages/Landing.jsx',
  'README.md',
  'NLEAKS.md',
];

const WAITLIST_COPY_FILES = [
  'src/pages/Landing.jsx',
  'waitlist/index.html',
  'README.md',
  'NLEAKS.md',
];

test('marketing and docs keep positioning, safety, availability, and contact copy consistent', () => {
  for (const file of MARKETING_FILES) {
    const raw = read(file);
    // index.html is only document metadata, so its visible copy lives in attributes.
    const copy = file === 'index.html' ? raw.replace(/\s+/g, ' ').trim() : plainCopy(raw);

    assert.ok(
      !raw.includes('—') && !raw.includes('–'),
      `${file} should not contain em or en dashes`,
    );
    assert.match(copy, /five\b[^.]{0,80}\bsecurity checks\b/i, `${file} should frame five security checks`);
    assert.match(copy, /one\b[^.]{0,80}\bdatabase-hygiene check\b/i, `${file} should frame one database-hygiene check`);
    assert.match(
      copy,
      /missing indexes[^.]{0,80}not a leak or security issue/i,
      `${file} should say missing indexes is not a leak or security issue`,
    );
    assert.match(copy, /GET, HEAD, and OPTIONS/i, `${file} should describe read-only methods`);
    assert.match(copy, /not a penetration test/i, `${file} should say it is not a penetration test`);
    assert.match(
      copy,
      /self-hosted v0\.1\.0(?:\s+release)? is available now/i,
      `${file} should say self-hosted v0.1.0 is available now`,
    );
    assert.match(copy, /hosted beta (?:is )?coming soon/i, `${file} should say the hosted beta is coming soon`);
    assert.match(copy, /waitlist/i, `${file} should mention the waitlist`);
  }
});

test('beta invites point to the waitlist, not email, and Fix Prompt caveat stays', () => {
  for (const file of WAITLIST_COPY_FILES) {
    const raw = read(file);
    const copy = plainCopy(raw);

    assert.ok(raw.includes('https://tally.so/r/Z9l96v'), `${file} should link to the hosted beta waitlist`);
    assert.doesNotMatch(copy, /prefer email/i, `${file} should not invite beta requests by email`);
    assert.doesNotMatch(copy, /early hosted-beta invite/i, `${file} should not promise email beta invites`);
    assert.match(copy, /starting point/i, `${file} should describe the Fix Prompt as a starting point`);
    assert.match(copy, /review/i, `${file} should say the Fix Prompt needs review`);
    assert.match(copy, /\btests?\b/i, `${file} should say the Fix Prompt needs tests`);
    assert.match(
      copy,
      /not (?:an? )?(?:automatic|guaranteed)|not a guarantee/i,
      `${file} should not promise an automatic or guaranteed fix`,
    );
    assert.match(
      copy,
      /trained professional[^.]{0,60}better job/i,
      `${file} should say a trained professional will do a better job on complex issues`,
    );
    assert.match(
      copy,
      /complex or security-sensitive issues/i,
      `${file} should say when a trained professional is the better choice`,
    );
  }
});

test('Markdown export labels database findings as Hygiene and preserves existing report headings', () => {
  const markdown = reportToMarkdown(buildDemoReport(), { origin: 'https://nleaks.example' });

  assert.ok(markdown.includes('**Hygiene check, not a leak or security issue.**'));
  assert.ok(markdown.includes('**Hygiene:** Database hygiene, not a leak or security issue.'));
  assert.ok(
    markdown.includes(
      '_Scoped starting point, not an automatic fix. A trained professional will usually do a better job on complex or security-sensitive issues. Review the diff and run your tests._',
    ),
  );
  assert.ok(markdown.includes('- Missing indexes is a database-hygiene check, not a leak or security issue.'));
  assert.match(markdown, /It only makes read-only requests: GET, HEAD, and OPTIONS\.[\s\S]*It is not a penetration test/);

  // Existing structural contracts that other tests and exports rely on.
  assert.match(markdown, /### 05 · Missing indexes — (?:ISSUES|SKIPPED|PASS)/);
  assert.match(markdown, /### 05 · Missing indexes \(\d+\)/);
  assert.ok(markdown.includes('Fix Prompt (paste into Cursor, Claude Code, or OpenCode):'));
  assert.match(markdown, /\*\*Severity:\*\* (?:Critical|High|Medium|Low) — /);
  assert.ok(markdown.includes('© 2026 The Novita Group Pty Ltd. All rights reserved.'));
});

test('report UI and PDF source retain Hygiene labels and Fix Prompt caveats', () => {
  const findingCard = read('src/components/FindingCard.jsx');
  assert.match(findingCard, /className="hygiene-chip"/);
  assert.match(findingCard, /Fix Prompt · scoped starting point, review and test/);
  assert.match(findingCard, /Starting point only, not an automatic fix/);
  assert.match(findingCard, /trained professional will usually do a better job on complex or security-sensitive issues/);

  const reportView = read('src/components/ReportView.jsx');
  assert.match(reportView, /className="hygiene-chip"/);
  assert.match(reportView, /Database hygiene check, not a leak or security issue\./);
  assert.match(reportView, /GET, HEAD, and OPTIONS only/);
  assert.match(reportView, /It is not a penetration\s+test/);

  const reportCss = read('src/styles/report.css');
  assert.match(reportCss, /\.hygiene-chip/);
  assert.match(reportCss, /\.prompt-caveat/);

  const pdfSource = read('server/pdf.js');
  assert.match(pdfSource, /function isHygieneCategory/);
  assert.match(pdfSource, /HYGIENE: /);
  assert.match(pdfSource, /Five security checks plus one database-hygiene check for missing indexes\./);
  assert.match(pdfSource, /Hygiene check, not a leak or security issue\./);
  assert.match(pdfSource, /Missing indexes is a database-hygiene check, not a leak or security issue\./);
  assert.match(pdfSource, /AI fix prompt, scoped starting point/);
  assert.match(pdfSource, /trained professional will usually do a better job on complex or security-sensitive issues/);
  assert.match(pdfSource, /review the diff and run your tests/);
  assert.match(pdfSource, /not a penetration test/);
});
