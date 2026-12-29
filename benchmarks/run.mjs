import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import AdmZip from 'adm-zip';
import { runAudit } from '../server/scanner/index.js';
import { cases } from './fixtures/cases.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RESULTS_DIR = path.join(HERE, 'results');
const FIXED_TIME = '2026-01-01T00:00:00.000Z';

function buildZip(caseId, files) {
  const zip = new AdmZip();
  for (const [name, text] of Object.entries(files)) {
    zip.addFile(`${caseId}/${name}`, Buffer.from(text, 'utf8'));
  }
  return zip.toBuffer();
}

function matches(finding, expected) {
  return finding.category === expected.category && expected.match.test(finding.title);
}

function pct(value) {
  return `${value.toFixed(1)}%`;
}

function rate(numerator, denominator) {
  return denominator === 0 ? 100 : (numerator / denominator) * 100;
}

async function runCase(entry) {
  const hash = crypto.createHash('sha256').update(entry.id).digest('hex').slice(0, 12);
  const report = await runAudit({
    id: `bench${hash}`,
    target: `${entry.id}.zip`,
    kind: 'repo',
    zipBuffer: buildZip(entry.id, entry.files),
    createdAt: FIXED_TIME,
  });

  const unmatched = [...report.findings];
  const caught = [];
  const missed = [];

  for (const expected of entry.expected) {
    const index = unmatched.findIndex((finding) => matches(finding, expected));
    if (index === -1) {
      missed.push({ category: expected.category, pattern: expected.match.source });
      continue;
    }
    const [finding] = unmatched.splice(index, 1);
    caught.push({ category: finding.category, id: finding.id, title: finding.title, severity: finding.severity });
  }

  const unexpected = unmatched.map((finding) => ({
    category: finding.category,
    id: finding.id,
    title: finding.title,
    severity: finding.severity,
  }));

  const expectedCount = entry.expected.length;
  const actualCount = report.findings.length;
  const precision = rate(caught.length, actualCount);
  const recall = rate(caught.length, expectedCount);

  return {
    id: entry.id,
    label: entry.label,
    description: entry.description,
    expectedCount,
    actualCount,
    caught,
    missed,
    unexpected,
    precision,
    recall,
    verdict: report.verdict.stamp,
    categories: report.categories.map((category) => ({
      id: category.id,
      status: category.status,
      findings: category.findings.length,
    })),
  };
}

function summarize(results) {
  const expected = results.reduce((sum, item) => sum + item.expectedCount, 0);
  const actual = results.reduce((sum, item) => sum + item.actualCount, 0);
  const caught = results.reduce((sum, item) => sum + item.caught.length, 0);
  const missed = results.reduce((sum, item) => sum + item.missed.length, 0);
  const unexpected = results.reduce((sum, item) => sum + item.unexpected.length, 0);
  const cleanCases = results.filter((item) => item.expectedCount === 0);
  const cleanWithUnexpected = cleanCases.filter((item) => item.unexpected.length > 0);
  return {
    cases: results.length,
    expected,
    actual,
    caught,
    missed,
    unexpected,
    precision: rate(caught, actual),
    recall: rate(caught, expected),
    cleanCases: cleanCases.length,
    cleanCasesWithUnexpected: cleanWithUnexpected.length,
  };
}

function renderMarkdown(payload) {
  const { summary, results, generatedAt } = payload;
  const lines = [];
  lines.push('# NLeaks benchmark — latest baseline');
  lines.push('');
  lines.push(`Generated: ${generatedAt}`);
  lines.push('');
  lines.push('> **Synthetic baseline, not independent validation.** These small app fixtures are');
  lines.push('> authored to exercise known NLeaks checks. Passing them shows the scanner handles');
  lines.push('> these designed cases and stays quiet on the clean controls; it does not prove');
  lines.push('> real-world accuracy. See [benchmarks/README.md](../README.md) for methodology and next steps.');
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push('| Metric | Result |');
  lines.push('|--------|--------|');
  lines.push(`| Cases | ${summary.cases} (${summary.cases - summary.cleanCases} vulnerable, ${summary.cleanCases} clean controls) |`);
  lines.push(`| Expected issues | ${summary.expected} |`);
  lines.push(`| Findings produced | ${summary.actual} |`);
  lines.push(`| Caught | ${summary.caught} |`);
  lines.push(`| Missed | ${summary.missed} |`);
  lines.push(`| Unexpected findings (false positives) | ${summary.unexpected} |`);
  lines.push(`| Recall | ${pct(summary.recall)} |`);
  lines.push(`| Precision | ${pct(summary.precision)} |`);
  lines.push(`| Clean controls with no warnings | ${summary.cleanCases - summary.cleanCasesWithUnexpected} / ${summary.cleanCases} |`);
  lines.push('');
  lines.push('## Per case');
  lines.push('');
  lines.push('| Case | Type | Expected | Found | Caught | Missed | Unexpected | Precision | Recall | Verdict |');
  lines.push('|------|------|----------|-------|--------|--------|------------|-----------|--------|---------|');
  for (const item of results) {
    const type = item.expectedCount === 0 ? 'clean' : 'vulnerable';
    lines.push(
      `| ${item.label} | ${type} | ${item.expectedCount} | ${item.actualCount} | ${item.caught.length} | ${item.missed.length} | ${item.unexpected.length} | ${pct(item.precision)} | ${pct(item.recall)} | ${item.verdict} |`,
    );
  }
  lines.push('');
  lines.push('## Details');
  lines.push('');
  for (const item of results) {
    lines.push(`### ${item.label}`);
    lines.push('');
    lines.push(item.description);
    lines.push('');
    if (item.caught.length > 0) {
      lines.push('**Caught:**');
      for (const finding of item.caught) lines.push(`- [${finding.category}] ${finding.title}`);
      lines.push('');
    }
    if (item.missed.length > 0) {
      lines.push('**Missed:**');
      for (const miss of item.missed) lines.push(`- [${miss.category}] expected pattern: \`${miss.pattern}\``);
      lines.push('');
    }
    if (item.unexpected.length > 0) {
      lines.push('**Unexpected (counted as false positives):**');
      for (const finding of item.unexpected) lines.push(`- [${finding.category}] ${finding.title}`);
      lines.push('');
    }
    if (item.caught.length === 0 && item.missed.length === 0 && item.unexpected.length === 0) {
      lines.push('No findings, as expected.');
      lines.push('');
    }
  }
  return `${lines.join('\n')}\n`;
}

async function main() {
  const results = [];
  for (const entry of cases) {
    results.push(await runCase(entry));
  }
  const summary = summarize(results);
  const payload = {
    generatedAt: new Date().toISOString(),
    notice: 'Synthetic baseline only — not independent real-world validation.',
    summary,
    results,
  };
  const markdown = renderMarkdown(payload);

  await fs.mkdir(RESULTS_DIR, { recursive: true });
  await fs.writeFile(path.join(RESULTS_DIR, 'latest.json'), `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  await fs.writeFile(path.join(RESULTS_DIR, 'latest.md'), markdown, 'utf8');

  process.stdout.write(markdown);

  const failed = summary.missed > 0 || summary.unexpected > 0;
  process.exitCode = failed ? 1 : 0;
}

await main();
