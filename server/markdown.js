import { buildCoverage } from './scanner/index.js';

const SEVERITY_LABEL = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

const CONFIDENCE_NOTE = {
  high: 'High confidence — this is a direct, observable problem.',
  medium: 'Medium confidence — static analysis found no guard here. Double-check before changing anything, and treat it as a real risk until you have.',
  low: 'Low confidence — worth a look, but confirm it by hand.',
};

function fence(code, language) {
  const text = String(code ?? '').replace(/\r\n/g, '\n');
  const runs = text.match(/`{3,}/g) ?? [];
  const longest = runs.reduce((max, run) => Math.max(max, run.length), 2);
  const marker = '`'.repeat(Math.max(3, longest + 1));
  return `${marker}${language || ''}\n${text}\n${marker}`;
}

function oneLine(value) {
  return String(value ?? '').replace(/\s+/g, ' ').trim();
}

function formatDate(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

function formatDuration(ms) {
  if (!Number.isFinite(ms)) return '';
  if (ms < 1000) return `${Math.max(1, Math.round(ms))} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

function kindLabel(kind) {
  return kind === 'site' ? 'Live site' : 'Repository';
}

function severityCounts(counts) {
  return ['critical', 'high', 'medium', 'low']
    .filter((severity) => (counts?.[severity] ?? 0) > 0)
    .map((severity) => `${counts[severity]} ${severity}`)
    .join(' · ');
}

/** Render a full report as a shareable Markdown document. */
export function reportToMarkdown(report, options = {}) {
  const origin = options.origin ? String(options.origin).replace(/\/+$/, '') : '';
  const lines = [];
  const push = (...items) => lines.push(...items);

  push('# NLeaks pre-launch audit', '');
  push(`**Target:** \`${oneLine(report.target)}\`  `);
  push(`**Scan type:** ${kindLabel(report.kind)}${report.source === 'zip' ? ' (uploaded .zip)' : report.source === 'github' ? ' (GitHub)' : ''}  `);
  if (report.createdAt) push(`**Date:** ${formatDate(report.createdAt)}  `);
  if (Number.isFinite(report.durationMs)) push(`**Took:** ${formatDuration(report.durationMs)}  `);
  if (origin) push(`**Report link:** ${origin}/scan/${report.id}  `);
  push('');

  const coverage = report.verdict?.coverage ?? buildCoverage(report.categories ?? []);
  push(`## Verdict: ${report.verdict?.stamp ?? 'DONE'} — ${oneLine(report.verdict?.headline)}`, '');
  push(oneLine(report.verdict?.subline), '');
  const counts = report.counts ?? {};
  if (counts.total > 0) {
    push(`**${counts.total} finding${counts.total === 1 ? '' : 's'}:** ${severityCounts(counts)}`, '');
  } else {
    push('**No findings.**', '');
  }
  push(`**Coverage:** ${coverage.ran}/${coverage.total} categories fully checked${coverage.complete ? '' : ' — this is not a full clear'}.`, '');
  if (!coverage.complete) {
    if (coverage.skipped.length > 0) push(`**Skipped categories:** ${coverage.skipped.join(', ')}.`, '');
    if (coverage.partial.length > 0) push(`**Partially checked categories:** ${coverage.partial.join(', ')}.`, '');
    push('');
  }
  if (report.comparison?.available) {
    const comparison = report.comparison;
    push(
      `**Compared with previous scan:** ${comparison.newCount} new · ${comparison.existingCount} still open · ${comparison.resolvedCount} resolved`
      + (comparison.previousCreatedAt ? ` (previous scan ${formatDate(comparison.previousCreatedAt)})` : '')
      + '.',
      '',
    );
    if (comparison.archiveRenamed) {
      push(`**Archive name changed:** matched the previous scan by project fingerprint (\`${oneLine(comparison.archiveRenamed.from)}\` → \`${oneLine(comparison.archiveRenamed.to)}\`).`, '');
    }
  }
  if (report.demo) {
    push('> This is the sample report. Every file, table, and key in it is fictional.', '');
  }
  push('Secrets are masked. NLeaks never stores raw secret values.', '');
  push('---', '');

  // What was checked
  push('## What NLeaks checked', '');
  for (const category of report.categories ?? []) {
    const state = category.status === 'pass'
      ? (category.partial ? 'PASS (PARTIAL)' : 'PASS')
      : category.status === 'warn'
        ? (category.partial ? 'REVIEW (PARTIAL)' : 'REVIEW')
        : category.status === 'fail'
          ? 'ISSUES'
          : 'SKIPPED';
    push(`### ${category.number} · ${category.name} — ${state}`, '');
    push(`**${oneLine(category.summary)}**`, '');
    if (category.id === 'database') {
      push('**Hygiene check, not a leak or security issue.**', '');
    }
    const checks = category.checks ?? [];
    if (checks.length > 0) {
      for (const check of checks) push(`- ${oneLine(check)}`);
      push('');
    }
    if (category.skippedReason) {
      push(`_Skipped: ${oneLine(category.skippedReason)}_`, '');
    }
  }

  push('---', '');
  push('## Findings', '');
  if ((report.findings ?? []).length === 0) {
    push(
      coverage.complete
        ? 'Nothing to fix from this scan. Every automated check above passed.'
        : 'Nothing to fix in the categories that ran. Some checks did not run, see Skipped categories above.',
      '',
    );
  }

  for (const category of report.categories ?? []) {
    const findings = category.findings ?? [];
    if (findings.length === 0) continue;
    push(`### ${category.number} · ${category.name} (${findings.length})`, '');
    if (category.id === 'database') {
      push('**Hygiene:** Database hygiene, not a leak or security issue.', '');
    }
    findings.forEach((finding, index) => {
      push(`#### ${index + 1}. [${SEVERITY_LABEL[finding.severity] ?? finding.severity}] ${oneLine(finding.title)}${finding.comparison === 'new' ? ' · NEW' : ''}`, '');
      if (finding.severityNote) push(`**Severity:** ${oneLine(finding.severityNote)}`, '');
      push(`**What we found:** ${oneLine(finding.what)}`, '');
      push(`**Why it matters:** ${oneLine(finding.why)}`, '');
      if (finding.blastRadius) push(`**Blast radius:** ${oneLine(finding.blastRadius)}`, '');
      push(`**How to fix it:** ${oneLine(finding.fix)}`, '');
      if (Array.isArray(finding.playbook) && finding.playbook.length === 3) {
        push('**Fix in 3 steps:**', '');
        finding.playbook.forEach((step, stepIndex) => push(`${stepIndex + 1}. ${oneLine(step)}`));
        push('');
      }
      if (finding.fixCode) {
        push('Suggested fix:', '', fence(finding.fixCode, finding.fixLanguage || ''), '');
      }
      if (finding.fixPrompt) {
        push('Fix Prompt (paste into Cursor, Claude Code, or OpenCode):', '', fence(finding.fixPrompt, 'text'), '');
        push('_Scoped starting point, not an automatic fix. A trained professional will usually do a better job on complex or security-sensitive issues. Review the diff and run your tests._', '');
      }
      if (finding.evidence) {
        const location = finding.evidence.line
          ? `${finding.evidence.file}:${finding.evidence.line}`
          : finding.evidence.file;
        const extra = finding.evidence.additionalLocations?.length
          ? ` (also at ${finding.evidence.additionalLocations.map((loc) => (loc.line ? `${loc.file}:${loc.line}` : loc.file)).join(', ')})`
          : '';
        push(`Evidence — \`${oneLine(location)}\`${extra}:`, '', fence(finding.evidence.snippet ?? '', 'text'), '');
      }
      if (finding.confidence && CONFIDENCE_NOTE[finding.confidence]) {
        push(`_${CONFIDENCE_NOTE[finding.confidence]}_`, '');
      }
    });
  }

  push('---', '');
  push('## What NLeaks does not do', '');
  push('- It only makes read-only requests: GET, HEAD, and OPTIONS. It never submits forms, logs in, or changes your data. It is not a penetration test and does not try to exploit findings.');
  push('- Missing indexes is a database-hygiene check, not a leak or security issue.');
  push('- Live-URL scans only see what is public: public-exposure checks (headers, API docs, debug paths, backups, health endpoints) run there. Repository scans cover access rules, secrets, risky code, dependencies, database indexes, and webhook/form handlers, and skip the live public-exposure checks.');
  push('- A clean result is not a guarantee. It means the specific checks listed above did not find anything.');
  push('- Static code checks are heuristics. A finding means “we did not see this guarded”, confirm it in your code before acting.');
  push('');
  push('---', '');
  push('© 2026 The Novita Group Pty Ltd. All rights reserved.', '');
  push('_Generated by NLeaks, the dead-simple pre-launch auditor._', '');

  return lines.join('\n');
}

/**
 * Redacted summary safe for public sharing: verdict, severity counts, and
 * coverage only. No target, repo name, paths, findings, or report ID.
 */
export function reportToSummary(report) {
  const counts = report?.counts ?? {};
  const coverage = report?.verdict?.coverage ?? buildCoverage(report?.categories ?? []);
  const total = Number.isFinite(Number(counts.total)) ? Number(counts.total) : 0;
  const lines = [
    '# NLeaks audit summary',
    '',
    `Verdict: ${report?.verdict?.stamp ?? 'DONE'}${report?.verdict?.headline ? ` — ${oneLine(report.verdict.headline)}` : ''}`,
    `Findings: ${total} total (${counts.critical ?? 0} critical, ${counts.high ?? 0} high, ${counts.medium ?? 0} medium, ${counts.low ?? 0} low)`,
    `Coverage: ${coverage.ran}/${coverage.total} categories checked`,
  ];
  if (!coverage.complete) lines.push(`Incomplete categories: ${coverage.skipped.length + coverage.partial.length} of ${coverage.total} (skipped or partly checked)`);
  lines.push('', '© 2026 The Novita Group Pty Ltd. All rights reserved.', '');
  return lines.join('\n');
}
