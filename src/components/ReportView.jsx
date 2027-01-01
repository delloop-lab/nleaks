import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight, Check, CheckCircle2, ChevronDown, CircleSlash, Database, Download, Eye, FileCode2, FileDown, FileText, GitCompareArrows, Info,
  KeyRound, Link2, ListChecks, LockKeyhole, ShieldCheck, Webhook,
} from 'lucide-react';
import FindingCard from './FindingCard.jsx';
import { copyText } from './CopyButton.jsx';
import { formatDate, formatDuration, formatTarget, SEVERITY_ORDER } from '../lib/format.js';
import { renderInline } from '../lib/inline.jsx';

const CATEGORY_ICONS = {
  auth: LockKeyhole,
  keys: KeyRound,
  exposure: Eye,
  code: FileCode2,
  database: Database,
  forms: Webhook,
};

const STAMP_CLASS = {
  ready: 'stamp-ready',
  almost: 'stamp-almost',
  partial: 'stamp-partial',
  'not-ready': 'stamp-hold',
};

function coverageOf(report, verdict) {
  if (verdict?.coverage) return verdict.coverage;
  const categories = Array.isArray(report.categories) ? report.categories : [];
  const skipped = categories.filter((category) => category.status === 'skipped').map((category) => category.name);
  const partial = categories.filter((category) => category.status !== 'skipped' && category.partial).map((category) => category.name);
  const total = 6;
  return { ran: Math.max(0, total - skipped.length - partial.length), total, complete: skipped.length === 0 && partial.length === 0, skipped, partial };
}

function statusLabel(category) {
  if (category.status === 'skipped') return 'Skipped';
  if (category.status === 'pass') return category.partial ? 'Partial check' : 'All clear';
  const base = category.status === 'warn'
    ? `${category.findings.length} to review`
    : (() => {
      const serious = (category.counts?.critical ?? 0) + (category.counts?.high ?? 0);
      if (serious > 0) return `${category.findings.length} ${category.findings.length === 1 ? 'issue' : 'issues'} to fix`;
      return `${category.findings.length} worth a look`;
    })();
  return category.partial ? `${base} · partial` : base;
}

function scopeText(report) {
  const pages = report.meta?.pagesChecked ?? 1;
  if (report.kind === 'site') {
    return `Live site · ${pages} page${pages === 1 ? '' : 's'} loaded`;
  }
  const files = report.meta?.fileCount;
  const where = report.source === 'github' ? 'GitHub repo' : 'Uploaded .zip';
  return `${where} · ${files ?? 0} file${files === 1 ? '' : 's'} read`;
}

function kindText(report) {
  if (report.kind === 'site') return 'Live site';
  if (report.source === 'github') return 'GitHub repository';
  if (report.source === 'zip') return 'Uploaded .zip';
  return 'Repository';
}

export default function ReportView({ report, id, demo = false }) {
  const isDemo = demo || Boolean(report.demo);
  const categories = report.categories ?? [];
  const verdict = report.verdict ?? {};
  const counts = report.counts ?? {};
  const comparison = report.comparison?.available ? report.comparison : null;
  const verdictStatus = verdict.status ?? 'not-ready';
  const stampClass = STAMP_CLASS[verdictStatus] ?? 'stamp-hold';
  const coverage = coverageOf(report, verdict);
  const [active, setActive] = useState(categories[0]?.id ?? 'auth');
  const [copied, setCopied] = useState(false);
  const [summaryCopied, setSummaryCopied] = useState(false);
  const copyTimer = useRef(null);
  const summaryTimer = useRef(null);

  const categoryIds = useMemo(() => categories.map((category) => category.id).join(','), [categories]);

  useEffect(() => {
    document.title = isDemo
      ? `Sample report · ${verdict.stamp ?? 'Audit'} · NLeaks`
      : `${verdict.stamp ?? 'Report'} · ${formatTarget(report.target)} · NLeaks`;
  }, [isDemo, report.target, verdict.stamp]);

  useEffect(() => () => {
    clearTimeout(copyTimer.current);
    clearTimeout(summaryTimer.current);
  }, []);

  // Highlight the category currently in view as the reader scrolls.
  useEffect(() => {
    const ids = categoryIds.split(',').filter(Boolean);
    const sections = ids.map((categoryId) => document.getElementById(`cat-${categoryId}`)).filter(Boolean);
    if (sections.length === 0 || typeof IntersectionObserver === 'undefined') return undefined;
    const visible = new Map();
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        visible.set(entry.target.id, entry.isIntersecting ? entry.intersectionRatio : 0);
      }
      let bestId = null;
      let bestRatio = 0;
      for (const [sectionId, ratio] of visible) {
        if (ratio > bestRatio) {
          bestRatio = ratio;
          bestId = sectionId;
        }
      }
      if (bestId) setActive(bestId.replace(/^cat-/, ''));
    }, { rootMargin: '-150px 0px -45% 0px', threshold: [0, 0.05, 0.2, 0.5, 0.8] });
    sections.forEach((section) => observer.observe(section));
    return () => observer.disconnect();
  }, [categoryIds]);

  async function handleCopyLink() {
    const ok = await copyText(window.location.href);
    if (!ok) return;
    setCopied(true);
    clearTimeout(copyTimer.current);
    copyTimer.current = setTimeout(() => setCopied(false), 1800);
  }

  async function handleCopySummary() {
    let text = '';
    try {
      const res = await fetch(`/api/scans/${encodeURIComponent(id)}/summary`);
      if (res.ok) text = await res.text();
    } catch {
      text = '';
    }
    if (!text) {
      // Fallback keeps the shareable summary redacted even if the API is unavailable.
      text = [
        '# NLeaks audit summary',
        '',
        `Verdict: ${verdict.stamp ?? 'DONE'}${verdict.headline ? ` — ${verdict.headline}` : ''}`,
        `Findings: ${counts.total ?? 0} total (${counts.critical ?? 0} critical, ${counts.high ?? 0} high, ${counts.medium ?? 0} medium, ${counts.low ?? 0} low)`,
        `Coverage: ${coverage.ran}/${coverage.total} categories checked`,
        '',
      ].join('\n');
    }
    const ok = await copyText(text);
    if (!ok) return;
    setSummaryCopied(true);
    clearTimeout(summaryTimer.current);
    summaryTimer.current = setTimeout(() => setSummaryCopied(false), 1800);
  }

  return (
    <div className="report">
      <header className="report-head">
        <div className="container">
          <div className="report-topline">
            <p className="eyebrow"><span className="eyebrow-dot" aria-hidden="true" />Audit report · {kindText(report)}</p>
            {isDemo ? <span className="demo-pill">Sample report · fictional data</span> : null}
          </div>

          <div className="report-hero">
            <div className="report-hero-copy">
              <p className="report-target">
                <span className="report-target-label">Target</span>
                <code title={report.target}>{formatTarget(report.target)}</code>
              </p>
              <h1 className="display">{verdict.headline}</h1>
              <p className="report-subline">{verdict.subline}</p>
              <div className="report-actions">
                <a
                  className="btn btn-ink"
                  href={`/api/scans/${encodeURIComponent(id)}/export.pdf`}
                  download
                  title="Plain-English handoff for a developer or AI coder, with every issue and fix"
                >
                  <FileDown size={16} aria-hidden="true" /> Download PDF handoff
                </a>
                <a className="btn btn-outline" href={`/api/scans/${encodeURIComponent(id)}/export.md`} download>
                  <Download size={16} aria-hidden="true" /> Download Markdown
                </a>
                <button type="button" className="btn btn-outline" onClick={handleCopyLink}>
                  {copied ? <Check size={16} aria-hidden="true" /> : <Link2 size={16} aria-hidden="true" />}
                  {copied ? 'Link copied' : 'Copy report link'}
                </button>
                <button type="button" className="btn btn-outline" onClick={handleCopySummary}>
                  {summaryCopied ? <Check size={16} aria-hidden="true" /> : <FileText size={16} aria-hidden="true" />}
                  {summaryCopied ? 'Summary copied' : 'Copy redacted summary'}
                </button>
              </div>
            </div>

            <aside className={`verdict-card verdict-${verdictStatus}`} aria-label="Verdict summary">
              <div className="verdict-top">
                <span className="mono-label">Verdict</span>
                <span className={`stamp ${stampClass}`}>{verdict.stamp ?? 'DONE'}</span>
              </div>

              <div className="verdict-counts">
                {SEVERITY_ORDER.map((severity) => {
                  const value = counts[severity] ?? 0;
                  return (
                    <div key={severity} className={`count-cell count-${severity}${value === 0 ? ' is-zero' : ''}`}>
                      <span className="count-num">{value}</span>
                      <span className="count-label">{severity}</span>
                    </div>
                  );
                })}
              </div>

              <dl className="verdict-meta">
                <div><dt>Scope</dt><dd>{scopeText(report)}</dd></div>
                <div><dt>Coverage</dt><dd>{coverage.ran}/{coverage.total} categories</dd></div>
                <div><dt>Scanned</dt><dd><time dateTime={report.createdAt}>{formatDate(report.createdAt)}</time></dd></div>
                <div><dt>Took</dt><dd>{formatDuration(report.durationMs)}</dd></div>
              </dl>
            </aside>
          </div>
        </div>
      </header>

      <div className="report-nav-wrap">
        <nav className="container report-nav" aria-label="Report sections">
          {categories.map((category) => {
            const Icon = CATEGORY_ICONS[category.id] ?? ShieldCheck;
            const isActive = active === category.id;
            return (
              <a
                key={category.id}
                href={`#cat-${category.id}`}
                className={`report-nav-item${isActive ? ' is-active' : ''}`}
                onClick={() => setActive(category.id)}
                aria-current={isActive ? 'true' : undefined}
              >
                <span className={`nav-dot nav-dot-${category.status}`} aria-hidden="true" />
                <Icon size={15} aria-hidden="true" />
                <span>{category.name}</span>
                <span className="nav-count">
                  {category.status === 'pass' ? (category.partial ? '~' : '✓') : category.status === 'skipped' ? '–' : category.findings.length}
                </span>
              </a>
            );
          })}
        </nav>
      </div>

      <main className="container report-main">
        {isDemo ? (
          <div className="demo-banner" role="note">
            <Info size={17} aria-hidden="true" />
            <p>
              <strong>This is a sample report.</strong> The repo, files, tables, and keys in it are fictional, it exists so
              you can see what NLeaks writes before you run your own scan.
            </p>
          </div>
        ) : null}

        {!coverage.complete ? (
          <div className="coverage-banner" role="note">
            <CircleSlash size={17} aria-hidden="true" />
            <p>
              <strong>Partial coverage: {coverage.ran}/{coverage.total} categories fully checked.</strong>{' '}
              {coverage.skipped.length > 0 ? `Skipped: ${coverage.skipped.join(', ')}.` : ''}
              {coverage.skipped.length > 0 && coverage.partial.length > 0 ? ' ' : ''}
              {coverage.partial.length > 0 ? `Partly checked: ${coverage.partial.join(', ')}.` : ''}
              {counts.total === 0 ? ' A clean result only covers the checks that ran.' : ''}
            </p>
          </div>
        ) : null}

        {comparison ? (
          <div className="compare-banner" role="note">
            <GitCompareArrows size={17} aria-hidden="true" />
            <p>
              <strong>Compared with your previous scan{comparison.previousCreatedAt ? ` (${formatDate(comparison.previousCreatedAt)})` : ''}.</strong>{' '}
              {comparison.newCount} new · {comparison.existingCount} still open · {comparison.resolvedCount} resolved.
              {comparison.resolvedCount > 0 ? ' Resolved issues are no longer listed below.' : ''}
              {comparison.archiveRenamed ? (
                <>
                  {' '}<strong>Archive name changed:</strong> matched by project fingerprint ({comparison.archiveRenamed.from} → {comparison.archiveRenamed.to}).
                </>
              ) : null}
            </p>
          </div>
        ) : null}

        {categories.map((category) => (
          <ReportCategory key={category.id} category={category} reportKind={report.kind} />
        ))}

        <section className="report-end" aria-label="What to do next">
          <div className="report-end-cta">
            <div className="report-end-copy">
              <p className="eyebrow"><span className="eyebrow-dot" aria-hidden="true" />Keep going</p>
              <h2 className="display">
                {isDemo ? <>That was the sample. <em>Ready to run yours?</em></> : <>Fixed them? <em>Run it again</em> and watch the list shrink.</>}
              </h2>
              <p>
                {isDemo
                  ? 'Point NLeaks at your live site, a public GitHub repo, or a .zip of your code. No signup, no install, it takes about a minute.'
                  : 'Each scan is a fresh snapshot. Re-run it after fixes, or share this private link with the person helping you ship.'}
              </p>
            </div>
            <div className="report-end-actions">
              <Link to="/#scan" className="btn btn-ink">
                {isDemo ? 'Scan my site or repo' : 'Run a new scan'} <ArrowRight size={16} aria-hidden="true" />
              </Link>
              <a
                className="btn btn-outline"
                href={`/api/scans/${encodeURIComponent(id)}/export.pdf`}
                download
                title="Plain-English handoff for a developer or AI coder, with every issue and fix"
              >
                <FileDown size={16} aria-hidden="true" /> Download PDF handoff
              </a>
              <a className="btn btn-outline" href={`/api/scans/${encodeURIComponent(id)}/export.md`} download>
                <Download size={16} aria-hidden="true" /> Download Markdown
              </a>
            </div>
          </div>
          <p className="report-disclaimer">
            <Info size={15} aria-hidden="true" />
            <span>
              NLeaks runs read-only checks (GET, HEAD, and OPTIONS only) and static heuristics. It is not a penetration
              test. A clean report means these specific checks found nothing, not that your app is impossible to break.
              Secrets are masked and never stored raw.
            </span>
          </p>
        </section>
      </main>
    </div>
  );
}

function ReportCategory({ category, reportKind }) {
  const Icon = CATEGORY_ICONS[category.id] ?? ShieldCheck;
  const isHygiene = category.id === 'database';
  const isSkipped = category.status === 'skipped';
  const isPartial = Boolean(category.partial) && category.status !== 'skipped';
  const findings = category.findings ?? [];
  const hasFindings = findings.length > 0;
  const checks = category.checks ?? [];
  let skipAction = null;
  if (isSkipped && reportKind === 'repo' && category.id === 'exposure') {
    skipAction = { label: 'Scan the live site instead', icon: Eye };
  } else if (isSkipped && reportKind === 'site' && ['code', 'database'].includes(category.id)) {
    skipAction = { label: 'Scan a repo instead', icon: ArrowRight };
  }

  return (
    <section
      id={`cat-${category.id}`}
      className={`report-category tone-${category.id} status-${category.status}`}
      aria-labelledby={`cat-title-${category.id}`}
    >
      <div className="cat-head">
        <div className="cat-heading">
          <span className="cat-number" aria-hidden="true">{category.number}</span>
          <div className="cat-heading-text">
            <h2 className="cat-name" id={`cat-title-${category.id}`}>
              {category.name}
              {isHygiene ? <span className="hygiene-chip">Hygiene</span> : null}
              <Icon className="cat-icon" size={22} aria-hidden="true" />
            </h2>
            {!isSkipped ? <p className="cat-summary">{renderInline(category.summary)}</p> : null}
            {isHygiene && !isSkipped ? (
              <p className="cat-hygiene-note">Database hygiene check, not a leak or security issue.</p>
            ) : null}
          </div>
        </div>
        <span className={`status-pill ${isPartial ? 'status-partial' : `status-${category.status}`}`}>
          {(isPartial || (category.status !== 'skipped' && category.status !== 'pass')) ? (
            <span className="status-pill-dot" aria-hidden="true" />
          ) : null}
          {statusLabel(category)}
        </span>
      </div>

      {isSkipped ? (
        <div className="skip-panel">
          <span className="skip-icon"><CircleSlash size={20} aria-hidden="true" /></span>
          <div className="skip-copy">
            <h3>Not checked on this scan</h3>
            <p>{renderInline(category.summary)}</p>
          </div>
          {skipAction ? (
            <Link to="/#scan" className="btn btn-outline btn-sm">
              {skipAction.label} <skipAction.icon size={15} aria-hidden="true" />
            </Link>
          ) : null}
        </div>
      ) : null}

      {hasFindings
        ? findings.map((finding) => (
          <FindingCard key={finding.id} finding={finding} category={category} />
        ))
        : null}

      {!hasFindings && !isSkipped ? (
        <div className={`clear-panel${isPartial ? ' is-partial' : ''}`}>
          <span className="clear-icon">
            {isPartial ? <CircleSlash size={22} aria-hidden="true" /> : <CheckCircle2 size={22} aria-hidden="true" />}
          </span>
          <div>
            <h3>{isPartial ? `Only part of ${category.name.toLowerCase()} was checked.` : `Nothing to fix in ${category.name.toLowerCase()}.`}</h3>
            <p>
              {isPartial
                ? 'No findings in the checks that ran, but some checks in this category were skipped, see the notes below.'
                : `This check came back clean${checks.length > 0 ? ', the list below shows what we looked at.' : '.'}`}
            </p>
          </div>
        </div>
      ) : null}

      {checks.length > 0 ? (
        <details className="checklist" open={!hasFindings}>
          <summary>
            <span className="checklist-title">
              <ListChecks size={16} aria-hidden="true" />
              What we checked
              <span className="checklist-count">{checks.length}</span>
            </span>
            <ChevronDown className="chev" size={16} aria-hidden="true" />
          </summary>
          <ul>
            {checks.map((check, index) => (
              <li key={index}>
                <Check size={14} aria-hidden="true" />
                <span>{renderInline(check)}</span>
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </section>
  );
}
