import { scanAccessControls } from './access.js';
import { scanRepoAuth } from './auth.js';
import { compareWithPrevious } from './compare.js';
import { scanDatabaseForFiles } from './database.js';
import { scanFirebaseRules } from './firebase.js';
import { scanFormsAndWebhooks } from './forms.js';
import { scanGitHistory } from './history.js';
import { scanHygiene } from './hygiene.js';
import { scanLiveSite } from './live.js';
import { downloadGitHubRepo, loadRepoFromZip } from './repo.js';
import { scanSecretsForFiles } from './secrets.js';
import { scanStaticSecurity } from './static-security.js';
import { scanSupplyChain } from './supply-chain.js';
import { NLeaksFetchError } from './safe-fetch.js';
import { normalizeFinding, plural, SEVERITY_RANK, sortFindings } from './utils.js';

export const CATEGORY_META = [
  { id: 'auth', number: '01', name: 'Access & auth', blurb: 'Open routes, missing checks, ownership' },
  { id: 'keys', number: '02', name: 'Secrets & history', blurb: 'Leaked keys, bundles, git history' },
  { id: 'exposure', number: '03', name: 'Public exposure', blurb: 'Headers, docs, debug, backups (live)' },
  { id: 'code', number: '04', name: 'Risky code & dependencies', blurb: 'Raw SQL, unsafe patterns, CVEs, uploads' },
  { id: 'database', number: '05', name: 'Missing indexes', blurb: 'Slow queries before launch' },
  { id: 'forms', number: '06', name: 'Forms, webhooks & email', blurb: 'Failures nobody sees' },
];

const REPO_EXPOSURE_SKIP = 'Public exposure checks (security headers, open API docs, GraphQL, debug paths, backups, and health endpoints) need a live URL. Scan the live site to run them.';
const LIVE_CODE_SKIP = 'Risky code patterns (raw SQL, dynamic execution, uploads, XSS sinks, unsafe build configs) and dependency CVEs live in your source code, not the public page. Scan your GitHub repo or upload a .zip to check them.';
const LIVE_DATABASE_SKIP = 'Database indexes and migrations live in your code, not the public page. Scan your GitHub repo or upload a .zip to check them.';

function countBySeverity(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) {
    if (counts[finding.severity] !== undefined) counts[finding.severity] += 1;
  }
  return counts;
}

function topFindingSummary(findings) {
  const first = findings[0];
  return `${first.title}${findings.length > 1 ? ` (+${findings.length - 1} more)` : ''}`;
}

function joinNames(names) {
  if (names.length <= 1) return names[0] ?? '';
  if (names.length === 2) return `${names[0]} and ${names[1]}`;
  return `${names.slice(0, -1).join(', ')}, and ${names[names.length - 1]}`;
}

export function buildCoverage(categories = []) {
  const byId = new Map((Array.isArray(categories) ? categories : []).filter((cat) => cat && cat.id).map((cat) => [cat.id, cat]));
  const skipped = [];
  const partial = [];
  for (const meta of CATEGORY_META) {
    const category = byId.get(meta.id);
    if (!category || category.status === 'skipped') skipped.push(meta.name);
    else if (category.partial) partial.push(meta.name);
  }
  const ran = CATEGORY_META.length - skipped.length - partial.length;
  return { ran, total: CATEGORY_META.length, complete: ran === CATEGORY_META.length, skipped, partial };
}

function buildVerdict(findings, kind, counts, categories = []) {
  const total = findings.length;
  const coverage = buildCoverage(categories);
  if (counts.critical > 0) {
    return {
      status: 'not-ready',
      stamp: 'HOLD',
      headline: 'Don’t launch yet.',
      subline: `${plural(total, 'issue')} found, including ${plural(counts.critical, 'critical problem')}. Fix the critical ones before anyone else sees this.`,
      coverage,
    };
  }
  if (counts.high > 0) {
    return {
      status: 'not-ready',
      stamp: 'HOLD',
      headline: 'Fix these before you launch.',
      subline: `${plural(total, 'issue')} found. None are critical, but ${plural(counts.high, 'high-priority problem')} could still break launch day.`,
      coverage,
    };
  }
  if (total > 0) {
    return {
      status: 'almost',
      stamp: 'ALMOST',
      headline: 'Almost ready — a few loose ends.',
      subline: `${plural(total, 'smaller issue')} found. Nothing here should stop launch, but they are worth a quick pass.`,
      coverage,
    };
  }
  if (coverage.complete) {
    return {
      status: 'ready',
      stamp: 'SHIP IT',
      headline: 'You’re clear to launch.',
      subline: kind === 'site'
        ? 'Nothing leaked from the outside across all six categories. This is not a guarantee — see the limits below.'
        : 'No findings across all six categories: access, secrets, public exposure, risky code, indexes, forms, and webhooks checked clean.',
      coverage,
    };
  }

  // A zero-finding scan is only a full clear when every category ran.
  const gaps = [];
  if (coverage.skipped.length > 0) {
    gaps.push(`${joinNames(coverage.skipped)} ${coverage.skipped.length === 1 ? 'was' : 'were'} skipped`);
  }
  if (coverage.partial.length > 0) {
    gaps.push(`${joinNames(coverage.partial)} ${coverage.partial.length === 1 ? 'was' : 'were'} only partially checked`);
  }
  const gapText = gaps.join(' and ');
  return {
    status: 'partial',
    stamp: 'CLEAR SO FAR',
    headline: 'Clear so far — some checks did not run.',
    subline: coverage.ran === 0
      ? `No checks ran, so NLeaks cannot clear this scan. ${gapText} — see the skipped checks below.`
      : `No findings in the ${coverage.ran} of ${coverage.total} categories that ran. ${gapText} — this is not a full clear. See the skipped checks below.`,
    coverage,
  };
}

function categoryPassSummary(id, kind, stats) {
  if (id === 'auth') {
    if (kind === 'site') {
      if (!stats.answered) {
        return 'The common API paths we tried did not answer (the site may block automated clients), so we could not draw conclusions about auth.';
      }
      const paths = stats.answered === stats.probed ? `all ${stats.probed} common API paths` : `${stats.answered} of ${stats.probed} common API paths`;
      return `No open account or admin endpoints: we tried ${paths} without a login and none returned private data.`;
    }
    const firebaseNote = stats.rulesFilesChecked > 0
      ? ` Checked ${plural(stats.rulesFilesChecked, 'Firebase rules file')} for open rules, test-mode dates, ownership, and writable fields.`
      : '';
    if (stats.middlewareGuard) return `No missing auth checks or ownership gaps found in API routes, Server Actions, or Server Components; your Next.js middleware appears to handle authentication.${firebaseNote}`;
    if (stats.expressGlobalGuard) return `No unguarded routes or ownership gaps found; an Express auth middleware appears to protect them.${firebaseNote}`;
    return `No missing auth checks, ownership gaps, or unprotected cron routes spotted across ${plural(stats.filesChecked, 'route or server file')}.${firebaseNote}`;
  }
  if (id === 'keys') {
    if (kind === 'site') return 'No keys found in your public JavaScript, exposed .env files, or an open .git folder.';
    return `No private keys, committed .env files, secret-named public env vars, or hardcoded secret fallbacks found across ${plural(stats.filesScanned, 'source and config file')}.`;
  }
  if (id === 'exposure') {
    if (kind !== 'site') return REPO_EXPOSURE_SKIP;
    const bits = [];
    if (stats.headersChecked) bits.push(`${stats.headersChecked} baseline security headers`);
    if (stats.apiDocsFound === 0) bits.push('no public API docs');
    if (stats.graphqlExposed === false) bits.push('no open GraphQL introspection');
    if (stats.debugFound === 0) bits.push('no live debug paths');
    if (stats.backupsFound === 0) bits.push('no downloadable backups');
    if (stats.healthChecked) bits.push('health endpoints returning status only');
    const note = bits.length > 0 ? `${bits.join(', ')} checked.` : 'Live exposure checks ran.';
    return `Nothing public to clean up: ${note}`;
  }
  if (id === 'code') {
    if (kind === 'site') return LIVE_CODE_SKIP;
    const sources = Array.isArray(stats.sources) && stats.sources.length > 0 ? stats.sources.join(' + ') : 'your source';
    const dependencyNote = stats.supplyChain ? ' Lockfile dependencies were checked against the registry and OSV.' : '';
    return `No raw SQL interpolation, unbounded deletes/updates, eval, SSRF, weak password hashing, upload-validation gaps, unsafe HTML sinks, weakened build configs, open redirects, or dependency issues found across ${sources}.${dependencyNote}`;
  }
  if (id === 'database') {
    if (kind === 'site') return LIVE_DATABASE_SKIP;
    const sources = Array.isArray(stats.sources) && stats.sources.length > 0 ? stats.sources.join(' + ') : 'your schema';
    if (stats.foreignKeys === 0 || stats.foreignKeys === undefined) {
      return `Read ${plural(stats.tables ?? 0, 'table')} from ${sources}. No foreign keys need extra indexes.`;
    }
    return `All ${plural(stats.foreignKeys, 'foreign key')} in ${sources} ${stats.foreignKeys === 1 ? 'is' : 'are'} covered by an index.`;
  }
  if (id === 'forms') {
    if (kind === 'site') {
      const dnsNote = stats.dnsChecked
        ? ` SPF, DMARC, and MX records for ${stats.dnsDomain ?? 'your domain'} look sound.`
        : '';
      if (!stats.formsFound && stats.dnsChecked) {
        return `No live forms were found to test from the outside.${dnsNote} Webhook checks need the repo.`;
      }
      return `Checked ${plural(stats.formsChecked, 'live form')} from the outside. No broken targets found — webhook checks need the repo.${dnsNote}`;
    }
    const bits = [];
    if (stats.forms > 0) bits.push(plural(stats.forms, 'form'));
    if (stats.webhooks > 0) bits.push(plural(stats.webhooks, 'webhook handler'));
    if (stats.apiRoutesFound > 0) bits.push(plural(stats.apiRoutesFound, 'API route'));
    const found = bits.length > 0 ? `${bits.join(', ')} checked` : `${plural(stats.filesChecked, 'code file')} checked`;
    return `No dead form targets, leftover localhost URLs, unchecked errors, or unsigned webhooks found. ${found[0].toUpperCase()}${found.slice(1)}.`;
  }
  return '';
}

function buildCategory(id, raw, kind) {
  const meta = CATEGORY_META.find((entry) => entry.id === id);
  const findings = sortFindings((raw.findings ?? []).map(normalizeFinding));
  const counts = countBySeverity(findings);
  const skipped = Boolean(raw.skipped);
  const status = skipped ? 'skipped' : counts.critical > 0 || counts.high > 0 ? 'fail' : findings.length > 0 ? 'warn' : 'pass';
  let summary;
  if (skipped) {
    summary = raw.skipReason ?? 'This check could not run for this target.';
  } else if (findings.length > 0) {
    summary = topFindingSummary(findings);
  } else {
    summary = categoryPassSummary(id, kind, raw.stats ?? {});
  }
  return {
    id,
    number: meta.number,
    name: meta.name,
    blurb: meta.blurb,
    status,
    partial: Boolean(raw.partial),
    summary,
    findings,
    checks: raw.checks && raw.checks.length > 0 ? raw.checks : id === 'auth' ? buildAuthChecks(raw) : [],
    counts,
    skippedReason: skipped ? raw.skipReason : undefined,
    stats: raw.stats ?? {},
  };
}

function buildAuthChecks(result) {
  const checks = [];
  const stats = result.stats ?? {};
  if (stats.filesChecked) checks.push(`Read ${plural(stats.filesChecked, 'route or server file')} for API handlers that touch data without checking a session.`);
  if (stats.supabase) {
    if (stats.rlsTablesChecked > 0) checks.push(`Checked ${plural(stats.rlsTablesChecked, 'public table')} for Row Level Security in your SQL migrations.`);
    else checks.push('Supabase detected, but no SQL migrations were found to check for Row Level Security.');
  }
  checks.push('Checked for Supabase service-role keys used in client-side code.');
  for (const note of stats.notes ?? []) checks.push(note);
  return checks;
}

export function buildReport({ id, kind, target, source, meta, raw, durationMs, createdAt, previousReport = null }) {
  const sourceRaw = raw && typeof raw === 'object' ? raw : {};
  const categories = CATEGORY_META.map((cat) => {
    const rawCategory = sourceRaw[cat.id];
    if (rawCategory && typeof rawCategory === 'object') return buildCategory(cat.id, rawCategory, kind);
    return buildCategory(cat.id, {
      skipped: true,
      skipReason: 'This check did not run for this scan.',
      stats: {},
    }, kind);
  });
  const allFindings = sortFindings(
    categories.flatMap((cat) =>
      cat.findings.map((finding) => ({ ...finding, categoryName: cat.name, categoryNumber: cat.number })),
    ),
  );
  const counts = countBySeverity(allFindings);
  const verdict = buildVerdict(allFindings, kind, counts, categories);
  const report = {
    version: 2,
    id,
    kind,
    source,
    target,
    createdAt,
    durationMs,
    meta: meta ?? {},
    verdict,
    counts: { ...counts, total: allFindings.length },
    categories,
    findings: allFindings,
  };
  if (previousReport) {
    const comparison = compareWithPrevious(allFindings, previousReport);
    if (comparison.available) {
      const { statusByFingerprint, ...summary } = comparison;
      if (source === 'zip' && previousReport.target && target && previousReport.target !== target) {
        summary.archiveRenamed = { from: previousReport.target, to: target };
      }
      for (const finding of report.findings) {
        finding.comparison = statusByFingerprint.get(finding.fingerprint) ?? 'existing';
      }
      for (const category of report.categories) {
        for (const finding of category.findings) {
          finding.comparison = statusByFingerprint.get(finding.fingerprint) ?? 'existing';
        }
      }
      report.comparison = summary;
    }
  }
  return report;
}

// ---------------------------------------------------------------------------
// Legacy report normalization / migration
// ---------------------------------------------------------------------------

function isLegacyRawSqlFinding(finding) {
  if (!finding || typeof finding !== 'object') return false;
  const id = String(finding.id ?? '');
  if (id.startsWith('db-sql-injection-') || id.startsWith('code-sql-injection-')) return true;
  if (finding.category !== 'database') return false;
  return /\bSQL\b|queryRawUnsafe|raw SQL|string interpolation|pasting values|inserting request data/i.test(String(finding.title ?? ''));
}

function isLegacyStaticCodeId(id) {
  return /^(?:auth-(?:sql|sql-injection|dynamic-exec|eval|ssrf|weak-hash)-|db-sql-injection-|code-(?:sql-injection|dynamic-exec|ssrf|weak-hash)-)/.test(String(id ?? ''));
}

function isLegacyExposureId(id) {
  return /^live-(?:auth-header-|auth-apidocs-|auth-graphql-|keys-debug-|keys-backup-|keys-health-)/.test(String(id ?? ''));
}

function normalizeLegacyFinding(finding) {
  if (!finding || typeof finding !== 'object') return finding;
  let next = finding;
  if (isLegacyRawSqlFinding(next) && next.category !== 'code') {
    next = { ...next, category: 'code' };
  } else if (isLegacyStaticCodeId(next.id) && next.category !== 'code') {
    next = { ...next, category: 'code' };
  } else if (isLegacyExposureId(next.id) && next.category !== 'exposure') {
    next = { ...next, category: 'exposure' };
  }
  // A moved finding has a new category, so its old fingerprint (which includes category) is stale.
  if (next !== finding) delete next.fingerprint;
  return normalizeFinding(next);
}

function skippedCategory(id, kind) {
  const meta = CATEGORY_META.find((entry) => entry.id === id);
  const reason = id === 'exposure'
    ? (kind === 'site'
      ? 'Security headers, API docs, GraphQL introspection, debug paths, backups, and health endpoints were not checked in this older scan. Run a new live-site scan to include them.'
      : REPO_EXPOSURE_SKIP)
    : id === 'code'
      ? (kind === 'site'
        ? LIVE_CODE_SKIP
        : 'Risky code patterns and dependency checks were added after this scan ran. Run a new repository scan to check raw SQL, unsafe code patterns, uploads, XSS sinks, build configs, and lockfiles.')
      : id === 'database'
        ? (kind === 'site' ? LIVE_DATABASE_SKIP : 'This older scan did not check missing indexes. Run a new repository scan to include it.')
        : 'This check was not part of this older scan. Run a new scan to include it.';
  return {
    id,
    number: meta.number,
    name: meta.name,
    blurb: meta.blurb,
    status: 'skipped',
    partial: false,
    summary: reason,
    checks: [],
    findings: [],
    counts: { critical: 0, high: 0, medium: 0, low: 0 },
    skippedReason: reason,
    stats: {},
  };
}

/**
 * Fill extended fields on reports created before severity notes, playbooks, and fingerprints existed,
 * and migrate older four-category reports to the six-category model.
 */
export function normalizeReport(report) {
  if (!report || typeof report !== 'object') return report;
  const kind = report.kind === 'site' ? 'site' : 'repo';
  const canonicalIds = new Set(CATEGORY_META.map((meta) => meta.id));
  const oldCategories = Array.isArray(report.categories) ? report.categories : [];
  const byId = new Map(oldCategories.filter((category) => category && category.id).map((category) => [category.id, category]));

  // Normalize every stored finding once, then regroup by its (possibly migrated) category.
  // This moves legacy raw-SQL findings out of `database` into `code` and old live
  // header/debug/backup findings out of `auth`/`keys` into `exposure`.
  const grouped = new Map();
  for (const category of oldCategories) {
    if (!category || !Array.isArray(category.findings)) continue;
    for (const rawFinding of category.findings) {
      if (!rawFinding || typeof rawFinding !== 'object') continue;
      const finding = normalizeLegacyFinding(rawFinding);
      if (!canonicalIds.has(finding.category)) continue;
      if (!grouped.has(finding.category)) grouped.set(finding.category, []);
      grouped.get(finding.category).push(finding);
    }
  }

  const categories = CATEGORY_META.map((meta) => {
    const existing = byId.get(meta.id);
    const incoming = grouped.get(meta.id) ?? [];
    if (!existing) {
      if (incoming.length > 0) {
        const findings = sortFindings(incoming);
        const counts = countBySeverity(findings);
        return {
          id: meta.id,
          number: meta.number,
          name: meta.name,
          blurb: meta.blurb,
          status: counts.critical > 0 || counts.high > 0 ? 'fail' : 'warn',
          partial: false,
          summary: topFindingSummary(findings),
          checks: [],
          findings,
          counts,
          stats: {},
        };
      }
      return skippedCategory(meta.id, kind);
    }
    const originalCount = Array.isArray(existing.findings) ? existing.findings.length : 0;
    const findings = sortFindings(incoming);
    const counts = countBySeverity(findings);
    const skipped = existing.status === 'skipped' && findings.length === 0;
    const status = skipped ? 'skipped' : counts.critical > 0 || counts.high > 0 ? 'fail' : findings.length > 0 ? 'warn' : 'pass';
    let summary;
    if (skipped) {
      summary = existing.summary ?? existing.skippedReason ?? skippedCategory(meta.id, kind).summary;
    } else if (findings.length > 0) {
      summary = topFindingSummary(findings);
    } else if (originalCount > 0) {
      // Every finding formerly shown here moved to another category.
      summary = categoryPassSummary(meta.id, kind, existing.stats ?? {});
    } else {
      summary = existing.summary ?? categoryPassSummary(meta.id, kind, existing.stats ?? {});
    }
    return {
      ...existing,
      id: meta.id,
      number: meta.number,
      name: meta.name,
      blurb: meta.blurb,
      status,
      partial: Boolean(existing.partial),
      summary,
      findings,
      counts,
      skippedReason: skipped ? (existing.skippedReason ?? existing.summary) : undefined,
    };
  });

  // Preserve any unknown extra categories (future/third-party) after the canonical six.
  for (const category of oldCategories) {
    if (category && category.id && !canonicalIds.has(category.id)) {
      const findings = sortFindings((Array.isArray(category.findings) ? category.findings : []).map(normalizeLegacyFinding));
      categories.push({ ...category, findings, counts: countBySeverity(findings) });
    }
  }

  const allFindings = sortFindings(
    categories.flatMap((category) =>
      (category.findings ?? []).map((finding) => ({ ...finding, categoryName: category.name, categoryNumber: category.number })),
    ),
  );
  const counts = { ...countBySeverity(allFindings), total: allFindings.length };
  const verdict = buildVerdict(allFindings, kind, counts, categories);
  return {
    ...report,
    version: 2,
    categories,
    counts,
    verdict,
    findings: allFindings,
  };
}

const sleep = () => new Promise((resolve) => setImmediate(resolve));

/**
 * Run a full audit for a live URL, GitHub repo, or uploaded zip.
 * @param {{id:string,target:string,kind:'site'|'repo',source?:string,zipBuffer?:Buffer,createdAt:string,update?:(stage:string,detail:string,percent?:number)=>void}} params
 */
export async function runAudit({ id, target, kind, source, zipBuffer, createdAt, previousReport = null, findPrevious = null, update = () => {} }) {
  const reportUpdate = (stage, detail, percent) => update(stage, detail, percent);
  const started = Date.now();

  if (kind === 'site') {
    reportUpdate('prepare', 'Fetching your site…', 4);
    const live = await scanLiveSite(target, { update: reportUpdate });
    const raw = live.categories ?? {};
    // Repo-only checks never run against a live URL; make that explicit in the report.
    raw.exposure = raw.exposure ?? { skipped: true, skipReason: 'Live exposure checks did not run for this target.', stats: {} };
    raw.code = raw.code ?? { skipped: true, skipReason: LIVE_CODE_SKIP, stats: {} };
    raw.database = raw.database ?? { skipped: true, skipReason: LIVE_DATABASE_SKIP, stats: {} };
    const durationMs = Date.now() - started;
    return buildReport({
      id,
      kind: 'site',
      target,
      source: 'url',
      meta: live.meta,
      raw,
      durationMs,
      createdAt,
      previousReport,
    });
  }

  if (kind !== 'repo') {
    throw new NLeaksFetchError('Unsupported scan type.', 'ENLEAKS_BAD_KIND');
  }

  let repoData;
  if (zipBuffer) {
    reportUpdate('prepare', 'Reading your .zip archive (skipping node_modules and build folders)…', 8);
    repoData = await loadRepoFromZip(zipBuffer, { archiveName: target });
    source = 'zip';
  } else {
    reportUpdate('prepare', 'Contacting GitHub for your repository…', 6);
    repoData = await downloadGitHubRepo(target, (message) => reportUpdate('prepare', message, 10));
    source = 'github';
  }
  if (!repoData.files || repoData.files.length === 0) {
    throw new NLeaksFetchError('No readable source files were found in that repository. If it only contains build output, point NLeaks at the source repo or upload a .zip of the source.', 'ENLEAKS_EMPTY_REPO');
  }
  if (source === 'zip' && typeof findPrevious === 'function') {
    const matched = findPrevious({
      target,
      kind: 'repo',
      source: 'zip',
      projectKey: repoData.meta.projectKey ?? null,
    });
    if (matched) previousReport = matched;
  }

  reportUpdate('prepare', `Read ${plural(repoData.files.length, 'file')} (${Math.max(1, Math.round(repoData.meta.totalBytes / 1024))} KB). Starting the audit…`, 18);

  // 01 — Access & auth: route handlers, Server Actions, RSC loaders, cron/IDOR, RLS/storage policies,
  // trusted body fields, and public env/service-role mistakes.
  reportUpdate('auth', 'Reading route handlers, Server Actions, and RSC pages for access-control gaps…', 24);
  await sleep();
  const authBase = scanRepoAuth(repoData.files);
  const access = scanAccessControls(repoData.files);
  const firebase = scanFirebaseRules(repoData.files);
  const staticSecurity = scanStaticSecurity(repoData.files);
  const authFindings = sortFindings([
    ...authBase.findings.filter((finding) => finding.category === 'auth'),
    ...access.findings.filter((finding) => finding.category === 'auth'),
    ...firebase.findings.filter((finding) => finding.category === 'auth'),
  ]);
  const auth = {
    findings: authFindings,
    checks: [
      `Read ${plural(authBase.stats.routesChecked, 'API route handler')} across ${plural(authBase.stats.filesChecked, 'source file')} for handlers that touch data or paid services without checking a session, token, or admin role.`,
      `Checked ${plural(authBase.stats.idorChecked, 'authenticated handler')} for record lookups keyed by a request id without an owner/tenant filter (${plural(authBase.stats.idorFlagged, 'ownership gap')}); ${plural(authBase.stats.serverActionsChecked, 'Server Action')} (${authBase.stats.serverActionsFlagged} flagged) and ${plural(authBase.stats.rscChecked, 'Server Component loader')} (${authBase.stats.rscFlagged} flagged) for server-side auth checks.`,
      `Checked ${plural(authBase.stats.cronRoutesChecked, 'cron/job route')} for CRON_SECRET or Bearer verification (${authBase.stats.cronRoutesFlagged} unprotected).`,
      authBase.stats.supabase
        ? `Checked ${plural(authBase.stats.rlsTablesChecked, 'public Supabase table')} in your SQL migrations for missing Row Level Security.`
        : 'Looked for client-side Supabase service-role exposure and leaked public env prefixes.',
      `Read ${plural(access.stats.policiesChecked, 'RLS/storage policy', 'RLS/storage policies')} for always-true conditions (USING (true) / WITH CHECK (true)) and ${plural(access.stats.routeFilesChecked, 'server route file')} for request-body fields like role, price, credits, or owner ids trusted over the session (${plural(access.stats.trustedFields, 'trusted field')}).`,
      ...firebase.checks,
      authBase.stats.middlewareGuard
        ? `Saw an auth guard in \`${authBase.stats.middlewareGuard}\`; missing-auth findings for routes it covers were suppressed, but ownership/IDOR checks still ran.`
        : authBase.stats.expressGlobalGuard
          ? `Saw a global Express auth middleware in \`${authBase.stats.expressGlobalGuard}\`; missing-auth findings for routes behind it were suppressed, but ownership/IDOR checks still ran.`
          : 'No Next.js middleware or global Express auth guard found — each route handler, Server Action, and RSC loader is checked on its own.',
      ...(authBase.stats.notes ?? []),
      'Static auth checks are heuristics. Route, Server Action, RSC, cron, and IDOR findings are marked medium confidence: confirm the handler really has no check before changing anything.',
    ],
    stats: {
      ...authBase.stats,
      policiesChecked: access.stats.policiesChecked,
      permissivePolicies: access.stats.permissivePolicies,
      storagePoliciesFlagged: access.stats.storagePoliciesFlagged,
      publicBuckets: access.stats.publicBuckets,
      routeFilesChecked: access.stats.routeFilesChecked,
      trustedFields: access.stats.trustedFields,
      ...firebase.stats,
    },
  };
  reportUpdate(
    'auth',
    `Auth read ${plural(authBase.stats.routesChecked, 'API route handler')} across ${plural(authBase.stats.filesChecked, 'file')} — ${plural(authFindings.length, 'issue')} found.`,
    34,
  );

  // 02 — Secrets & history: provider keys, .env files, public env prefixes, artifacts, git history,
  // and hardcoded secret fallbacks.
  reportUpdate('keys', 'Hunting for leaked keys, tokens, artifacts, git history secrets, and secret fallbacks…', 38);
  await sleep();
  const sourceFiles = repoData.files.filter((file) => !file.isTest);
  const secretFindings = sortFindings(scanSecretsForFiles(sourceFiles)).slice(0, 14);
  const hygiene = scanHygiene(repoData.files);
  const history = scanGitHistory(repoData.files);
  const fallbackFindings = authBase.findings.filter((finding) => finding.category === 'keys');
  const keyFindings = sortFindings([
    ...secretFindings,
    ...hygiene.findings,
    ...history.findings,
    ...fallbackFindings,
  ]);
  const keys = {
    findings: keyFindings,
    checks: [
      `Scanned ${plural(sourceFiles.length, 'source and config file')} for provider key formats, database URLs, private keys, committed .env files, and hardcoded secrets.`,
      'Flagged secret-like env names behind public prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, and similar) because those values ship to every browser.',
      `Checked for hardcoded secret env fallbacks like \`process.env.SECRET || "literal"\` (${plural(fallbackFindings.length, 'finding')}).`,
      'Publishable keys (Stripe `pk_`, Supabase anon keys, and plain public env values) are meant to be public and were not flagged.',
      ...hygiene.checks,
      ...history.checks,
      ...(keyFindings.length === 0 ? ['No private keys, committed .env files, secret-named public env vars, risky artifacts, history secrets, or fallback secrets found.'] : []),
    ],
    stats: {
      filesScanned: sourceFiles.length,
      hygiene: hygiene.stats,
      history: history.stats,
      secretFallbacks: fallbackFindings.length,
    },
  };
  reportUpdate('keys', `Key scan read ${plural(sourceFiles.length, 'file')} — ${plural(keyFindings.length, 'issue')} found.`, 48);

  // 03 — Public exposure: live-only.
  reportUpdate('exposure', 'Public exposure checks need a live URL — skipping for repository scans.', 52);

  // 04 — Risky code & dependencies: raw SQL, dynamic execution, SSRF, weak hashes, unbounded DML,
  // upload validation, XSS sinks, build-config flags, open redirects, and lockfile vulnerabilities.
  reportUpdate('code', 'Checking raw SQL, unsafe code patterns, uploads, HTML sinks, build configs, and dependencies…', 56);
  await sleep();
  reportUpdate('code', 'Checking lockfile packages against npm and OSV…', 60);
  const supply = await scanSupplyChain(repoData.files);
  const codeFindings = sortFindings([
    ...staticSecurity.findings.filter((finding) => finding.category === 'code'),
    ...supply.findings,
  ]);
  const code = {
    findings: codeFindings,
    checks: [
      ...staticSecurity.checks,
      ...supply.checks,
      ...(codeFindings.length === 0 ? ['No risky code patterns or dependency issues found.'] : []),
    ],
    stats: {
      ...staticSecurity.stats,
      supplyChain: supply.stats,
    },
  };
  reportUpdate('code', `Code & dependency checks — ${plural(codeFindings.length, 'issue')} found.`, 66);

  // 05 — Missing indexes (schema only; raw SQL lives under Risky code & dependencies).
  reportUpdate('database', 'Reading your schema for foreign keys without covering indexes…', 70);
  await sleep();
  const db = scanDatabaseForFiles(repoData.files);
  const database = {
    findings: db.findings,
    checks: db.stats.sources.length > 0
      ? [
          `Read ${plural(db.stats.tables, 'table')} from your ${db.stats.sources.join(' + ')}.`,
          `Checked ${plural(db.stats.foreignKeys, 'foreign key')}. ${db.stats.covered} ${db.stats.covered === 1 ? 'has' : 'have'} a covering index.`,
          'Only foreign keys are checked automatically. Lookups on columns like `status` or `createdAt` need judgement calls.',
        ]
      : db.stats.skippedReason
        ? [db.stats.skippedReason]
        : [],
    stats: db.stats,
    skipped: Boolean(db.stats.skippedReason),
    skipReason: db.stats.skippedReason || undefined,
  };
  reportUpdate(
    'database',
    database.skipped
      ? `Index check skipped — ${db.stats.skippedReason}`
      : `Database checks read ${plural(db.stats.tables, 'table')} and ${plural(db.stats.foreignKeys, 'foreign key')} — ${plural(db.findings.length, 'issue')}.`,
    74,
  );

  // 06 — Forms, webhooks & email.
  reportUpdate('forms', 'Tracing form submits, database writes, webhook handlers, and email DNS…', 78);
  await sleep();
  const forms = scanFormsAndWebhooks(repoData.files);
  const formFindings = sortFindings([
    ...forms.findings,
    ...access.findings.filter((finding) => finding.category === 'forms'),
  ]);
  const formsRaw = {
    findings: formFindings,
    checks: [
      `Looked through ${plural(forms.stats.filesChecked, 'JS/TS file')} for forms, fetch handlers, Supabase writes, and Resend calls.`,
      'Checked <form> elements for missing actions/handlers, POST requests that show success without checking `response.ok`, destructured `error` values that are ignored, and empty catch blocks.',
      forms.stats.apiRoutesFound > 0
        ? `Matched <form> actions and /api/… fetch targets against ${plural(forms.stats.apiRoutesFound, 'API route')} in Next.js App Router, Pages API, Express, FastAPI, and Flask files.`
        : 'No /api route definitions were found to match <form> actions and fetch targets against.',
      'Scanned production code for leftover localhost, 127.0.0.1, and 0.0.0.0 URLs.',
      forms.stats.webhooks > 0
        ? `Checked ${plural(forms.stats.webhooks, 'webhook handler')} for signature verification and raw-body handling.`
        : 'No webhook route handlers were found in this repo.',
      `Checked ${plural(access.stats.signedWebhooksChecked, 'signature-verified webhook handler')} for duplicate-event / idempotency protection (${plural(access.stats.missingIdempotency, 'missing guard')}).`,
      access.stats.webhookSchemasChecked > 0
        ? `Cross-checked ${plural(access.stats.webhookSchemasChecked, 'schema file')} for a unique constraint or unique index on webhook event ids (${plural(access.stats.webhooksWithDedupeChecked, 'deduping handler')}, ${plural(access.stats.missingEventUnique, 'missing constraint')}).`
        : 'No Prisma/SQL/Drizzle schema files were found to cross-check webhook event-id unique constraints.',
      ...(formFindings.length === 0 ? ['No silent form or webhook failures spotted.'] : []),
    ],
    stats: {
      ...forms.stats,
      signedWebhooksChecked: access.stats.signedWebhooksChecked,
      missingIdempotency: access.stats.missingIdempotency,
      webhookSchemasChecked: access.stats.webhookSchemasChecked,
      webhooksWithDedupeChecked: access.stats.webhooksWithDedupeChecked,
      missingEventUnique: access.stats.missingEventUnique,
    },
  };
  reportUpdate(
    'forms',
    `Form & webhook scan read ${plural(forms.stats.filesChecked, 'file')} and ${plural(forms.stats.apiRoutesFound, 'API route')} — ${plural(formFindings.length, 'issue')}.`,
    88,
  );

  reportUpdate('report', 'Writing everything in plain English…', 94);
  await sleep();

  const repoName = source === 'github'
    ? (repoData.meta.repo || target)
    : (target || 'Uploaded archive');
  const meta = {
    repoName,
    fileCount: repoData.files.length,
    totalBytes: repoData.meta.totalBytes,
    source,
    ref: repoData.meta.ref,
    ...(source === 'zip' ? {
      projectKey: repoData.meta.projectKey,
      projectKeySource: repoData.meta.projectKeySource,
    } : {}),
  };

  const exposure = {
    findings: [],
    checks: [],
    skipped: true,
    skipReason: REPO_EXPOSURE_SKIP,
    stats: {},
    partial: false,
  };

  return buildReport({
    id,
    kind: 'repo',
    target,
    source,
    meta,
    raw: { auth, keys, exposure, code, database, forms: formsRaw },
    durationMs: Date.now() - started,
    createdAt,
    previousReport,
  });
}

export { SEVERITY_RANK };
