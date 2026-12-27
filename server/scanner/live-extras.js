import { nleaksFetch } from './safe-fetch.js';
import { clampText, findingBase, hashValue } from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

function getHeader(headers, name) {
  if (!headers) return '';
  if (typeof headers.get === 'function') return headers.get(name) ?? '';
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === wanted) return Array.isArray(value) ? value.join(', ') : String(value ?? '');
  }
  return '';
}

function hasHeader(headers, name) {
  const value = getHeader(headers, name);
  return Boolean(String(value).trim());
}

function eventPath(input, origin = '') {
  try {
    const url = new URL(String(input));
    const sameOrigin = origin && url.origin === origin;
    return clampText(`${sameOrigin ? '' : url.host}${url.pathname}${url.search}` || '/', 72);
  } catch {
    return clampText(input, 72);
  }
}

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let nextIndex = 0;
  async function run() {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current], current);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, Math.max(1, items.length)) }, () => run()));
  return results;
}

function looksLikeHtml(response) {
  const body = String(response?.body ?? '').slice(0, 1200);
  return /text\/html/i.test(response?.contentType ?? '') && (/<!doctype\s+html/i.test(body) || /<html[\s>]/i.test(body));
}

function parseJsonBody(response) {
  const body = String(response?.body ?? '').trim();
  if (!body || body.length > 2 * 1024 * 1024) return undefined;
  if (!body.startsWith('{') && !body.startsWith('[')) return undefined;
  try {
    return JSON.parse(body);
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------------

/** Check the four baseline browser-hardening headers on the homepage response. */
export function inspectSecurityHeaders(headers, finalUrl) {
  const findings = [];
  const checks = [];
  const isHttps = String(finalUrl ?? '').startsWith('https://');
  const csp = String(getHeader(headers, 'content-security-policy') ?? '').trim();
  const hsts = String(getHeader(headers, 'strict-transport-security') ?? '').trim();
  const xfo = String(getHeader(headers, 'x-frame-options') ?? '').trim();
  const xcto = String(getHeader(headers, 'x-content-type-options') ?? '').trim();
  const frameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
  const xfoOk = /^(?:deny|sameorigin)$/i.test(xfo);

  if (csp) {
    checks.push('Content-Security-Policy is present, which limits which scripts and resources the browser will run.');
  } else {
    findings.push(findingBase({
      id: 'live-exposure-header-csp',
      category: 'exposure',
      severity: 'medium',
      title: 'Your site has no Content-Security-Policy',
      what: `The homepage response from \`${finalUrl}\` did not include a \`Content-Security-Policy\` header.`,
      why: 'Without a CSP, the browser will run any script that ends up on the page. One injected script, bad dependency, or sketchy third-party widget can read session data and act as the signed-in visitor.',
      fix: 'Add a Content-Security-Policy header that defaults to your own origin, then allow only the script, style, and image hosts you actually use.',
      fixCode: `// next.config.js — start strict, then loosen only what breaks\nconst csp = [\n  "default-src 'self'",\n  "script-src 'self'",\n  "style-src 'self' 'unsafe-inline'",\n  "img-src 'self' data: https:",\n  "frame-ancestors 'none'",\n].join("; ");\n\nmodule.exports = {\n  async headers() {\n    return [{ source: "/(.*)", headers: [{ key: "Content-Security-Policy", value: csp }] }];\n  },\n};`,
      fixLanguage: 'js',
      evidence: { file: finalUrl, snippet: 'Response headers did not include Content-Security-Policy' },
      confidence: 'high',
      blastRadius: 'Any script injection or compromised third-party script runs with the visitor’s full session, affecting every user who loads the page.',
      playbook: [
        'List every third-party script, style, and image host the site really needs.',
        'Add a Content-Security-Policy header on the HTML response, starting with default-src \'self\' and frame-ancestors \'none\'.',
        'Load the site with DevTools open, fix blocked resources, then re-run NLeaks.',
      ],
    }));
  }

  if (isHttps) {
    const maxAge = Number(hsts.match(/max-age=(\d+)/i)?.[1] ?? NaN);
    if (hsts && Number.isFinite(maxAge) && maxAge > 0) {
      checks.push('Strict-Transport-Security is present, so browsers remember to stay on HTTPS.');
    } else {
      findings.push(findingBase({
        id: 'live-exposure-header-hsts',
        category: 'exposure',
        severity: 'medium',
        title: hsts ? 'Your HSTS header is switched off' : 'Your HTTPS site does not send HSTS',
        what: hsts
          ? `The homepage returned \`Strict-Transport-Security: ${clampText(hsts, 80)}\`, which tells browsers to forget HTTPS for this site.`
          : `The homepage was served over HTTPS, but the response did not include a \`Strict-Transport-Security\` header.`,
        why: 'Without HSTS, the first visit (or a mistyped http:// link) can still go over plain HTTP before the redirect happens. An attacker on the same network can intercept that request and strip the upgrade.',
        fix: 'Send Strict-Transport-Security on HTTPS responses. Start with a short max-age while you test, then raise it to one year.',
        fixCode: `# nginx: only on HTTPS responses\nadd_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`,
        fixLanguage: 'nginx',
        evidence: { file: finalUrl, snippet: hsts ? `Strict-Transport-Security: ${clampText(hsts, 80)}` : 'Response headers did not include Strict-Transport-Security' },
        confidence: 'high',
        blastRadius: 'Visitors on untrusted Wi-Fi (coffee shops, hotels, conferences) can have their first request downgraded and their session or login intercepted.',
        playbook: [
          'Confirm every subdomain you plan to include is HTTPS-ready.',
          'Add Strict-Transport-Security with max-age=31536000; includeSubDomains on HTTPS responses.',
          'Check the header on both the apex and www domains, then re-run NLeaks.',
        ],
      }));
    }
  } else {
    checks.push('HSTS is not checked on plain-HTTP targets; the plain-HTTP finding already covers the main risk.');
  }

  if (xfoOk || frameAncestors) {
    checks.push(`Clickjacking protection is present (${frameAncestors ? 'CSP frame-ancestors' : `X-Frame-Options: ${xfo}`}).`);
  } else {
    findings.push(findingBase({
      id: 'live-exposure-header-xfo',
      category: 'exposure',
      severity: 'medium',
      title: 'Your site can be framed by another website',
      what: xfo
        ? `The homepage returned an invalid \`X-Frame-Options: ${clampText(xfo, 60)}\` value and no CSP \`frame-ancestors\` rule.`
        : `The homepage did not include \`X-Frame-Options\` or a CSP \`frame-ancestors\` rule.`,
      why: 'Another site can load yours invisibly inside an iframe and place fake buttons over it. A logged-in visitor can be tricked into clicking “delete”, “pay”, or “change email” without realizing it.',
      fix: 'Send X-Frame-Options: DENY (or SAMEORIGIN if you embed your own pages) and add frame-ancestors \'none\' to your Content-Security-Policy.',
      fixCode: `// next.config.js\nheaders: [{ key: "X-Frame-Options", value: "DENY" }]\n\n# nginx\nadd_header X-Frame-Options "DENY" always;`,
      fixLanguage: 'nginx',
      evidence: { file: finalUrl, snippet: `X-Frame-Options: ${xfo || '(missing)'} · CSP frame-ancestors: ${frameAncestors ? 'present' : '(missing)'}` },
      confidence: 'high',
      blastRadius: 'Signed-in visitors can be tricked into approving payments, deleting data, or changing account settings while they think they are on another site.',
      playbook: [
        'Check whether any first-party page embeds yours in an iframe.',
        'Add X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.',
        'Reload the site and confirm the header is present in DevTools, then re-run NLeaks.',
      ],
    }));
  }

  const xctoOk = /^nosniff$/i.test(xcto);
  if (xctoOk) {
    checks.push('X-Content-Type-Options: nosniff is present.');
  } else {
    findings.push(findingBase({
      id: 'live-exposure-header-xcto',
      category: 'exposure',
      severity: 'low',
      title: 'Your site lets browsers guess file types',
      what: `The homepage did not send \`X-Content-Type-Options: nosniff\`${xcto ? ` (it sent \`${clampText(xcto, 60)}\`)` : ''}.`,
      why: 'Without nosniff, browsers may treat an uploaded file or API response as a script if its content looks like one. That turns a harmless upload or JSON endpoint into a cross-site scripting opening.',
      fix: 'Add X-Content-Type-Options: nosniff to every response.',
      fixCode: `// Express\napp.use((req, res, next) => {\n  res.setHeader("X-Content-Type-Options", "nosniff");\n  next();\n});\n\n# nginx\nadd_header X-Content-Type-Options "nosniff" always;`,
      fixLanguage: 'js',
      evidence: { file: finalUrl, snippet: `X-Content-Type-Options: ${xcto || '(missing)'}` },
      confidence: 'high',
      blastRadius: 'A user-uploaded file or API response can be interpreted as executable script by some browsers, affecting visitors who open it.',
      playbook: [
        'Inspect existing responses for content-type mismatches first.',
        'Add X-Content-Type-Options: nosniff globally at the server or CDN.',
        'Request the HTML page and one asset, confirm the header, then re-run NLeaks.',
      ],
    }));
  }

  return { findings, checks, stats: { headersChecked: isHttps ? 4 : 3 } };
}

// ---------------------------------------------------------------------------
// CORS and rate-limit headers
// ---------------------------------------------------------------------------

/** Return the permissive CORS pattern a response uses, or null when it looks fine. */
export function corsIssue(headers, canaryOrigin) {
  const acao = String(getHeader(headers, 'access-control-allow-origin') ?? '').trim();
  const acac = String(getHeader(headers, 'access-control-allow-credentials') ?? '').trim().toLowerCase() === 'true';
  if (!acao) return null;
  if (acac && acao === canaryOrigin) return { type: 'reflect-credentials', acao, acac: true };
  if (acac && acao === '*') return { type: 'wildcard-credentials', acao, acac: true };
  if (acac && acao === 'null') return { type: 'null-credentials', acao, acac: true };
  return null;
}

const RATE_LIMIT_HEADERS = [
  'ratelimit-limit', 'ratelimit-remaining', 'ratelimit-reset', 'ratelimit-policy',
  'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset',
];

/** Flag APIs that answer with no visible rate-limit headers at all. */
export function inspectRateLimitHeaders(apiResponses = []) {
  const answered = apiResponses.filter((entry) => entry && entry.status && entry.status !== 404 && entry.status !== 0);
  if (answered.length === 0) {
    return { findings: [], checks: ['No API endpoint answered, so rate-limit headers could not be checked.'] };
  }
  const withLimit = answered.filter((entry) => RATE_LIMIT_HEADERS.some((name) => hasHeader(entry.headers, name)));
  if (withLimit.length > 0) {
    return {
      findings: [],
      checks: [`${withLimit.length} of ${answered.length} answering API endpoints sent rate-limit headers (for example RateLimit-Limit or X-RateLimit-Limit).`],
    };
  }
  const examples = answered.slice(0, 3).map((entry) => entry.path).join(', ');
  const finding = findingBase({
    id: 'live-auth-ratelimit-headers',
    category: 'auth',
    severity: 'medium',
    title: 'Your API answers show no rate limiting',
    what: `${answered.length} API endpoint${answered.length === 1 ? '' : 's'} answered our read-only probes (${examples}), and none sent a standard rate-limit header such as \`RateLimit-Limit\` or \`X-RateLimit-Limit\`.`,
    why: 'We cannot prove there is no limit from the outside — it may simply not advertise one. But if there is no cap, one script can hammer login, signup, password-reset, or paid AI endpoints from a single machine until accounts are locked or the bill spikes.',
    fix: 'Put a per-IP and per-account rate limit on every /api route, especially auth and costly endpoints, and send standard RateLimit-* headers so clients can back off.',
    fixCode: `import rateLimit from "express-rate-limit";\n\napp.use("/api", rateLimit({\n  windowMs: 60_000,\n  limit: 60,\n  standardHeaders: "draft-7", // sends RateLimit-* headers\n  legacyHeaders: false,\n}));`,
    fixLanguage: 'js',
    evidence: { file: `${examples}`, snippet: `GET ${answered[0].path} → ${answered[0].status} · no RateLimit-* or X-RateLimit-* headers` },
    confidence: 'medium',
    blastRadius: 'Attackers can hammer login, signup, password-reset, or expensive AI endpoints from one machine, causing credential stuffing, account lockouts, or a surprise bill that affects all users.',
    playbook: [
      'List the endpoints that cost money or guard accounts (login, signup, reset, AI, checkout).',
      'Add per-IP and per-account limits with standard RateLimit-* headers.',
      'Send a burst of requests and confirm 429 responses include Retry-After and RateLimit headers.',
    ],
  });
  return {
    findings: [finding],
    checks: ['API responses carried no visible rate-limit headers. This is a heuristic: the limit may exist without advertising itself.'],
  };
}

// ---------------------------------------------------------------------------
// Response classifiers (exported for tests)
// ---------------------------------------------------------------------------

/** Detect an exposed OpenAPI/Swagger document or API-docs UI from a response. */
export function inspectApiDoc(pathname, response) {
  if (!response || response.status !== 200) return null;
  const body = String(response.body ?? '');
  if (looksLikeHtml(response)) {
    const marker = body.match(/swagger-ui|SwaggerUIBundle|Swagger UI|redoc|Redoc|scalar-api-reference|Scalar API Reference/i)?.[0];
    if (!marker) return null;
    return { kind: 'ui', marker: clampText(marker, 40), title: 'Public API documentation is exposed' };
  }
  const json = parseJsonBody(response);
  if (json && typeof json === 'object' && !Array.isArray(json)) {
    const isSpec = (typeof json.openapi === 'string' || typeof json.swagger === 'string') && (json.paths || json.components || json.definitions);
    if (isSpec) {
      return {
        kind: 'schema',
        paths: json.paths && typeof json.paths === 'object' ? Object.keys(json.paths).length : 0,
        version: json.openapi ?? json.swagger,
        title: 'Your OpenAPI specification is open to everyone',
      };
    }
  }
  if (/(?:^|\/)(?:api-docs|swagger)(?:\/|\.json)?$/i.test(pathname) && body.trim().startsWith('{') && /"paths"\s*:/.test(body)) {
    return { kind: 'schema', paths: 0, title: 'Your OpenAPI specification is open to everyone' };
  }
  return null;
}

/** Detect a successful GraphQL introspection result. */
export function inspectGraphqlResponse(response) {
  if (!response || response.status !== 200) return null;
  if (looksLikeHtml(response)) return null;
  const json = parseJsonBody(response);
  const schema = json?.data?.__schema;
  if (!schema || typeof schema !== 'object') return null;
  return {
    types: Array.isArray(schema.types) ? schema.types.length : 0,
    queryType: schema.queryType?.name ?? 'Query',
    mutationType: schema.mutationType?.name ?? null,
  };
}

const DEBUG_ENV_KEY = /^(?:env|environment|environ|config|settings|vars|secrets|secret|database|database_url|db|db_url|redis_url|stack|trace|profiles|propertySources|activeProfiles|cmdline|memstats|options|server|process|system|phpinfo|routes)$/i;
const DEBUG_KEY_HINT = /(?:secret|password|token|api[_-]?key|database|connection|string|env|config|stack|debug|hostname|version|build)/i;

function sensitiveJsonKeys(value, depth = 0) {
  if (depth > 3 || value === null || typeof value !== 'object') return [];
  const hits = [];
  const entries = Array.isArray(value) ? value.entries() : Object.entries(value);
  for (const [key, child] of entries) {
    if (typeof key !== 'string') continue;
    if (DEBUG_ENV_KEY.test(key)) hits.push(key);
    else if (typeof child === 'object' && child !== null) hits.push(...sensitiveJsonKeys(child, depth + 1));
  }
  return [...new Set(hits)];
}

/** Detect a debug endpoint that is exposing app internals or environment data. */
export function inspectDebugResponse(pathname, response) {
  if (!response || response.status !== 200) return null;
  const body = String(response.body ?? '');
  if (looksLikeHtml(response)) {
    if (/phpinfo\(\)|PHP Version|Werkzeug Debugger|Django debug toolbar|Django technical 500|debug toolbar/i.test(body)) {
      return { reason: 'debug page', marker: clampText(body.match(/phpinfo\(\)|PHP Version|Werkzeug Debugger|Django debug toolbar|debug toolbar/i)?.[0] ?? 'debug', 40) };
    }
    if (/\/debug\/pprof\/|goroutine profile|heap profile|allocs profile/i.test(body) && /profiles?:|goroutine/i.test(body)) {
      return { reason: 'profiler index' };
    }
    return null;
  }
  const json = parseJsonBody(response);
  if (/\/debug\/vars$/i.test(pathname) && /"cmdline"|"memstats"/.test(body)) return { reason: 'expvar data' };
  if (/\/actuator\/(?:env|configprops)$/i.test(pathname) && /"(?:propertySources|contexts|activeProfiles)"/.test(body)) {
    return { reason: 'Spring Actuator config' };
  }
  if (json && typeof json === 'object') {
    const keys = sensitiveJsonKeys(json);
    if (keys.length >= 2 || (keys.length === 1 && /debug|env|config|heap|profile/i.test(pathname))) {
      return { reason: 'JSON debug data', fields: keys.slice(0, 6) };
    }
  }
  return null;
}

const HEALTH_ENV_KEYS = /^(?:env|environment|environ|config|settings|secrets|secret|database|database_url|db|db_url|redis_url|connection|connections|credentials|token|api_key|keys|stack|debug|profiles|propertySources)$/i;
const HEALTH_LOW_KEYS = /^(?:version|commit|gitSha|sha|build|buildId|hostname|host|uptime|memory|memoryUsage|node|nodeVersion|runtime|pid|arch|platform)$/i;

/** Decide whether a health endpoint leaks more than a status. */
export function inspectHealthResponse(response) {
  if (!response || response.status !== 200) return null;
  if (looksLikeHtml(response)) return null;
  const json = parseJsonBody(response);
  if (!json || typeof json !== 'object' || Array.isArray(json)) return null;
  const keys = Object.keys(json);
  const envKeys = keys.filter((key) => HEALTH_ENV_KEYS.test(key));
  const lowKeys = keys.filter((key) => HEALTH_LOW_KEYS.test(key));
  if (envKeys.length > 0) return { severity: 'medium', fields: envKeys.concat(lowKeys).slice(0, 6) };
  if (lowKeys.length > 0) return { severity: 'low', fields: lowKeys.slice(0, 6) };
  return null;
}

const BACKUP_SQL_PATH = /(?:backup|dump|database|db|data|prod|production|site)[\w.-]*\.sql$/i;
const BACKUP_ARCHIVE_PATH = /(?:backup|dump|database|db|site|www|release)[\w.-]*\.(?:zip|tar|tgz|tar\.gz|gz|7z|rar)$/i;
const BACKUP_CONFIG_PATH = /(?:\.env|env|config|secrets?)[\w.-]*\.(?:bak|backup|old|orig|save|copy|txt)$/i;

/** Detect a publicly readable backup dump or old env/config file. */
export function inspectBackupResponse(pathname, response) {
  if (!response || response.status !== 200) return null;
  const body = String(response.body ?? '');
  const buffer = Buffer.isBuffer(response.buffer) ? response.buffer : Buffer.from(body.slice(0, 4096), 'utf8');
  if (looksLikeHtml(response)) return null;
  if (/\.sql$/i.test(pathname) || BACKUP_SQL_PATH.test(pathname)) {
    const sqlMarkers = [
      /CREATE\s+TABLE/i,
      /INSERT\s+INTO/i,
      /COPY\s+.+\s+FROM\s+stdin/i,
      /DROP\s+TABLE\s+IF\s+EXISTS/i,
      /--\s*(?:PostgreSQL|MySQL|MariaDB)\s+database\s+dump/i,
    ];
    const marker = sqlMarkers.map((pattern) => body.match(pattern)).find(Boolean);
    if (marker) return { kind: 'sql', detail: marker[0] };
  }
  if (BACKUP_ARCHIVE_PATH.test(pathname)) {
    const isZip = buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && (buffer[2] === 0x03 || buffer[2] === 0x05 || buffer[2] === 0x07);
    const isGzip = buffer.length >= 2 && buffer[0] === 0x1f && buffer[1] === 0x8b;
    if (isZip || isGzip) return { kind: isZip ? 'zip archive' : 'gzip archive', detail: isZip ? 'PK zip header' : 'gzip header' };
  }
  if (BACKUP_CONFIG_PATH.test(pathname)) {
    const assignments = body.split(/\r?\n/).map((line) => line.match(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=\s*(.+)$/)).filter(Boolean);
    const sensitive = assignments.filter((match) => /(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|SERVICE_ROLE|DATABASE_URL|DB_URL|PRIVATE|ACCESS_KEY|SIGNING|WEBHOOK|ENCRYPTION|JWT|CREDENTIAL|DSN)/i.test(match[1]));
    if (sensitive.length > 0) return { kind: 'environment file', detail: sensitive.slice(0, 4).map((match) => `${match[1]}=••••••••`).join(' ') };
    if (/\.json$/i.test(pathname) || body.trim().startsWith('{')) {
      const json = parseJsonBody(response);
      if (json && typeof json === 'object') {
        const keys = sensitiveJsonKeys(json);
        if (keys.length > 0) return { kind: 'config backup', detail: keys.slice(0, 5).join(', ') };
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Async live probes
// ---------------------------------------------------------------------------

const DOC_PATHS = ['/openapi.json', '/swagger.json', '/api/openapi.json', '/api-docs', '/swagger-ui', '/swagger-ui.html', '/swagger', '/docs', '/api/docs'];
const GRAPHQL_PATHS = ['/graphql', '/api/graphql', '/v1/graphql', '/graphiql'];
const DEBUG_PATHS = ['/debug', '/debug/vars', '/debug/pprof/', '/__debug__', '/_debug', '/api/debug', '/actuator/env', '/actuator/configprops'];
const BACKUP_PATHS = ['/backup.sql', '/dump.sql', '/database.sql', '/db.sql', '/backup.zip', '/backup.tar.gz', '/site.zip', '/.env.bak', '/.env.backup', '/env.bak', '/config.json.bak'];
const HEALTH_PATHS = ['/api/health', '/health', '/healthz', '/api/status', '/api/version', '/readyz'];

const GRAPHQL_INTROSPECTION = '{__schema{queryType{name} mutationType{name} types{name}}}';

async function probeAssetMap(mapUrl, assetUrl, allowPrivate, fetchImpl, update) {
  const shown = eventPath(mapUrl);
  try {
    const response = await fetchImpl(mapUrl, {
      maxBytes: 2 * 1024 * 1024,
      timeoutMs: 6000,
      maxRedirects: 0,
      allowPrivate,
      headers: { accept: 'application/json, */*;q=0.1' },
    });
    if (response.status !== 200) {
      update('exposure', `GET ${shown} → ${response.status}`, undefined);
      return null;
    }
    if (looksLikeHtml(response)) {
      update('exposure', `GET ${shown} → 200 OK · HTML page, not a source map`, undefined);
      return null;
    }
    const body = String(response.body ?? '');
    let parsed;
    try {
      parsed = JSON.parse(body);
    } catch {
      parsed = null;
    }
    const looksLikeMap = parsed && typeof parsed === 'object' && (parsed.version === 3 || Array.isArray(parsed.sources));
    const truncatedMap = !parsed && response.truncated && /"version"\s*:\s*3/.test(body.slice(0, 400));
    if (!looksLikeMap && !truncatedMap) {
      update('exposure', `GET ${shown} → 200 OK · not a source map`, undefined);
      return null;
    }
    const sourceCount = Array.isArray(parsed?.sources) ? parsed.sources.length : null;
    update('exposure', `GET ${shown} → 200 OK · source map exposed!`, undefined);
    return { mapUrl, assetUrl, sourceCount };
  } catch {
    update('exposure', `GET ${shown} → no answer`, undefined);
    return null;
  }
}

/**
 * Extra live exposure checks: headers, CORS/rate-limit evidence, source maps,
 * API docs, GraphQL introspection, debug endpoints, backups, and health payloads.
 */
export async function scanLiveExposure({
  origin,
  finalUrl,
  homepageHeaders,
  assets = [],
  apiResponses = [],
  allowPrivate = false,
  update = () => {},
  fetchImpl = nleaksFetch,
}) {
  const findings = [];
  const checks = [];
  const checksByCategory = { auth: [], keys: [], exposure: [] };
  const addCheck = (category, text) => {
    checks.push(text);
    checksByCategory[category].push(text);
  };
  const stats = {};

  // 1. Security headers (no network cost).
  const headerResult = inspectSecurityHeaders(homepageHeaders, finalUrl);
  findings.push(...headerResult.findings);
  Object.assign(stats, headerResult.stats);
  for (const text of headerResult.checks) addCheck('exposure', text);

  // 2. CORS + rate-limit headers from the API probes already made.
  const corsResponses = (apiResponses ?? []).filter(Boolean);
  const corsTypes = new Set();
  for (const entry of corsResponses) {
    const issue = corsIssue(entry.headers, 'https://nleaks-canary.example');
    if (issue) corsTypes.add(issue.type);
  }
  if (corsTypes.size > 0 && !findings.some((finding) => finding.id.startsWith('live-auth-cors-'))) {
    const wildcard = corsTypes.has('wildcard-credentials');
    const nullOrigin = corsTypes.has('null-credentials');
    const label = wildcard ? 'wildcard with credentials' : nullOrigin ? 'null origin with credentials' : 'reflected origin with credentials';
    findings.push(findingBase({
      id: `live-auth-cors-${shortHash(`${origin}:${[...corsTypes].sort().join(',')}`)}`,
      category: 'auth',
      severity: 'high',
      title: wildcard ? 'Your API allows any website with credentials (wildcard CORS)' : 'Your API has an unsafe CORS policy',
      what: `An API response sent \`Access-Control-Allow-Origin: ${wildcard ? '*' : nullOrigin ? 'null' : 'https://nleaks-canary.example'}\` with \`Access-Control-Allow-Credentials: true\` (${label}).`,
      why: 'CORS tells browsers which other sites may call your API with the visitor’s cookies. Allowing every origin (or null) while allowing credentials lets a malicious page read or change a logged-in visitor’s data.',
      fix: 'Allowlist your exact production origins, echo an origin only when it matches that list, and send Vary: Origin. Never combine a wildcard or null origin with credentials.',
      fixCode: `const allowed = new Set(["https://yourdomain.com", "https://www.yourdomain.com"]);\nconst origin = req.headers.origin;\nif (origin && allowed.has(origin)) {\n  res.setHeader("Access-Control-Allow-Origin", origin);\n  res.setHeader("Access-Control-Allow-Credentials", "true");\n  res.setHeader("Vary", "Origin");\n}`,
      fixLanguage: 'js',
      evidence: { file: corsResponses[0]?.url ?? origin, snippet: `Origin: https://nleaks-canary.example → Access-Control-Allow-Credentials: true (${label})` },
      confidence: 'high',
      blastRadius: 'Any malicious website a logged-in user visits can read or change that user’s data through your API, affecting every signed-in account.',
      playbook: [
        'List the exact production origins that should call the API with cookies.',
        'Replace wildcard/reflection CORS with an exact allowlist and Vary: Origin.',
        'Request the API with Origin: https://nleaks-canary.example and confirm no ACAO header comes back.',
      ],
    }));
  } else if (corsResponses.length > 0) {
    addCheck('auth', 'Sent a canary Origin header to API endpoints; none reflected it while allowing credentials.');
  }
  const rateLimit = inspectRateLimitHeaders(apiResponses);
  findings.push(...rateLimit.findings);
  for (const text of rateLimit.checks) addCheck('auth', text);

  // 3. Source maps for fetched JS/CSS assets.
  const mapCandidates = [];
  const seenMaps = new Set();
  const externalAssets = (assets ?? []).filter((asset) => asset && asset.url && !asset.inline && (asset.kind === 'js' || asset.kind === 'css'));
  for (const asset of externalAssets.slice(0, 8)) {
    const text = String(asset.text ?? '');
    const comment = text.match(/[#@]\s*sourceMappingURL=([^\s*'"]+)/g)?.map((line) => line.replace(/^[#@]\s*sourceMappingURL=/, '')) ?? [];
    for (const ref of comment.slice(0, 2)) {
      if (/^data:/i.test(ref)) continue;
      try {
        const resolved = new URL(ref, asset.url).href;
        if (!seenMaps.has(resolved) && /^https?:/i.test(resolved)) {
          seenMaps.add(resolved);
          mapCandidates.push({ mapUrl: resolved, assetUrl: asset.url });
        }
      } catch {
        // ignore malformed sourceMappingURL
      }
    }
    if (comment.length === 0 && asset.kind === 'js') {
      try {
        const url = new URL(asset.url);
        if (/\.(?:[cm]?js)$/i.test(url.pathname)) {
          const mapUrl = `${url.origin}${url.pathname}.map`;
          if (!seenMaps.has(mapUrl)) {
            seenMaps.add(mapUrl);
            mapCandidates.push({ mapUrl, assetUrl: asset.url });
          }
        }
      } catch {
        // ignore malformed asset URL
      }
    }
  }
  const mapTargets = mapCandidates.slice(0, 8);
  const mapResults = await mapLimit(mapTargets, 3, (candidate) => probeAssetMap(candidate.mapUrl, candidate.assetUrl, allowPrivate, fetchImpl, update));
  const exposedMaps = mapResults.filter(Boolean).slice(0, 3);
  if (exposedMaps.length > 0) {
    for (const item of exposedMaps) {
      findings.push(findingBase({
        id: `live-keys-sourcemap-${shortHash(item.mapUrl)}`,
        category: 'keys',
        severity: 'medium',
        title: 'A production source map is publicly readable',
        what: `\`${item.mapUrl}\` returned a valid source map for the script served at \`${item.assetUrl}\`${item.sourceCount != null ? ` (${item.sourceCount} original source files listed)` : ''}.`,
        why: 'Source maps reconstruct your original, unminified code — comments, internal API routes, feature flags, and sometimes hard-coded values or secrets that were not obvious in the minified bundle. Attackers read them before writing a single exploit.',
        fix: 'Do not publish production source maps. Turn them off in the build (or upload them privately to your error tracker instead), then delete any existing .map files from the deploy.',
        fixCode: `// next.config.js\nexport default { productionBrowserSourceMaps: false };\n\n// vite.config.js\nexport default { build: { sourcemap: false } };`,
        fixLanguage: 'js',
        evidence: { file: item.mapUrl, snippet: `GET ${eventPath(item.mapUrl, origin)} → 200 OK · valid source map backing ${eventPath(item.assetUrl, origin)}` },
        confidence: 'high',
        blastRadius: 'Anyone can read your original source code, internal routes, comments, and any values embedded in the client bundle. The full frontend implementation is exposed.',
        playbook: [
          'Turn off public production sourcemaps in the build config or stop uploading .map files with the deploy.',
          'Archive existing .map files in a private location such as your error tracker.',
          'Delete the live .map files, then re-check the old map URL returns 404.',
        ],
      }));
    }
    addCheck('keys', `Checked ${mapTargets.length} source map location${mapTargets.length === 1 ? '' : 's'}; ${exposedMaps.length} returned a public source map.`);
  } else if (mapTargets.length > 0) {
    addCheck('keys', `Checked ${mapTargets.length} source map location${mapTargets.length === 1 ? '' : 's'} from JS/CSS assets; none were public.`);
  } else {
    addCheck('keys', 'No external JS/CSS assets needed a source map check.');
  }

  // Helper for path probes.
  async function runProbeGroup(paths, { stage, label, accept, maxBytes, timeoutMs, transformUrl = (path) => `${origin}${path}`, classify }) {
    const results = await mapLimit(paths, 4, async (pathname) => {
      const url = transformUrl(pathname);
      const shown = eventPath(url, origin);
      let response;
      try {
        response = await fetchImpl(url, {
          maxBytes,
          timeoutMs,
          maxRedirects: 0,
          allowPrivate,
          headers: { accept },
        });
      } catch {
        update(stage, `GET ${shown} → no answer`, undefined);
        return { pathname, url, response: null, match: null };
      }
      const match = response.status === 200 ? classify(pathname, response) : null;
      const suffix = match ? ` · ${label} exposed!` : response.status === 200 && !looksLikeHtml(response) ? ' · 200 OK' : response.status === 200 ? ' · 200 OK · HTML page' : '';
      update(stage, `GET ${shown} → ${response.status}${suffix}`, undefined);
      return { pathname, url, response, match };
    });
    return results;
  }

  // 4. Open API docs / Swagger.
  const docResults = await runProbeGroup(DOC_PATHS, {
    stage: 'exposure',
    label: 'API docs',
    accept: 'application/json, text/html;q=0.8, */*;q=0.1',
    maxBytes: 512 * 1024,
    timeoutMs: 6000,
    classify: inspectApiDoc,
  });
  const foundDocs = docResults.filter((result) => result.match).slice(0, 2);
  for (const result of foundDocs) {
    const schema = result.match.kind === 'schema';
    findings.push(findingBase({
      id: `live-exposure-apidocs-${shortHash(result.url)}`,
      category: 'exposure',
      severity: schema ? 'high' : 'medium',
      title: result.match.title,
      what: `\`GET ${eventPath(result.url, origin)}\` returned 200 OK with ${schema ? `an OpenAPI/Swagger specification${result.match.paths ? ` listing ${result.match.paths} API path${result.match.paths === 1 ? '' : 's'}` : ''}` : `a public API documentation page (${result.match.marker})`}.`,
      why: schema
        ? 'Your API spec is a complete map of every endpoint, parameter, and auth scheme. Attackers skip guessing and go straight to the weakest route — often one you forgot was public.'
        : 'Public API docs reveal every endpoint and parameter, making it easy to find admin, debug, or forgotten routes. Docs are useful for customers, but they do not have to be world-readable on your production host.',
      fix: 'Require authentication for docs and specs in production (or serve them only behind your internal network). Keep the machine-readable OpenAPI JSON private even if the human docs are public.',
      fixCode: `// Express: gate docs and the spec behind auth in production\nif (process.env.NODE_ENV !== "production") {\n  app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(spec)); \n  app.get("/openapi.json", (_req, res) => res.json(spec));\n}\n\n# nginx: block them at the edge\nlocation ~ ^/(openapi\\.json|swagger\\.json|api-docs|swagger-ui|docs)(/|$) { deny all; }`,
      fixLanguage: 'nginx',
      evidence: { file: result.url, snippet: `GET ${eventPath(result.url, origin)} → 200 OK · ${schema ? `API specification${result.match.paths ? ` (${result.match.paths} paths)` : ''}` : `API docs UI (${result.match.marker})`}` },
      confidence: 'high',
      blastRadius: 'Anyone can enumerate every API endpoint and parameter, including admin or forgotten routes, without needing an account.',
      playbook: [
        'Decide whether production needs public docs at all; gate them behind auth or an internal network if not.',
        'Block the docs paths and spec JSON at the app/CDN edge in production.',
        'Request the old docs URL without a login and confirm it returns 401/403/404.',
      ],
    }));
  }
  stats.apiDocsFound = foundDocs.length;
  addCheck('exposure', foundDocs.length > 0
    ? `Found ${foundDocs.length} public API documentation location${foundDocs.length === 1 ? '' : 's'} (${foundDocs.map((item) => eventPath(item.url, origin)).join(', ')}).`
    : `Checked ${DOC_PATHS.length} common API documentation paths; none served a Swagger UI or OpenAPI spec.`);

  // 5. GraphQL introspection (GET-only read query).
  const graphqlResults = await runProbeGroup(GRAPHQL_PATHS, {
    stage: 'exposure',
    label: 'GraphQL schema',
    accept: 'application/json, text/html;q=0.5, */*;q=0.1',
    maxBytes: 512 * 1024,
    timeoutMs: 6500,
    transformUrl: (pathname) => `${origin}${pathname}?query=${encodeURIComponent(GRAPHQL_INTROSPECTION)}`,
    classify: (_pathname, response) => inspectGraphqlResponse(response),
  });
  const graphqlHit = graphqlResults.find((result) => result.match);
  if (graphqlHit) {
    const info = graphqlHit.match;
    findings.push(findingBase({
      id: `live-exposure-graphql-${shortHash(graphqlHit.url)}`,
      category: 'exposure',
      severity: 'high',
      title: 'GraphQL introspection is open to anyone',
      what: `A read-only introspection query to \`${graphqlHit.url.split('?')[0]}\` returned the full GraphQL schema${info.types ? ` (${info.types} types, query type \`${info.queryType}\`${info.mutationType ? `, mutation type \`${info.mutationType}\`` : ''})` : ''}.`,
      why: 'Introspection is a debugging feature. In production it hands strangers a complete list of every query, mutation, field, and input type — including admin or billing mutations that were never linked in the UI.',
      fix: 'Disable introspection in production (or require authentication before GraphQL runs). Keep the playground off on the public API.',
      fixCode: `// Apollo Server 4\nconst server = new ApolloServer({\n  typeDefs,\n  resolvers,\n  introspection: process.env.NODE_ENV !== "production",\n});\n\n# GraphQL Yoga\nyoga({ ... });`,
      fixLanguage: 'js',
      evidence: { file: graphqlHit.url.split('?')[0], snippet: `GET ${eventPath(graphqlHit.url.split('?')[0], origin)}?query={__schema…} → 200 OK · introspection returned ${info.types || 'the'} types` },
      confidence: 'high',
      blastRadius: 'Anyone can map every GraphQL query and mutation, including admin-only operations, without logging in.',
      playbook: [
        'Disable introspection in the production GraphQL server configuration.',
        'Ensure the GraphQL endpoint still requires authentication where the schema is private.',
        'Re-send the introspection query and confirm it is rejected.',
      ],
    }));
  }
  stats.graphqlExposed = Boolean(graphqlHit);
  addCheck('exposure', graphqlHit
    ? 'GraphQL introspection answered a read-only schema query on a public endpoint.'
    : `Sent a read-only introspection query to ${GRAPHQL_PATHS.length} GraphQL paths; none returned a schema.`);

  // 6. Debug endpoints.
  const debugResults = await runProbeGroup(DEBUG_PATHS, {
    stage: 'exposure',
    label: 'Debug data',
    accept: 'application/json, text/html;q=0.8, */*;q=0.1',
    maxBytes: 256 * 1024,
    timeoutMs: 6000,
    classify: inspectDebugResponse,
  });
  const foundDebug = debugResults.filter((result) => result.match).slice(0, 2);
  for (const result of foundDebug) {
    const fields = result.match.fields?.length ? ` (fields: ${result.match.fields.join(', ')})` : '';
    findings.push(findingBase({
      id: `live-exposure-debug-${shortHash(result.url)}`,
      category: 'exposure',
      severity: 'high',
      title: 'A debug endpoint is publicly exposing app internals',
      what: `\`GET ${eventPath(result.url, origin)}\` returned 200 OK with ${result.match.reason}${fields}.`,
      why: 'Debug and profiler endpoints dump environment variables, database connection details, framework config, and route lists. They are meant for local development and are a direct map to your secrets and infrastructure.',
      fix: 'Remove or disable debug, profiler, and actuator endpoints in production. If one is required, bind it to localhost or protect it with admin authentication.',
      fixCode: `# nginx: block debug and actuator endpoints at the edge\nlocation ~ ^/(debug|__debug__|_debug|actuator/(env|configprops|heapdump))(\\/|$) {\n  deny all;\n  return 404;\n}`,
      fixLanguage: 'nginx',
      evidence: { file: result.url, snippet: `GET ${eventPath(result.url, origin)} → 200 OK · ${result.match.reason}${fields}` },
      confidence: 'high',
      blastRadius: 'Anyone can read environment variables, config, or profiler output, which often includes database and API credentials for the whole deployment.',
      playbook: [
        'Turn off the debug/profiler feature in the production build or startup flags.',
        'Block its paths at the proxy or remove the route from production.',
        'Request the old debug URL and confirm it returns 404 or 401.',
      ],
    }));
  }
  stats.debugFound = foundDebug.length;
  addCheck('exposure', foundDebug.length > 0
    ? `Found ${foundDebug.length} public debug endpoint${foundDebug.length === 1 ? '' : 's'}.`
    : `Checked ${DEBUG_PATHS.length} common debug and profiler paths; none exposed internals.`);

  // 7. Backup dumps / old env files.
  const backupResults = await runProbeGroup(BACKUP_PATHS, {
    stage: 'exposure',
    label: 'Backup file',
    accept: '*/*',
    maxBytes: 256 * 1024,
    timeoutMs: 6500,
    classify: inspectBackupResponse,
  });
  const foundBackups = [];
  for (const result of backupResults.filter((entry) => entry.match)) {
    const bucket = result.match.kind === 'sql' ? 'sql' : result.match.kind === 'environment file' || result.match.kind === 'config backup' ? 'env' : 'archive';
    if (foundBackups.some((entry) => entry.bucket === bucket)) continue;
    foundBackups.push({ ...result, bucket });
  }
  for (const result of foundBackups.slice(0, 2)) {
    const kindLabel = result.match.kind === 'sql' ? 'database backup' : result.match.kind === 'environment file' ? 'old environment file' : result.match.kind === 'config backup' ? 'config backup' : 'backup archive';
    findings.push(findingBase({
      id: `live-exposure-backup-${shortHash(result.url)}`,
      category: 'exposure',
      severity: 'critical',
      title: `A ${kindLabel} is downloadable from your site`,
      what: `\`GET ${eventPath(result.url, origin)}\` returned 200 OK with a ${kindLabel} (${result.match.detail}).`,
      why: kindLabel === 'database backup'
        ? 'A SQL dump usually contains every user, email, password hash, session, and private message in the database. Anyone can download it with a browser and search it offline at leisure.'
        : kindLabel === 'backup archive'
          ? 'A site or database archive can contain source code, .env files, uploads, and customer data. Once it is on the public web, assume all of it is compromised.'
          : 'Old environment and config files hold live credentials. Even a “backup” from months ago is often still valid because nobody rotated the keys.',
      fix: 'Remove the file from the web root and block backup extensions at the proxy. Rotate every credential it contained and notify your team if it held customer data.',
      fixCode: `# nginx: never serve dumps, backups, or old env files\nlocation ~* \\.(?:sql|bak|backup|old|orig|save|dump)$ { deny all; return 404; }\nlocation ~ ^/\\.env\\.(?!example$) { deny all; return 404; }\n\n# Delete the file from the deploy, then rotate its secrets.`,
      fixLanguage: 'nginx',
      evidence: { file: result.url, snippet: `GET ${eventPath(result.url, origin)} → 200 OK · ${result.match.kind} (${clampText(result.match.detail, 100)})` },
      confidence: 'high',
      blastRadius: 'Every record in the backup — user accounts, personal data, and any credentials inside it — is readable by anyone on the internet. Treat it as already stolen and rotate.',
      playbook: [
        'Delete the file from the deploy and add a proxy rule blocking .sql, .bak, and backup archives.',
        'Rotate every database password, API key, and token that could be inside the dump.',
        'Confirm the backup URL returns 404, and check access logs for earlier downloads.',
      ],
    }));
  }
  stats.backupsFound = foundBackups.length;
  addCheck('exposure', foundBackups.length > 0
    ? `Found ${foundBackups.length} publicly downloadable backup file${foundBackups.length === 1 ? '' : 's'}.`
    : `Checked ${BACKUP_PATHS.length} common backup, SQL dump, archive, and old env paths; none were downloadable.`);

  // 8. Health/status endpoints.
  const healthResults = await runProbeGroup(HEALTH_PATHS, {
    stage: 'exposure',
    label: 'Health internals',
    accept: 'application/json, text/plain;q=0.8, */*;q=0.1',
    maxBytes: 128 * 1024,
    timeoutMs: 5000,
    classify: (_pathname, response) => inspectHealthResponse(response),
  });
  const healthAnswered = healthResults.filter((result) => result.response?.status === 200);
  const leakingHealth = healthResults.filter((result) => result.match);
  for (const result of leakingHealth.slice(0, 1)) {
    const severity = result.match.severity;
    findings.push(findingBase({
      id: `live-exposure-health-${shortHash(result.url)}`,
      category: 'exposure',
      severity,
      title: 'Your health endpoint reveals more than up/down',
      what: `\`GET ${eventPath(result.url, origin)}\` returned 200 OK with extra fields: ${result.match.fields.join(', ')}.`,
      why: severity === 'medium'
        ? 'Health endpoints are usually left unauthenticated for uptime monitors. Returning environment, config, database, or host details there hands attackers a free reconnaissance report.'
        : 'Version and build details help attackers match known vulnerabilities to your exact deployment. A health endpoint should say whether the service is up, not which build is running.',
      fix: 'Reduce the public health endpoint to a minimal status such as {"ok":true}. Keep detailed checks on an internal admin route or require a monitor secret.',
      fixCode: `// Minimal public health check\napp.get("/api/health", (_req, res) => {\n  res.json({ ok: true });\n});\n\n// Detailed diagnostics belong on an internal route with auth.`,
      fixLanguage: 'js',
      evidence: { file: result.url, snippet: `GET ${eventPath(result.url, origin)} → 200 OK · fields: ${result.match.fields.join(', ')}` },
      confidence: 'high',
      blastRadius: severity === 'medium'
        ? 'Anyone can read environment, config, or infrastructure details that make the next attack easier.'
        : 'Attackers learn your exact runtime or build version, making it easier to target known bugs.',
      playbook: [
        'Compare the public health response with what uptime monitoring actually needs.',
        'Return only {ok:true} publicly and move detailed checks behind auth or an internal network.',
        'Request the health URL again and confirm the extra fields are gone.',
      ],
    }));
  }
  stats.healthChecked = HEALTH_PATHS.length;
  addCheck('exposure', leakingHealth.length > 0
    ? `A health endpoint exposed extra fields (${leakingHealth[0].match.fields.join(', ')}).`
    : healthAnswered.length > 0
      ? `Checked ${healthAnswered.length} health/status endpoint${healthAnswered.length === 1 ? '' : 's'}; they returned only status-style data.`
      : `Checked ${HEALTH_PATHS.length} common health paths; none returned status JSON.`);

  return { findings, checks, checksByCategory, stats };
}
