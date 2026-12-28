import { selectAll, selectOne } from 'css-select';
import { render } from 'dom-serializer';
import { textContent } from 'domutils';
import { parseDocument } from 'htmlparser2';
import { runDnsChecks } from './dns.js';
import { scanLiveExposure } from './live-extras.js';
import { nleaksFetch, NLeaksFetchError } from './safe-fetch.js';
import { isPublicPrefixSecretName, scanSecretsForFiles } from './secrets.js';
import { clampText, findingBase, hashValue } from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

function select(dom, selector) {
  return selectAll(selector, dom);
}

function innerHtml(node) {
  return render(node.children ?? []);
}

function attr(node, name) {
  return node?.attribs?.[name];
}

/** A short request path for the live audit log (never includes credentials or query secrets). */
function eventPath(input, origin = '') {
  try {
    const url = new URL(String(input));
    const sameOrigin = origin && url.origin === origin;
    return clampText(`${sameOrigin ? '' : url.host}${url.pathname}${url.search}` || '/', 72);
  } catch {
    return clampText(input, 72);
  }
}

function formatKb(bytes) {
  const value = Number(bytes) || 0;
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(value / 1024))} KB`;
}

function statusText(response) {
  return response.ok ? `${response.status} OK` : String(response.status);
}

function countLabel(count, singular, plural = `${singular}s`) {
  return `${count} ${count === 1 ? singular : plural}`;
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
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => run()));
  return results;
}

function originOf(url) {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
}

// ---------------------------------------------------------------------------
// Public API probes (auth + CORS)
// ---------------------------------------------------------------------------

const CANARY_ORIGIN = 'https://nleaks-canary.example';

const AUTH_PROBES = [
  { path: '/api/users', kind: 'collection', mode: 'people', severity: 'critical', title: 'Your user list is open to anyone', noun: 'user records' },
  { path: '/api/v1/users', kind: 'collection', mode: 'people', severity: 'critical', title: 'Your v1 user list is open to anyone', noun: 'user records' },
  { path: '/api/admin/users', kind: 'collection', mode: 'people', severity: 'critical', title: 'Your admin user list is open to anyone', noun: 'user records' },
  { path: '/api/customers', kind: 'collection', mode: 'people', severity: 'critical', title: 'Your customer list is open to anyone', noun: 'customer records' },
  { path: '/api/orders', kind: 'collection', mode: 'orders', severity: 'critical', title: 'Your order data is open to anyone', noun: 'orders' },
  { path: '/api/me', kind: 'me', mode: 'people', severity: 'high', title: 'Your account API answers without a login', noun: 'profile record' },
  { path: '/api/v1/me', kind: 'me', mode: 'people', severity: 'high', title: 'Your v1 account API answers without a login', noun: 'profile record' },
  { path: '/api/account', kind: 'me', mode: 'people', severity: 'high', title: 'Your account API answers without a login', noun: 'account record' },
  { path: '/api/profile', kind: 'me', mode: 'people', severity: 'high', title: 'Your profile API answers without a login', noun: 'profile record' },
  { path: '/api/auth/me', kind: 'me', mode: 'people', severity: 'high', title: 'Your auth “me” endpoint answers without a login', noun: 'profile record' },
  { path: '/api/auth/session', kind: 'me', mode: 'people', severity: 'high', title: 'Your session endpoint returns account data without a login', noun: 'session data' },
  { path: '/api/settings', kind: 'me', mode: 'people', severity: 'high', title: 'Your account settings API answers without a login', noun: 'settings record' },
  { path: '/api/admin', kind: 'admin', mode: 'any', severity: 'critical', title: 'Your admin API answers without a login', noun: 'admin data' },
  { path: '/api/v1/admin', kind: 'admin', mode: 'any', severity: 'critical', title: 'Your v1 admin API answers without a login', noun: 'admin data' },
  { path: '/api/internal', kind: 'admin', mode: 'any', severity: 'high', title: 'Your internal API is open to anyone', noun: 'internal data' },
  { path: '/api/private', kind: 'admin', mode: 'any', severity: 'high', title: 'A private API route answers without a login', noun: 'private data' },
];

const ID_KEYS = new Set(['id', '_id', 'uuid', 'user_id', 'account_id', 'customer_id', 'organization_id', 'org_id', 'tenant_id']);
const NAME_KEYS = new Set(['name', 'full_name', 'fullname', 'username', 'display_name', 'first_name', 'last_name', 'handle']);
const STRONG_PRIVATE_KEYS = new Set([
  'email', 'email_address', 'phone', 'phone_number', 'password', 'password_hash', 'hashed_password', 'role', 'roles',
  'is_admin', 'admin', 'plan', 'subscription', 'subscription_status', 'stripe_customer_id', 'api_key', 'ssn',
  'date_of_birth', 'dob', 'address', 'billing_address', 'shipping_address', 'credits', 'balance', 'totp_secret',
  'secret', 'access_token', 'refresh_token', 'session_token', 'tax_id', 'iban', 'bank_account',
]);
const ORDER_KEYS = new Set(['total', 'amount', 'subtotal', 'order_number', 'ordernumber', 'items', 'line_items', 'price', 'currency', 'payment_status', 'status']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function lowerKeys(record) {
  return Object.keys(record).map((key) => ({ raw: key, lower: key.toLowerCase() }));
}

function inspectRecord(record, probe) {
  if (!isPlainObject(record)) return null;
  const keys = lowerKeys(record);
  const lowerSet = new Set(keys.map((k) => k.lower));
  const strong = keys.filter((k) => STRONG_PRIVATE_KEYS.has(k.lower));
  const ids = keys.filter((k) => ID_KEYS.has(k.lower));
  const names = keys.filter((k) => NAME_KEYS.has(k.lower));
  const orders = keys.filter((k) => ORDER_KEYS.has(k.lower));

  if (strong.length > 0) {
    return {
      fields: keys.slice(0, 8).map((k) => k.lower),
      strongFields: strong.map((k) => k.lower),
    };
  }
  if (probe.mode === 'orders' && ids.length > 0 && orders.length > 0) {
    return { fields: keys.slice(0, 8).map((k) => k.lower), strongFields: orders.map((k) => k.lower) };
  }
  if ((probe.mode === 'people' || probe.kind === 'me' || probe.mode === 'any') && ids.length > 0 && names.length > 0) {
    return { fields: keys.slice(0, 8).map((k) => k.lower), strongFields: names.map((k) => k.lower) };
  }
  return null;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function inspectArray(array, probe) {
  if (!Array.isArray(array) || array.length === 0) return null;
  let count = 0;
  let fields = null;
  let strongFields = null;
  for (const item of array) {
    if (typeof item === 'string' && EMAIL_RE.test(item)) {
      count += 1;
      fields = ['email'];
      strongFields = ['email'];
      continue;
    }
    const info = inspectRecord(item, probe);
    if (info) {
      count += 1;
      if (!fields) {
        fields = info.fields;
        strongFields = info.strongFields;
      }
    }
  }
  return count > 0 ? { count, fields: fields.slice(0, 8), strongFields: strongFields.slice(0, 5), mode: 'records' } : null;
}

function collectArrays(value, depth = 0, keyHint = '') {
  const found = [];
  if (Array.isArray(value)) {
    found.push({ array: value, key: keyHint });
    return found;
  }
  if (!isPlainObject(value) || depth >= 2) return found;
  for (const [key, child] of Object.entries(value)) {
    if (Array.isArray(child)) found.push({ array: child, key });
    else if (isPlainObject(child) && depth < 2) found.push(...collectArrays(child, depth + 1, key));
  }
  return found;
}

/** Decide whether a JSON response contains private data that should have required a login. */
export function inspectExposedJson(data, probe) {
  if (data == null) return null;

  if (probe.kind === 'me') {
    const candidates = [];
    if (isPlainObject(data)) {
      candidates.push(data);
      for (const key of ['data', 'user', 'account', 'profile', 'session', 'result', 'record']) {
        const value = data[key];
        if (isPlainObject(value)) {
          candidates.push(value);
          if (key === 'session' && isPlainObject(value.user)) candidates.push(value.user);
        }
      }
      for (const candidate of candidates) {
        const info = inspectRecord(candidate, probe);
        if (info) return { count: 1, ...info, mode: 'records' };
      }
    }
    return null;
  }

  // Collections and admin endpoints.
  if (Array.isArray(data)) {
    return inspectArray(data, probe);
  }
  if (!isPlainObject(data)) return null;

  // Prefer explicit list fields, then any nested array (up to two levels).
  const arrays = collectArrays(data, 0);
  for (const { array } of arrays) {
    const result = inspectArray(array, probe);
    if (result) return result;
  }

  // A single record returned directly (or under `data`).
  for (const candidate of [data, data.data, data.result, data.record]) {
    if (isPlainObject(candidate)) {
      const info = inspectRecord(candidate, probe);
      if (info) return { count: 1, ...info, mode: 'records' };
    }
  }

  // Admin endpoints often return a summary object rather than a list.
  if (probe.kind === 'admin') {
    const adminSignals = new Set(['users', 'customers', 'orders', 'revenue', 'mrr', 'arr', 'sales', 'metrics', 'stats', 'accounts', 'invoices', 'subscriptions', 'total_users', 'totalusers', 'total_revenue']);
    const keys = lowerKeys(data);
    const hits = keys.filter((key) => {
      if (!adminSignals.has(key.lower)) return false;
      const value = data[key.raw];
      if (value == null) return false;
      if (Array.isArray(value)) return value.length > 0;
      if (isPlainObject(value)) return Object.keys(value).length > 0;
      if (typeof value === 'number') return value > 0;
      if (typeof value === 'string') return value.length > 0;
      return Boolean(value);
    });
    if (hits.length > 0) {
      return { count: null, fields: hits.slice(0, 8).map((k) => k.lower), strongFields: [], mode: 'admin' };
    }
  }
  return null;
}

function authFixCode(probe) {
  if (probe.kind === 'me') {
    return `import { getServerSession } from "next-auth";\nimport { authOptions } from "@/lib/auth";\n\nexport async function GET() {\n  const session = await getServerSession(authOptions);\n  if (!session?.user) {\n    return Response.json({ error: "Unauthorized" }, { status: 401 });\n  }\n  // Return only the signed-in user's own record.\n  return Response.json(await getUserById(session.user.id));\n}`;
  }
  if (probe.kind === 'admin') {
    return `import { getServerSession } from "next-auth";\nimport { authOptions } from "@/lib/auth";\n\nexport async function GET() {\n  const session = await getServerSession(authOptions);\n  if (!session?.user || session.user.role !== "admin") {\n    return Response.json({ error: "Forbidden" }, { status: 403 });\n  }\n  // ...your existing admin query\n}`;
  }
  return `import { getServerSession } from "next-auth";\nimport { authOptions } from "@/lib/auth";\n\nexport async function GET() {\n  const session = await getServerSession(authOptions);\n  if (!session?.user) {\n    return Response.json({ error: "Unauthorized" }, { status: 401 });\n  }\n  // ...your existing query. Never return every user's data; scope it to session.user.id.\n}`;
}

async function runAuthProbes(origin, allowPrivate, update = () => {}) {
  const findings = [];
  const checks = [];
  const apiResponses = [];
  let answered = 0;
  let corsFindingAdded = false;
  let exposedCount = 0;

  const responses = await mapLimit(AUTH_PROBES, 4, async (probe) => {
    let response;
    try {
      response = await nleaksFetch(`${origin}${probe.path}`, {
        maxBytes: 300 * 1024,
        timeoutMs: 6500,
        maxRedirects: 0,
        allowPrivate,
        headers: {
          accept: 'application/json, text/plain;q=0.9, */*;q=0.1',
          origin: CANARY_ORIGIN,
        },
      });
    } catch {
      // Log each probe the moment it finishes so the audit log moves while requests are in flight.
      update('auth', `GET ${probe.path} → no answer (blocked, missing, or timed out)`, 26);
      return { probe, response: null, corsHit: false, exposed: null };
    }

    const headers = response.headers;
    const corsHit = headers.get('access-control-allow-origin') === CANARY_ORIGIN
      && String(headers.get('access-control-allow-credentials')).toLowerCase() === 'true';

    let exposed = null;
    let label = response.status === 200 ? '200 OK' : String(response.status);
    if (response.status === 200) {
      const contentType = response.contentType.toLowerCase();
      const trimmed = response.body.trim();
      const looksJson = contentType.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[');
      if (!looksJson) {
        label = '200 OK · not JSON';
      } else {
        let data;
        try {
          data = JSON.parse(trimmed);
        } catch {
          data = undefined;
        }
        if (data === undefined) {
          label = '200 OK · unreadable JSON';
        } else {
          exposed = inspectExposedJson(data, probe);
          label = exposed ? '200 OK · private data exposed!' : '200 OK · JSON, nothing private';
        }
      }
    }
    if (corsHit) label += ' · CORS reflects any origin';
    update('auth', `GET ${probe.path} → ${label}`, 26);
    return { probe, response, corsHit, exposed };
  });

  for (const { probe, response, corsHit, exposed } of responses) {
    if (!response) continue;
    answered += 1;
    const url = `${origin}${probe.path}`;
    apiResponses.push({
      path: probe.path,
      url,
      status: response.status,
      headers: response.headers,
      contentType: response.contentType,
    });

    // CORS misconfiguration: reflects an arbitrary origin AND allows credentials.
    if (corsHit && !corsFindingAdded) {
      corsFindingAdded = true;
      const receipt = `GET ${url} with Origin: ${CANARY_ORIGIN} → ${response.status} · Access-Control-Allow-Origin: ${CANARY_ORIGIN} · Access-Control-Allow-Credentials: true`;
      findings.push(
        findingBase({
          id: `live-auth-cors-${shortHash(origin + url)}`,
          category: 'auth',
          severity: 'high',
          title: 'Any website can make logged-in requests to your API',
          what: `When we sent a request with \`Origin: ${CANARY_ORIGIN}\` to \`${url}\`, your API reflected that origin back in \`Access-Control-Allow-Origin\` and set \`Access-Control-Allow-Credentials: true\`.`,
          why: 'That tells browsers it is fine for any website to call your API with the visitor’s cookies attached. A malicious page only needs a logged-in visitor to read or change their data without the visitor noticing.',
          fix: 'Allowlist your own exact origins instead of reflecting the request’s Origin header. Only set `Access-Control-Allow-Credentials: true` for origins you control, and never combine it with a wildcard.',
          fixCode: `const allowed = new Set(["https://yourdomain.com", "https://www.yourdomain.com"]);\nconst origin = req.headers.origin;\nif (origin && allowed.has(origin)) {\n  res.setHeader("Access-Control-Allow-Origin", origin);\n  res.setHeader("Access-Control-Allow-Credentials", "true");\n  res.setHeader("Vary", "Origin");\n}`,
          fixLanguage: 'js',
          evidence: { file: url, snippet: receipt },
          confidence: 'high',
        }),
      );
    }

    if (!exposed) continue;
    exposedCount += 1;
    if (findings.filter((f) => f.id.startsWith('live-auth-open-')).length >= 6) continue;
    const receipt = exposed.mode === 'admin'
      ? `GET ${probe.path} → 200 OK · no login required · admin keys present: ${exposed.fields.join(', ')}`
      : `GET ${probe.path} → 200 OK · no login required · ${exposed.count ?? 1} ${exposed.count === 1 ? probe.noun.replace(/s$/, '') : probe.noun} · fields: ${exposed.fields.join(', ')}`;
    const dataDescription = exposed.mode === 'admin'
      ? `admin data (keys included: ${exposed.fields.join(', ')})`
      : `${exposed.count ?? 1} ${exposed.count === 1 ? probe.noun.replace(/s$/, '') : probe.noun} (fields included: ${exposed.fields.join(', ')}). No values are shown here — we never store the actual data.`;
    findings.push(
      findingBase({
        id: `live-auth-open-${shortHash(url)}`,
        category: 'auth',
        severity: probe.severity,
        title: probe.title,
        what: `We sent a plain GET to ${url} with no login, cookie, or API key. It answered 200 OK with ${dataDescription}`,
        why: 'That is private data leaving your building without a login. Anyone who guesses or finds the URL can pull the same data. Hiding the page in your UI does not help — they can call the API directly.',
        fix: 'Require a valid session inside this route and return 401 when it is missing. Check the session on the server (for example with getServerSession, Clerk’s auth(), or supabase.auth.getUser()), then make sure the caller is allowed to see the exact records they asked for.',
        fixCode: authFixCode(probe),
        fixLanguage: 'ts',
        evidence: { file: url, snippet: receipt },
        confidence: 'high',
      }),
    );
  }

  if (findings.filter((f) => f.id.startsWith('live-auth-open-')).length >= 6) {
    checks.push('Several more private-looking API paths were also open. We listed the first six.');
  }
  if (answered > 0) {
    checks.push(`Sent plain GET requests to ${AUTH_PROBES.length} common API paths without a login (users, admin, orders, account, session, and similar).`);
  }
  if (exposedCount === 0 && answered > 0) {
    checks.push('None of those paths returned private JSON without a login. Remember: this only covers the paths we tried.');
  }
  if (answered === 0) {
    checks.push('The API probe requests did not answer. The site may block automated clients; no auth findings were made.');
  }
  if (!corsFindingAdded) {
    checks.push('Sent an Origin header from a make-believe site; your API did not reflect it with credentials allowed.');
  }
  return { findings, checks, apiResponses, stats: { probed: AUTH_PROBES.length, answered, exposed: exposedCount } };
}

// ---------------------------------------------------------------------------
// HTTPS and cookie flags
// ---------------------------------------------------------------------------

function inspectHttps(finalUrl) {
  if (!finalUrl.startsWith('http://')) return [];
  return [
    findingBase({
      id: 'live-auth-http',
      category: 'auth',
      severity: 'high',
      title: 'Your site loads over plain HTTP',
      what: `The page was served from \`${finalUrl}\` without HTTPS. Passwords, session cookies, and form entries travel across the network in readable text.`,
      why: 'Anyone on the same Wi-Fi or between the visitor and your host can read or change what is sent. Browsers also mark HTTP pages “Not secure,” which quietly kills signup conversion.',
      fix: 'Put HTTPS in front of the site (most hosts do this automatically), then redirect every HTTP request to HTTPS and add the HSTS header.',
      fixCode: `# Redirect all HTTP traffic to HTTPS and tell browsers to stay there\nserver {\n  listen 80;\n  server_name yourdomain.com www.yourdomain.com;\n  return 301 https://$host$request_uri;\n}`,
      fixLanguage: 'nginx',
      evidence: { file: finalUrl, snippet: `GET ${finalUrl} → 200 OK over http://` },
      confidence: 'high',
    }),
  ];
}

export function inspectCookieFlags(setCookies, finalUrl) {
  const findings = [];
  const checks = [];
  const seenNames = new Set();
  const isHttps = finalUrl.startsWith('https://');
  let authCookies = 0;

  for (const header of setCookies) {
    const firstPart = String(header).split(';')[0];
    const name = firstPart.split('=')[0]?.trim();
    if (!name) continue;
    if (!/(?:sess|sid|token|auth|jwt|login|account|remember|user)/i.test(name)) continue;
    if (/(?:csrf|xsrf|consent|theme|locale|lang|analytics|ab_|debug)/i.test(name)) continue;
    if (seenNames.has(name)) continue;
    seenNames.add(name);
    authCookies += 1;
    const lower = String(header).toLowerCase();
    const hasHttpOnly = /;\s*httponly\b/.test(lower);
    const hasSecure = /;\s*secure\b/.test(lower);
    const sameSite = lower.match(/;\s*samesite=([a-z]+)/)?.[1] ?? null;
    const receipt = `Set-Cookie: ${name}=… ; ${hasHttpOnly ? 'HttpOnly' : 'NO HttpOnly'} ; ${hasSecure ? 'Secure' : 'NO Secure'} ; ${sameSite ? `SameSite=${sameSite}` : 'NO SameSite'}`;

    if (!hasHttpOnly) {
      findings.push(
        findingBase({
          id: `live-auth-cookie-httponly-${shortHash(name)}`,
          category: 'auth',
          severity: 'medium',
          title: `Your “${name}” cookie can be read by JavaScript`,
          what: `The server set an auth-like cookie named \`${name}\` without the \`HttpOnly\` flag. Any script on the page can read it with \`document.cookie\`.`,
          why: 'One bad third-party script, browser extension, or injected ad is enough to steal the cookie and sign in as the visitor. HttpOnly keeps it out of JavaScript’s reach.',
          fix: 'Set `HttpOnly` on every session or auth cookie. While you are there, set `Secure` and `SameSite=Lax`.',
          fixCode: `// Next.js route handler / server action\nresponse.cookies.set("session", token, {\n  httpOnly: true,\n  secure: true,\n  sameSite: "lax",\n  path: "/",\n  maxAge: 60 * 60 * 24 * 7,\n});`,
          fixLanguage: 'ts',
          evidence: { file: finalUrl, snippet: receipt },
          confidence: 'high',
        }),
      );
    }
    if (isHttps && !hasSecure) {
      findings.push(
        findingBase({
          id: `live-auth-cookie-secure-${shortHash(name)}`,
          category: 'auth',
          severity: 'medium',
          title: `Your “${name}” cookie is not marked Secure`,
          what: `The cookie named \`${name}\` was set without the \`Secure\` flag on your HTTPS site.`,
          why: 'Without Secure, the browser will also send it over an unencrypted HTTP request if one ever happens — for example, a mistyped link or an old image URL. That exposes the session in plain text.',
          fix: 'Add `Secure` to the cookie options. It should always be on for auth cookies in production.',
          fixCode: `response.cookies.set("session", token, {\n  httpOnly: true,\n  secure: true,\n  sameSite: "lax",\n  path: "/",\n});`,
          fixLanguage: 'ts',
          evidence: { file: finalUrl, snippet: receipt },
          confidence: 'high',
        }),
      );
    }
    if (!sameSite) {
      findings.push(
        findingBase({
          id: `live-auth-cookie-samesite-missing-${shortHash(name)}`,
          category: 'auth',
          severity: 'medium',
          title: `Your “${name}” cookie does not set SameSite`,
          what: `The cookie named \`${name}\` was set without a \`SameSite\` attribute.`,
          why: 'Without SameSite, browsers decide for themselves whether to send the cookie on requests started by other sites. Most default to Lax today, but older browsers do not, which leaves the session open to cross-site request forgery.',
          fix: 'Set `SameSite=Lax` (or `Strict` for admin cookies) on every auth cookie, together with `HttpOnly` and `Secure`.',
          fixCode: `response.cookies.set("session", token, {\n  httpOnly: true,\n  secure: true,\n  sameSite: "lax",\n  path: "/",\n});`,
          fixLanguage: 'ts',
          evidence: { file: finalUrl, snippet: receipt },
          confidence: 'high',
        }),
      );
    }
    if (sameSite === 'none' && !hasSecure) {
      findings.push(
        findingBase({
          id: `live-auth-cookie-samesite-${shortHash(name)}`,
          category: 'auth',
          severity: 'high',
          title: `Your “${name}” cookie has an unsafe SameSite setup`,
          what: `The cookie named \`${name}\` uses \`SameSite=None\` without \`Secure\`.`,
          why: 'Browsers reject this cookie outright, so logins can silently fail. If a browser does accept it, cross-site requests can carry the cookie.',
          fix: 'Use `SameSite=Lax` with `Secure` unless you truly need cross-site cookies. If you do, `SameSite=None` requires `Secure`.',
          fixCode: `response.cookies.set("session", token, {\n  httpOnly: true,\n  secure: true,\n  sameSite: "lax",\n  path: "/",\n});`,
          fixLanguage: 'ts',
          evidence: { file: finalUrl, snippet: receipt },
          confidence: 'high',
        }),
      );
    }
    if (hasHttpOnly && (hasSecure || !isHttps) && sameSite) {
      checks.push(`Auth cookie “${name}” has HttpOnly${hasSecure ? ', Secure' : ''}, and SameSite=${sameSite}.`);
    }
  }
  if (authCookies === 0) {
    checks.push('No auth-like cookies were set while loading public pages. Cookies set only after login are not visible from the outside.');
  }
  return { findings, checks };
}

// ---------------------------------------------------------------------------
// Live secrets: page HTML, scripts, exposed .env / .git
// ---------------------------------------------------------------------------

const ENV_PATHS = ['/.env', '/.env.local', '/.env.production', '/.env.development'];

function parseEnvAssignments(body) {
  const text = String(body).replace(/\r\n/g, '\n');
  if (/^\s*<(!doctype|html)/i.test(text) || /<html[\s>]/i.test(text.slice(0, 500))) return [];
  const assignments = [];
  for (const line of text.split('\n')) {
    const match = line.match(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=\s*(.*)$/);
    if (!match) continue;
    const value = match[2].trim().replace(/^(['"])([\s\S]*)\1$/, '$2');
    assignments.push({ key: match[1], value });
  }
  return assignments;
}

function isPublicEnvKey(key) {
  return /^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|VUE_APP_|GATSBY_|EXPO_PUBLIC_)/.test(key);
}

function isSensitiveEnvKey(key) {
  if (isPublicEnvKey(key)) return isPublicPrefixSecretName(key);
  return /(?:SECRET|SERVICE_ROLE|PASSWORD|PASSWD|PRIVATE|ACCESS_KEY|API_KEY|APIKEY|TOKEN|WEBHOOK|SIGNING|ENCRYPTION|JWT|CREDENTIAL|DSN|DATABASE_URL|DB_URL|REDIS_URL|MONGO_URL|CONNECTION_STRING)/i.test(key);
}

function envValueLooksReal(value, key) {
  const v = String(value ?? '').trim();
  if (!v) return false;
  if (/^(?:your|example|sample|placeholder|changeme|change[_-]?me|replace|dummy|fake|test|todo|xxx|<|\$\{)/i.test(v)) return false;
  if (isPublicEnvKey(key) && !isPublicPrefixSecretName(key)) return false;
  return v.length >= 6;
}

async function probeExposedEnv(origin, allowPrivate, strongSecretFindingsFor, update = () => {}) {
  const checked = [];
  for (const envPath of ENV_PATHS) {
    checked.push(envPath);
    let response;
    try {
      response = await nleaksFetch(`${origin}${envPath}`, {
        maxBytes: 160 * 1024,
        timeoutMs: 6500,
        maxRedirects: 0,
        allowPrivate,
        headers: { accept: 'text/plain, application/octet-stream;q=0.8, */*;q=0.1' },
      });
    } catch {
      update('keys', `GET ${envPath} → no answer`, undefined);
      continue;
    }
    if (response.status !== 200) {
      update('keys', `GET ${envPath} → ${response.status}`, undefined);
      continue;
    }
    if (/text\/html/i.test(response.contentType) && /<html[\s>]/i.test(response.body.slice(0, 1000))) {
      update('keys', `GET ${envPath} → 200 OK · HTML page, not an env file`, undefined);
      continue;
    }
    const assignments = parseEnvAssignments(response.body);
    if (assignments.length === 0) {
      update('keys', `GET ${envPath} → 200 OK · not an env file`, undefined);
      continue;
    }
    if (assignments.length < 2 && !isSensitiveEnvKey(assignments[0].key)) {
      update('keys', `GET ${envPath} → 200 OK · no secrets in it`, undefined);
      continue;
    }
    const sensitiveKeys = assignments.filter((a) => isSensitiveEnvKey(a.key) && envValueLooksReal(a.value, a.key)).map((a) => a.key);
    const strongOnPage = strongSecretFindingsFor(response.body, `${origin}${envPath}`);
    if (sensitiveKeys.length === 0 && strongOnPage.length === 0) {
      update('keys', `GET ${envPath} → 200 OK · no real secrets found`, undefined);
      continue;
    }
    update('keys', `GET ${envPath} → 200 OK · env file readable!`, undefined);

    const shownKeys = (sensitiveKeys.length > 0 ? sensitiveKeys : assignments.map((a) => a.key)).slice(0, 6);
    const keysPreview = shownKeys.map((key) => `${key}=••••••••`).join('\n');
    const url = `${origin}${envPath}`;
    return {
      finding: findingBase({
        id: `live-keys-env-${shortHash(url)}`,
        category: 'keys',
        severity: 'critical',
        title: 'Your .env file is public',
        what: `\`GET ${url}\` returned 200 OK with what looks like a real environment file (${assignments.length} variable${assignments.length === 1 ? '' : 's'}). It exposes ${shownKeys.join(', ')}. We masked the values here and did not store them.`,
        why: 'Environment files hold the keys to everything: database passwords, payment secrets, email providers. Anyone can download this file with a browser. Assume every value in it is already compromised.',
        fix: 'Rotate every secret in that file first — deleting the file is not enough once it has been served. Then block dotfiles on your host or CDN and keep `.env` files out of your build output and git.',
        fixCode: `# nginx: block hidden files (except .well-known) before they reach your app\nlocation ~ /\\.(?!well-known/) {\n  deny all;\n  return 404;\n}\n\n# Also: keep secrets in server-only env vars, never copy .env into public/ or dist/`,
        fixLanguage: 'nginx',
        evidence: { file: url, snippet: `GET ${envPath} → 200 OK\n${keysPreview}` },
        confidence: 'high',
      }),
      checked,
      foundAt: envPath,
    };
  }
  return { finding: null, checked };
}

async function probeExposedGit(origin, allowPrivate, update = () => {}) {
  let response;
  try {
    response = await nleaksFetch(`${origin}/.git/config`, {
      maxBytes: 64 * 1024,
      timeoutMs: 6500,
      maxRedirects: 0,
      allowPrivate,
      headers: { accept: 'text/plain, */*;q=0.1' },
    });
  } catch {
    update('keys', 'GET /.git/config → no answer', undefined);
    return { finding: null, checked: ['/.git/config'] };
  }
  const body = response.body ?? '';
  const looksHtml = /text\/html/i.test(response.contentType) && /<html[\s>]/i.test(body.slice(0, 800));
  const looksGit = response.status === 200 && !looksHtml && /\[core\]/i.test(body) && /(?:repositoryformatversion|bare\s*=|\[remote)/i.test(body);
  if (!looksGit) {
    update('keys', `GET /.git/config → ${statusText(response)}${looksHtml ? ' · HTML page, not Git' : ''}`, undefined);
    return { finding: null, checked: ['/.git/config'] };
  }
  update('keys', 'GET /.git/config → 200 OK · Git metadata exposed!', undefined);
  const url = `${origin}/.git/config`;
  return {
    finding: findingBase({
      id: `live-keys-git-${shortHash(url)}`,
      category: 'keys',
      severity: 'critical',
      title: 'Your .git folder is public',
      what: `\`GET ${url}\` returned 200 OK with a real Git configuration file. That means your repository metadata is being served from your live site.`,
      why: 'With `.git` exposed, anyone can download your source, commit history, and any secret that was ever committed and later “deleted.” The history is usually the bigger leak.',
      fix: 'Block dotfiles and `.git` on your host or CDN first. Then rotate every credential that ever touched the repo, and remove `.git` from deploys (`git archive` or your build step) so it never ships.',
      fixCode: `# nginx\nlocation ~ /\\.(?!well-known/) {\n  deny all;\n  return 404;\n}\n\n# Deploy without .git\nrsync -a --exclude='.git' ./ build-host:/var/www/site/`,
      fixLanguage: 'nginx',
      evidence: { file: url, snippet: 'GET /.git/config → 200 OK · Git repository metadata found' },
      confidence: 'high',
    }),
    checked: ['/.git/config'],
  };
}

async function runLiveSecrets({ origin, page, allowPrivate, update }) {
  const findings = [];
  const checks = [];
  const doc = parseDocument(String(page.html ?? ''));
  const base = new URL(page.finalUrl);
  const files = [];
  const assets = [];
  let inlineCount = 0;
  const scriptUrls = [];
  const styleUrls = [];
  const seenUrls = new Set();
  const seenStyles = new Set();

  for (const element of select(doc, 'script')) {
    const src = attr(element, 'src');
    if (src) {
      try {
        const resolved = new URL(src, base);
        if ((resolved.protocol === 'http:' || resolved.protocol === 'https:') && resolved.origin === base.origin && !seenUrls.has(resolved.href)) {
          seenUrls.add(resolved.href);
          scriptUrls.push(resolved.href);
        }
      } catch {
        // ignore malformed src
      }
      continue;
    }
    const type = (attr(element, 'type') ?? '').trim().toLowerCase();
    if (type && !['text/javascript', 'application/javascript', 'module', 'text/ecmascript', 'application/ecmascript'].includes(type)) continue;
    const code = innerHtml(element) ?? '';
    if (code.trim().length < 16) continue;
    inlineCount += 1;
    files.push({
      path: `${page.finalUrl}#inline-script-${inlineCount}`,
      text: code.slice(0, 1024 * 1024),
      kind: 'code',
      live: true,
      inline: true,
      isTest: false,
    });
  }

  for (const element of select(doc, 'link[href]')) {
    const rel = (attr(element, 'rel') ?? '').toLowerCase();
    if (!/(?:^|\s)stylesheet(?:\s|$)/.test(rel)) continue;
    try {
      const resolved = new URL(attr(element, 'href'), base);
      if ((resolved.protocol === 'http:' || resolved.protocol === 'https:') && resolved.origin === base.origin && !seenStyles.has(resolved.href)) {
        seenStyles.add(resolved.href);
        styleUrls.push(resolved.href);
      }
    } catch {
      // ignore malformed href
    }
  }

  const externalTargets = scriptUrls.slice(0, 14);
  const styleTargets = styleUrls.slice(0, 8);
  let totalBytes = 0;
  let scriptsFetched = 0;
  let stylesFetched = 0;
  const maxTotalBytes = 10 * 1024 * 1024;
  await mapLimit(externalTargets, 3, async (scriptUrl) => {
    const shown = eventPath(scriptUrl, origin);
    try {
      if (totalBytes >= maxTotalBytes) return;
      const response = await nleaksFetch(scriptUrl, {
        maxBytes: 1280 * 1024,
        timeoutMs: 7500,
        maxRedirects: 2,
        allowPrivate,
        headers: { accept: 'application/javascript, text/javascript, */*;q=0.1' },
      });
      if (response.status !== 200 || !response.body || response.body.trim().length < 16) {
        update?.('keys', `GET ${shown} → ${response.status === 200 ? '200 OK · empty script' : response.status}`, undefined);
        return;
      }
      if (/text\/html/i.test(response.contentType) && /<html[\s>]/i.test(response.body.slice(0, 300))) {
        update?.('keys', `GET ${shown} → 200 OK · HTML page, not JavaScript`, undefined);
        return;
      }
      if (totalBytes + response.bytes > maxTotalBytes) {
        update?.('keys', `GET ${shown} → skipped (script size budget reached)`, undefined);
        return;
      }
      totalBytes += response.bytes;
      scriptsFetched += 1;
      files.push({
        path: scriptUrl,
        text: response.body,
        kind: 'code',
        live: true,
        inline: false,
        isTest: false,
      });
      assets.push({ url: scriptUrl, kind: 'js', inline: false, text: response.body });
      update?.('keys', `GET ${shown} → 200 OK · ${formatKb(response.bytes)} JavaScript`, undefined);
    } catch {
      // Unreachable scripts are not findings; keep scanning the rest.
      update?.('keys', `GET ${shown} → no answer`, undefined);
    }
  });

  await mapLimit(styleTargets, 3, async (styleUrl) => {
    const shown = eventPath(styleUrl, origin);
    try {
      if (totalBytes >= maxTotalBytes) return;
      const response = await nleaksFetch(styleUrl, {
        maxBytes: 1280 * 1024,
        timeoutMs: 7500,
        maxRedirects: 2,
        allowPrivate,
        headers: { accept: 'text/css, */*;q=0.1' },
      });
      if (response.status !== 200 || !response.body || response.body.trim().length < 16) {
        update?.('keys', `GET ${shown} → ${response.status === 200 ? '200 OK · empty stylesheet' : response.status}`, undefined);
        return;
      }
      if (/text\/html/i.test(response.contentType) && /<html[\s>]/i.test(response.body.slice(0, 300))) {
        update?.('keys', `GET ${shown} → 200 OK · HTML page, not CSS`, undefined);
        return;
      }
      if (totalBytes + response.bytes > maxTotalBytes) {
        update?.('keys', `GET ${shown} → skipped (script size budget reached)`, undefined);
        return;
      }
      totalBytes += response.bytes;
      stylesFetched += 1;
      files.push({
        path: styleUrl,
        text: response.body,
        kind: 'code',
        live: true,
        inline: false,
        isTest: false,
      });
      assets.push({ url: styleUrl, kind: 'css', inline: false, text: response.body });
      update?.('keys', `GET ${shown} → 200 OK · ${formatKb(response.bytes)} CSS`, undefined);
    } catch {
      update?.('keys', `GET ${shown} → no answer`, undefined);
    }
  });

  // The page itself (inline config, data attributes, comments) is treated as public inline code.
  files.unshift({
    path: page.finalUrl,
    text: page.html.slice(0, 2 * 1024 * 1024),
    kind: 'code',
    live: true,
    inline: true,
    isTest: false,
  });

  const secretFindings = scanSecretsForFiles(files);
  findings.push(...secretFindings.slice(0, 8));
  checks.push(`Read the homepage HTML, ${inlineCount} inline script${inlineCount === 1 ? '' : 's'}, ${scriptsFetched} same-site JavaScript file${scriptsFetched === 1 ? '' : 's'}, and ${stylesFetched} stylesheet${stylesFetched === 1 ? '' : 's'} (${Math.round((totalBytes + page.html.length) / 1024)} KB) for live keys.`);
  if (secretFindings.length === 0) checks.push('No live keys found in the public page, scripts, or stylesheets we could load.');
  update?.(
    'keys',
    `Key scan: ${countLabel(secretFindings.length, 'finding')} across homepage HTML, ${countLabel(inlineCount, 'inline script')}, ${countLabel(scriptsFetched, 'JavaScript file')}, and ${countLabel(stylesFetched, 'stylesheet')}`,
    undefined,
  );

  // Exposed .env
  const envProbe = await probeExposedEnv(origin, allowPrivate, (body, url) => {
    return scanSecretsForFiles([{ path: url, text: body, kind: 'env', live: false, isTest: false }]);
  }, update);
  if (envProbe.finding) findings.push(envProbe.finding);
  else checks.push(`Checked ${envProbe.checked.join(', ')} — none were readable.`);

  // Exposed .git
  const gitProbe = await probeExposedGit(origin, allowPrivate, update);
  if (gitProbe.finding) findings.push(gitProbe.finding);
  else checks.push('Checked `/.git/config` — not readable.');

  return {
    findings: findings.slice(0, 10),
    checks,
    assets,
    stats: {
      scriptsScanned: scriptsFetched,
      stylesScanned: stylesFetched,
      inlineScripts: inlineCount,
      envPathsChecked: envProbe.checked.length,
    },
  };
}

// ---------------------------------------------------------------------------
// Live forms
// ---------------------------------------------------------------------------

async function checkFormAction(actionUrl, method, allowPrivate) {
  const url = new URL(actionUrl);
  // OPTIONS is a safe, read-only capability check. We never submit the form.
  let response;
  try {
    if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
      response = await nleaksFetch(url.href, {
        method: 'OPTIONS',
        maxBytes: 32 * 1024,
        timeoutMs: 6500,
        maxRedirects: 0,
        allowPrivate,
        headers: { accept: '*/*', origin: CANARY_ORIGIN },
      });
      if (response.status === 404) return { issue: 'missing', status: response.status };
      if (response.status >= 500) return { issue: 'server-error', status: response.status };
      const allow = response.headers.get('allow');
      if (allow) {
        const allowed = allow.split(',').map((m) => m.trim().toUpperCase());
        if (!allowed.includes(method) && !allowed.includes('*')) return { issue: 'method', status: response.status, allow };
      }
      return { issue: null, status: response.status, allow: allow ?? null };
    }
    response = await nleaksFetch(url.href, { maxBytes: 128 * 1024, timeoutMs: 6500, maxRedirects: 2, allowPrivate, headers: { accept: 'text/html, */*;q=0.1' } });
    if (response.status === 404 || response.status === 410) return { issue: 'missing', status: response.status };
    if (response.status >= 500) return { issue: 'server-error', status: response.status };
    return { issue: null, status: response.status };
  } catch {
    return { issue: null, status: 0, unreachable: true };
  }
}

function isSensitiveInput(type, name) {
  if (['password', 'email', 'tel'].includes(type)) return true;
  return /(?:email|password|passwd|phone|message|body|name|ssn|card|address)/i.test(name ?? '');
}

async function runLiveForms(pages, allowPrivate, update = () => {}) {
  const findings = [];
  const checks = [];
  let formsChecked = 0;
  let checkedActions = 0;
  let formsFound = 0;
  let pagesWithScripts = 0;

  for (const page of pages) {
    const doc = parseDocument(String(page.html ?? ''));
    if (select(doc, 'script').length > 0) pagesWithScripts += 1;
    const base = new URL(page.finalUrl);
    const formEls = select(doc, 'form').slice(0, 12);
    for (const el of formEls) {
      if (formsFound >= 14) break;
      formsFound += 1;
      const actionAttr = attr(el, 'action');
      const hasAction = actionAttr !== undefined;
      const method = (attr(el, 'method') || 'get').toUpperCase();
      const hasHandler = Boolean(attr(el, 'onsubmit') || attr(el, '@submit') || attr(el, 'v-on:submit') || attr(el, 'x-on:submit') || attr(el, 'on:submit'));
      const fields = select(el, 'input, textarea, select').map((input) => ({
        type: ((attr(input, 'type') || 'text') + '').toLowerCase(),
        name: attr(input, 'name') || '',
        tag: input.name?.toLowerCase() ?? '',
      }));
      const visibleFields = fields.filter((field) => !['hidden', 'submit', 'button', 'reset', 'image'].includes(field.type));
      const submitControls = select(el, 'button, input[type="submit"], input[type="image"]').length;
      const sensitive = fields.some((field) => field.tag === 'textarea' || isSensitiveInput(field.type, field.name));
      const actionAttrExistsEmpty = hasAction && actionAttr.trim() === '';
      const hasEmptyPage = (page.html.match(/<script\b/gi) ?? []).length === 0;

      if ((!hasAction || actionAttrExistsEmpty) && !hasHandler) {
        // Only call a live form “dead” when the page has no JavaScript at all; otherwise a script may attach the handler.
        if (hasEmptyPage && visibleFields.length > 0 && submitControls > 0) {
          formsChecked += 1;
          findings.push(
            findingBase({
              id: `live-forms-dead-${shortHash(`${page.finalUrl}:${formsFound}`)}`,
              category: 'forms',
              severity: 'high',
              title: 'This form has nowhere to send its data',
              what: `The form on \`${page.finalUrl}\` has no \`action\`, no \`onsubmit\` handler, and the page has no JavaScript. Pressing its button just reloads the page with the fields in the URL.`,
              why: 'Every visitor who tries to sign up or send a message will think it worked. Nothing reaches your backend or inbox.',
              fix: 'Give the form a real `action` and `method="post"` that reaches a working endpoint, or wire it to JavaScript with `fetch` — then check `response.ok` before showing success.',
              fixCode: `<form action="/api/contact" method="post">\n  <input name="email" type="email" required />\n  <button type="submit">Send</button>\n</form>`,
              fixLanguage: 'html',
              evidence: { file: page.finalUrl, snippet: `${innerHtml(el).split('\n')[0].slice(0, 160)}…` },
              confidence: 'high',
            }),
          );
        }
        continue;
      }
      if (!hasAction || actionAttrExistsEmpty || actionAttr.trim().startsWith('javascript:')) continue;

      formsChecked += 1;
      let actionUrl;
      try {
        actionUrl = new URL(actionAttr.trim(), base);
      } catch {
        continue;
      }
      if (!['http:', 'https:'].includes(actionUrl.protocol)) continue;

      const sameOrigin = actionUrl.origin === base.origin;
      const receiptBase = `Form on ${page.finalUrl} → ${method} ${actionUrl.href}`;

      if (base.protocol === 'https:' && actionUrl.protocol === 'http:') {
        findings.push(
          findingBase({
            id: `live-forms-mixed-${shortHash(`${page.finalUrl}:${actionUrl.href}:${formsFound}`)}`,
            category: 'forms',
            severity: 'high',
            title: 'This form sends its data over an unencrypted connection',
            what: `The page is loaded over HTTPS, but its form submits to \`${actionUrl.href}\` over plain HTTP. Browsers block or warn on this kind of mixed content.`,
            why: 'Either the submission is blocked outright (so the form silently does nothing) or the visitor’s details cross the network in readable text.',
            fix: 'Change the form action to an HTTPS URL, or better, a relative path like `/api/contact` so it always uses the same secure origin.',
            fixCode: `<form action="/api/contact" method="post">`,
            fixLanguage: 'html',
            evidence: { file: page.finalUrl, snippet: receiptBase },
            confidence: 'high',
          }),
        );
        continue;
      }

      if (!sameOrigin) continue; // Don't poke third-party form services.
      if (method === 'GET' && (!sensitive || fields.some((f) => /search|query|q$/i.test(f.name)))) continue;
      if (method === 'GET' && actionUrl.href === base.href) continue;

      checkedActions += 1;
      const result = await checkFormAction(actionUrl.href, method, allowPrivate);
      const probeMethod = method === 'GET' ? 'GET' : 'OPTIONS';
      const shown = eventPath(actionUrl.href, base.origin);
      let probeLine;
      if (result.unreachable) probeLine = `${probeMethod} ${shown} → no answer`;
      else if (result.issue === 'missing') probeLine = `${probeMethod} ${shown} → ${result.status} · form endpoint missing!`;
      else if (result.issue === 'server-error') probeLine = `${probeMethod} ${shown} → ${result.status} · server error!`;
      else if (result.issue === 'method') probeLine = `${probeMethod} ${shown} → ${result.status} · Allow: ${result.allow} (form sends ${method})`;
      else probeLine = `${probeMethod} ${shown} → ${result.status}${result.status === 200 ? ' OK' : ''}`;
      update('forms', probeLine, undefined);
      if (result.issue === 'missing') {
        findings.push(
          findingBase({
            id: `live-forms-missing-${shortHash(`${page.finalUrl}:${actionUrl.href}:${method}`)}`,
            category: 'forms',
            severity: 'high',
            title: `This form submits to a URL that returns ${result.status}`,
            what: `The form on \`${page.finalUrl}\` submits with ${method} to \`${actionUrl.pathname}\`, but that URL answered ${result.status}${method === 'GET' ? '' : ' to a read-only OPTIONS check'}.`,
            why: 'A form whose endpoint does not exist has no way to save the submission. On a static host a missing POST endpoint often returns a generic page with a 200, which is even harder to notice: the visitor sees “thanks” and the lead is gone.',
            fix: 'Point the form at a real API route, then verify it from the outside. If this is a static site, make sure the form service or serverless function is actually deployed at this path.',
            fixCode: `<form action="/api/contact" method="post" onSubmit={handleSubmit}>`,
            fixLanguage: 'html',
            evidence: { file: page.finalUrl, snippet: `${receiptBase} → ${result.status}${method === 'GET' ? '' : ' (OPTIONS)'}` },
            confidence: 'high',
          }),
        );
      } else if (result.issue === 'server-error') {
        findings.push(
          findingBase({
            id: `live-forms-500-${shortHash(`${page.finalUrl}:${actionUrl.href}:${method}`)}`,
            category: 'forms',
            severity: 'high',
            title: `This form submits to an endpoint that is throwing ${result.status} errors`,
            what: `The form on \`${page.finalUrl}\` submits with ${method} to \`${actionUrl.pathname}\`. A read-only check returned ${result.status}.`,
            why: 'If the endpoint is already failing on a safe probe, real submissions are probably failing too. Many forms still display a success message in that case.',
            fix: 'Open the server logs for this route, fix the exception, and make the handler return a non-2xx status on failure so the form can show an error instead of a false “thanks.”',
            fixCode: `try {\n  await saveSubmission(data);\n} catch (error) {\n  console.error("Form failed:", error);\n  return Response.json({ error: "Could not save" }, { status: 500 });\n}`,
            fixLanguage: 'ts',
            evidence: { file: page.finalUrl, snippet: `${receiptBase} → ${result.status}` },
            confidence: 'medium',
          }),
        );
      } else if (result.issue === 'method') {
        findings.push(
          findingBase({
            id: `live-forms-method-${shortHash(`${page.finalUrl}:${actionUrl.href}:${method}`)}`,
            category: 'forms',
            severity: 'high',
            title: `This form uses ${method}, but the endpoint does not accept it`,
            what: `The form on \`${page.finalUrl}\` submits to \`${actionUrl.pathname}\` with ${method}. A read-only OPTIONS request answered with \`Allow: ${result.allow}\`.`,
            why: 'The browser will get a 405 Method Not Allowed. If the form does not check `response.ok`, it can still tell the visitor it worked while nothing is saved.',
            fix: `Add a ${method} handler to this route (or change the form’s \`method\` to match what the endpoint accepts). Use POST for anything that writes data, then check \`response.ok\` before showing success.`,
            fixCode: `export async function POST(req: Request) {\n  // save the submission, then return 2xx only on success\n}`,
            fixLanguage: 'ts',
            evidence: { file: page.finalUrl, snippet: `${receiptBase} → OPTIONS ${result.status} · Allow: ${result.allow}` },
            confidence: 'medium',
          }),
        );
      }
    }
  }

  if (formsChecked > 0 && checkedActions > 0) {
    checks.push(`Checked ${formsChecked} form${formsChecked === 1 ? '' : 's'} on the live page${pages.length > 1 ? 's' : ''}, including a read-only OPTIONS/GET check of ${checkedActions} same-site action URL${checkedActions === 1 ? '' : 's'}. Form fields were never submitted.`);
  } else if (formsChecked > 0) {
    checks.push(`Looked at ${formsChecked} form${formsChecked === 1 ? '' : 's'} on the live page. External form services are not probed, and no form data was submitted.`);
  }
  checks.push('Webhook signature checks and unchecked form-handler errors need the source code. Scan your repo to inspect them.');

  const skipped = formsFound === 0;
  return {
    findings: findings.slice(0, 8),
    checks,
    skipped,
    skipReason: skipped
      ? 'No <form> elements were found on the live pages we loaded. If your signup is a JavaScript-only form, scan the repo to inspect its submit handler and webhooks.'
      : undefined,
    stats: { formsFound, formsChecked, checkedActions, pagesChecked: pages.length },
  };
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

function normalizeUrlInput(input) {
  const raw = String(input ?? '').trim();
  return /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
}

export async function scanLiveSite(inputUrl, options = {}) {
  const { update = () => {}, allowPrivate = process.env.NLEAKS_ALLOW_PRIVATE === 'true' } = options;
  update('prepare', 'Fetching your homepage…', 4);
  const startUrl = normalizeUrlInput(inputUrl);
  let home;
  try {
    home = await nleaksFetch(startUrl, {
      maxBytes: 2 * 1024 * 1024,
      timeoutMs: 10000,
      maxRedirects: 4,
      allowPrivate,
      headers: { accept: 'text/html, application/xhtml+xml;q=0.9, */*;q=0.1' },
    });
  } catch (error) {
    if (error instanceof NLeaksFetchError) throw error;
    throw new NLeaksFetchError('Could not load that page.', 'ENLEAKS_FETCH');
  }

  if (home.status === 401 || home.status === 403) {
    throw new NLeaksFetchError(`That page answered ${home.status}. It may be behind a login or blocking automated visitors, so there is nothing public to audit.`, 'ENLEAKS_BLOCKED_PAGE');
  }
  if (!home.ok) {
    throw new NLeaksFetchError(`That page answered ${home.status} ${home.headers.get('statusText') ?? ''}`.trim() + '. Double-check the URL and try again.', 'ENLEAKS_BAD_STATUS');
  }
  const contentType = home.contentType.toLowerCase();
  const looksHtml = contentType.includes('html') || /<html[\s>]/i.test(home.body.slice(0, 1000));
  if (!looksHtml) {
    throw new NLeaksFetchError(`That URL returned ${contentType.split(';')[0] || 'something other than HTML'}, not a web page. Point NLeaks at your site’s homepage.`, 'ENLEAKS_NOT_HTML');
  }

  const finalUrl = home.finalUrl;
  const origin = new URL(finalUrl).origin;
  update(
    'prepare',
    `GET ${eventPath(startUrl, origin)} → ${statusText(home)} · HTML · ${formatKb(home.bytes)}${home.redirected ? ` · landed on ${eventPath(finalUrl, origin)}` : ''}`,
    10,
  );
  for (const hop of home.redirectChain ?? []) {
    update('prepare', `↪ ${hop.status} redirect ${eventPath(hop.from, origin)} → ${eventPath(hop.to, origin)}`, 10);
  }
  const homeDoc = parseDocument(String(home.body ?? ''));
  const titleEl = selectOne('title', homeDoc);
  const pageTitle = ((titleEl ? textContent(titleEl) : '') || '').trim().slice(0, 160);
  const metaDescription = ((attr(selectOne('meta[name="description"]', homeDoc), 'content') ?? '') || '').trim().slice(0, 240);
  const generator = ((attr(selectOne('meta[name="generator"]', homeDoc), 'content') ?? '') || '').trim().slice(0, 80);
  update('prepare', 'Homepage loaded. Finding login and signup pages…', 12);

  // Fetch up to two same-origin login/signup pages so cookie flags and forms are not missed.
  const pages = [{ url: finalUrl, finalUrl, html: home.body, setCookies: home.setCookies }];
  const authLinks = [];
  const seenLinks = new Set();
  for (const element of select(homeDoc, 'a[href]')) {
    if (authLinks.length >= 2) continue;
    try {
      const resolved = new URL(attr(element, 'href'), finalUrl);
      if (resolved.origin !== origin) continue;
      if (!/(?:log[-_]?in|sign[-_]?in|sign[-_]?up|register|create[-_]?account|get[-_]?started|join)/i.test(resolved.pathname)) continue;
      const clean = `${resolved.origin}${resolved.pathname}`;
      if (clean === finalUrl || seenLinks.has(clean)) continue;
      seenLinks.add(clean);
      authLinks.push(clean);
    } catch {
      // ignore malformed links
    }
  }
  for (const link of authLinks) {
    const shown = eventPath(link, origin);
    try {
      const response = await nleaksFetch(link, {
        maxBytes: 2 * 1024 * 1024,
        timeoutMs: 8000,
        maxRedirects: 3,
        allowPrivate,
        headers: { accept: 'text/html, application/xhtml+xml;q=0.9, */*;q=0.1' },
      });
      if (response.ok && (response.contentType.includes('html') || /<html[\s>]/i.test(response.body.slice(0, 500)))) {
        pages.push({ url: link, finalUrl: response.finalUrl, html: response.body, setCookies: response.setCookies });
        update('prepare', `GET ${shown} → ${statusText(response)} · login/signup page`, 14);
      } else {
        update('prepare', `GET ${shown} → ${statusText(response)} · not an HTML page`, 14);
      }
    } catch {
      // A missing login page is not a finding; the homepage may use a modal.
      update('prepare', `GET ${shown} → no answer`, 14);
    }
  }

  // 1. Auth
  update('auth', 'Testing whether private API routes answer without a login…', 20);
  const authProbes = await runAuthProbes(origin, allowPrivate, update);
  const httpsFindings = inspectHttps(finalUrl);
  const allSetCookies = pages.flatMap((page) => page.setCookies ?? []);
  const cookieResult = inspectCookieFlags(allSetCookies, finalUrl);
  const authResult = {
    findings: [...httpsFindings, ...authProbes.findings, ...cookieResult.findings],
    checks: [...authProbes.checks, ...cookieResult.checks],
    stats: { ...authProbes.stats, pagesLoaded: pages.length },
    partial: false,
  };
  update(
    'auth',
    `Auth checks done: ${countLabel(authResult.findings.length, 'issue')} across ${authProbes.stats.answered} of ${authProbes.stats.probed} API paths that answered.`,
    34,
  );
  update('keys', 'Looking for leaked keys in the page and JavaScript…', 38);

  // 2. Keys
  const keysResult = await runLiveSecrets({
    origin,
    page: { finalUrl, html: home.body },
    allowPrivate,
    update,
  });
  update('keys', `Key scan done: ${countLabel(keysResult.findings.length, 'issue')}.`, 56);

  // 3. Public exposure: security headers, API docs, GraphQL introspection, debug paths, backups,
  // health endpoints, and source maps. Findings are split back to the category they belong to.
  update('exposure', 'Checking security headers, API docs, GraphQL, debug paths, backups, and health endpoints…', 60);
  const exposure = await scanLiveExposure({
    origin,
    finalUrl,
    homepageHeaders: home.headers,
    assets: keysResult.assets ?? [],
    apiResponses: authProbes.apiResponses ?? [],
    allowPrivate,
    update,
  });
  const exposureResult = {
    findings: [],
    checks: [],
    stats: { ...exposure.stats },
    partial: false,
  };
  const existingCors = authResult.findings.some((finding) => finding.id.startsWith('live-auth-cors-'));
  for (const finding of exposure.findings) {
    if (finding.category === 'auth') {
      if (existingCors && finding.id.startsWith('live-auth-cors-')) continue;
      authResult.findings.push(finding);
    } else if (finding.category === 'keys') {
      keysResult.findings.push(finding);
    } else {
      exposureResult.findings.push(finding);
    }
  }
  authResult.checks.push(...(exposure.checksByCategory?.auth ?? []));
  keysResult.checks.push(...(exposure.checksByCategory?.keys ?? []));
  exposureResult.checks.push(...(exposure.checksByCategory?.exposure ?? []));
  update('exposure', `Exposure checks done: ${countLabel(exposureResult.findings.length, 'issue')}.`, 68);

  // 4. Risky code & dependencies — impossible from the outside, and we say so.
  const codeResult = {
    findings: [],
    checks: [],
    skipped: true,
    skipReason: 'Risky code patterns (raw SQL, dynamic execution, uploads, XSS sinks, unsafe build configs) and dependency CVEs live in your source code, not the public page. Scan your GitHub repo or upload a .zip to check them.',
    stats: {},
    partial: false,
  };
  update('code', 'Risky code patterns and lockfiles need source code — skipping for a live URL.', 70);

  // 5. Database — impossible from the outside, and we say so.
  const databaseResult = {
    findings: [],
    checks: [],
    skipped: true,
    skipReason: 'Database indexes and migrations live in your code, not on the public page. Scan your GitHub repo or upload a .zip to check them.',
    stats: {},
    partial: false,
  };
  update('database', 'Database indexes need source code — skipping for a live URL.', 72);

  // 6. Forms & webhooks
  update('forms', 'Checking the forms on your page and where they submit…', 78);
  const liveForms = await runLiveForms(pages, allowPrivate, update);
  update(
    'forms',
    `Forms checked: ${countLabel(liveForms.stats.formsFound, 'form')} found, ${countLabel(liveForms.stats.checkedActions, 'submit target')} probed — ${countLabel(liveForms.findings.length, 'issue')}.`,
    82,
  );
  update('forms', 'Checking email DNS records (SPF, DMARC, MX)…', 86);
  const dnsResult = await runDnsChecks(new URL(finalUrl).hostname, {
    ...(options.dns ?? {}),
    onEvent: (detail) => update('forms', detail, 88),
  });
  const formsFindings = [...liveForms.findings, ...dnsResult.findings];
  const formsCheckedOrDns = !liveForms.skipped || Boolean(dnsResult.stats?.dnsChecked) || dnsResult.findings.length > 0;
  const formsResult = {
    findings: formsFindings,
    checks: [...liveForms.checks, ...dnsResult.checks],
    skipped: liveForms.skipped && !formsCheckedOrDns,
    skipReason: liveForms.skipped && !formsCheckedOrDns ? liveForms.skipReason : undefined,
    stats: { ...liveForms.stats, ...dnsResult.stats },
    partial: false,
  };
  update(
    'forms',
    dnsResult.stats?.dnsChecked
      ? `Email DNS checked for ${dnsResult.stats.dnsDomain}: ${countLabel(dnsResult.findings.length, 'DNS finding')}.`
      : 'Email DNS checks skipped for this host.',
    90,
  );

  update('report', 'Writing everything in plain English…', 97);

  return {
    meta: {
      finalUrl,
      pageTitle,
      description: metaDescription,
      generator,
      pagesChecked: pages.length,
      authPagesChecked: pages.length - 1,
      siteOrigin: origin,
    },
    categories: {
      auth: authResult,
      keys: keysResult,
      exposure: exposureResult,
      code: codeResult,
      database: databaseResult,
      forms: formsResult,
    },
  };
}
