import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { inspectCookieFlags, inspectExposedJson, scanLiveSite } from '../server/scanner/live.js';
import { isPublicAddress, nleaksFetch, NLeaksFetchError } from '../server/scanner/safe-fetch.js';
import { classifyDmarc, classifyMx, classifySpf, dnsSkipReason, emailDomainFor, runDnsChecks } from '../server/scanner/dns.js';

// Assembled at runtime so this file never looks like a real leak to scanners.
const STRIPE_RAW = ['sk', 'live', '51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz1234567890abcdef'].join('_');
const STRIPE_MIDDLE = '51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz';

async function withServer(handler, run) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    return await run(`http://127.0.0.1:${port}`, server);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

// ---------------------------------------------------------------------------
// Exposed JSON detection
// ---------------------------------------------------------------------------

const PEOPLE_PROBE = { kind: 'collection', mode: 'people' };
const ORDERS_PROBE = { kind: 'collection', mode: 'orders' };
const ME_PROBE = { kind: 'me', mode: 'people' };
const ADMIN_PROBE = { kind: 'admin', mode: 'any' };

test('inspectExposedJson recognises private records behind common shapes', () => {
  const list = inspectExposedJson([{ id: 1, name: 'Ada', email: 'ada@example.com' }], PEOPLE_PROBE);
  assert.ok(list);
  assert.equal(list.count, 1);
  assert.equal(list.mode, 'records');
  assert.deepEqual(list.fields.slice(0, 3), ['id', 'name', 'email']);
  assert.deepEqual(list.strongFields, ['email']);

  const wrapped = inspectExposedJson({ data: { users: [{ id: 2, username: 'grace', role: 'admin' }] } }, PEOPLE_PROBE);
  assert.ok(wrapped);
  assert.equal(wrapped.count, 1);
  assert.deepEqual(wrapped.strongFields, ['role']);

  const emails = inspectExposedJson(['a@example.com', 'b@example.com', 'not-an-email'], PEOPLE_PROBE);
  assert.equal(emails.count, 2);

  const me = inspectExposedJson({ user: { id: 'u_1', email: 'ada@example.com', plan: 'pro' } }, ME_PROBE);
  assert.ok(me);
  assert.equal(me.count, 1);
  assert.ok(me.strongFields.includes('email'));

  const orders = inspectExposedJson([{ id: 'o1', total: 4200, currency: 'usd', status: 'paid' }], ORDERS_PROBE);
  assert.ok(orders);
  assert.equal(orders.count, 1);

  const singleUser = inspectExposedJson({ id: 1, name: 'Ada', email: 'ada@example.com' }, { kind: 'collection', mode: 'people' });
  assert.ok(singleUser, 'a single user record returned from /api/users is still exposed data');
  assert.equal(singleUser.count, 1);
  assert.equal(singleUser.mode, 'records');

  const admin = inspectExposedJson({ users: 1240, revenue: 9820 }, ADMIN_PROBE);
  assert.ok(admin);
  assert.equal(admin.mode, 'admin');
  assert.ok(admin.fields.includes('users'));
});

test('inspectExposedJson ignores public, empty, and non-sensitive payloads', () => {
  assert.equal(inspectExposedJson({ status: 'ok', version: '1.2.0' }, PEOPLE_PROBE), null);
  assert.equal(inspectExposedJson([], PEOPLE_PROBE), null);
  assert.equal(inspectExposedJson([{ id: 1, name: 'Ada' }], ORDERS_PROBE), null);
  assert.equal(inspectExposedJson({ message: 'Unauthorized' }, ME_PROBE), null);
  assert.equal(inspectExposedJson(['hello', 'world'], PEOPLE_PROBE), null);
  assert.equal(inspectExposedJson({ users: 0, revenue: 0 }, ADMIN_PROBE), null);
  assert.equal(inspectExposedJson({ id: 1, title: 'Hello', status: 'open' }, PEOPLE_PROBE), null);
  assert.equal(inspectExposedJson('plain text', PEOPLE_PROBE), null);
  assert.equal(inspectExposedJson(null, PEOPLE_PROBE), null);
});

// ---------------------------------------------------------------------------
// SSRF + method guard
// ---------------------------------------------------------------------------

test('isPublicAddress blocks private, loopback, link-local, and mapped ranges', () => {
  for (const blocked of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.10', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', '::', 'fc00::1', 'fe80::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:c0a8:101', '::ffff:0:7f00:1', '::7f00:1', '2002:7f00:1::', '64:ff9b::7f00:1', 'not-an-ip']) {
    assert.equal(isPublicAddress(blocked), false, `${blocked} should be blocked`);
  }
  for (const allowed of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111']) {
    assert.equal(isPublicAddress(allowed), true, `${allowed} should be public`);
  }
});

test('nleaksFetch refuses private targets before connecting unless explicitly allowed', async () => {
  let hits = 0;
  await withServer((req, res) => {
    hits += 1;
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
  }, async (base) => {
    for (const target of [`${base}/`, 'http://localhost:9/', 'http://169.254.169.254/latest/meta-data/', 'http://[::1]:9/', 'http://10.0.0.8/']) {
      await assert.rejects(
        () => nleaksFetch(target, { allowPrivate: false }),
        (error) => error instanceof NLeaksFetchError && error.code === 'ENLEAKS_BLOCKED' && /private or local/i.test(error.message),
        `${target} should be blocked`,
      );
    }
    assert.equal(hits, 0, 'blocked targets must never reach the server');

    // Explicit opt-in (local development / tests) is the only way through.
    const allowed = await nleaksFetch(`${base}/`, { allowPrivate: true });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body, 'ok');
    assert.equal(hits, 1);
  });
});

test('nleaksFetch only permits GET, HEAD, and OPTIONS', async () => {
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    await assert.rejects(
      () => nleaksFetch('https://example.com/', { method, allowPrivate: true }),
      (error) => error instanceof NLeaksFetchError && error.code === 'ENLEAKS_METHOD',
    );
  }
});

test('scanLiveSite refuses a private URL when allowPrivate is off', async () => {
  let hits = 0;
  await withServer((req, res) => {
    hits += 1;
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<!doctype html><html><body>hi</body></html>');
  }, async (base) => {
    await assert.rejects(
      () => scanLiveSite(`${base}/`, { allowPrivate: false }),
      (error) => error instanceof NLeaksFetchError && error.code === 'ENLEAKS_BLOCKED',
    );
    assert.equal(hits, 0);
  });
});

// ---------------------------------------------------------------------------
// Full live scan against a local fixture site
// ---------------------------------------------------------------------------

test('a leaky site is caught: open user API, exposed .env, inline key, and a dead form action', async () => {
  const methods = [];
  const paths = [];
  await withServer((req, res) => {
    methods.push(req.method);
    const url = new URL(req.url, 'http://127.0.0.1');
    paths.push(`${req.method} ${url.pathname}`);
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html lang="en">
  <head><title>Leaky Fixture</title><meta name="description" content="A deliberately leaky test site."></head>
  <body>
    <h1>Welcome</h1>
    <script>window.__STRIPE__ = "${STRIPE_RAW}";</script>
    <form action="/api/contact" method="post">
      <input type="email" name="email" required />
      <button type="submit">Send</button>
    </form>
  </body>
</html>`);
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/users') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify([{ id: 1, name: 'Ada', email: 'ada@example.com' }]));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/.env') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      res.end(`STRIPE_SECRET_KEY=${STRIPE_RAW}\nDATABASE_URL=postgresql://app:realsecretpw@db.example.com:5432/prod\n`);
      return;
    }
    // Everything else is missing, including OPTIONS /api/contact.
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  }, async (base) => {
    const result = await scanLiveSite(`${base}/`, { allowPrivate: true });
    const { auth, keys, database, forms } = result.categories;
    const authTitles = auth.findings.map((finding) => finding.title);

    // Auth: open users endpoint and a plain-HTTP warning (the fixture has no TLS).
    const openUsers = auth.findings.find((finding) => finding.title === 'Your user list is open to anyone');
    assert.ok(openUsers, `expected the open user API finding, got: ${authTitles.join(' | ')}`);
    assert.equal(openUsers.severity, 'critical');
    assert.equal(openUsers.confidence, 'high');
    assert.equal(openUsers.evidence.file, `${base}/api/users`);
    assert.match(openUsers.evidence.snippet, /GET \/api\/users → 200 OK/);
    assert.match(openUsers.evidence.snippet, /no login required/);
    assert.equal(openUsers.evidence.snippet.includes('ada@example.com'), false, 'exposed values are never stored');
    assert.ok(auth.findings.some((finding) => finding.title === 'Your site loads over plain HTTP'));
    assert.equal(auth.findings.some((finding) => /Any website can make logged-in requests/.test(finding.title)), false);

    // Keys: exposed .env and the raw key baked into the page.
    const envFinding = keys.findings.find((finding) => finding.title === 'Your .env file is public');
    assert.ok(envFinding, 'expected the exposed .env finding');
    assert.equal(envFinding.severity, 'critical');
    assert.equal(envFinding.evidence.file, `${base}/.env`);
    assert.ok(envFinding.evidence.snippet.includes('STRIPE_SECRET_KEY=••••••••'));
    assert.ok(keys.findings.some((finding) => /Stripe live secret key/i.test(finding.title)), 'expected an inline-script key finding');

    // Database checks cannot run from outside — reported as skipped with a reason.
    assert.equal(database.skipped, true);
    assert.match(database.skipReason, /Database indexes and migrations live in your code/);
    assert.deepEqual(database.findings, []);

    // Forms: the action URL does not exist (OPTIONS answered 404).
    const deadForm = forms.findings.find((finding) => /submits to a URL that returns 404/.test(finding.title));
    assert.ok(deadForm, `expected the dead form finding, got: ${forms.findings.map((f) => f.title).join(' | ')}`);
    assert.equal(deadForm.severity, 'high');
    assert.equal(deadForm.evidence.file, `${base}/`);
    assert.match(deadForm.evidence.snippet, /POST http:\/\/127\.0\.0\.1:\d+\/api\/contact → 404 \(OPTIONS\)/);
    assert.equal(forms.skipped, false);

    // No raw secret value is retained anywhere in the report data.
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes(STRIPE_RAW), false);
    assert.equal(serialized.includes(STRIPE_MIDDLE), false);
    assert.equal(serialized.includes('realsecretpw'), false);
    assert.equal(serialized.includes('ada@example.com'), false);

    // Read-only guarantee: only GET and OPTIONS ever hit the fixture.
    const unexpected = methods.filter((method) => method !== 'GET' && method !== 'OPTIONS');
    assert.deepEqual(unexpected, [], `unexpected write requests: ${unexpected.join(', ')}`);
    assert.ok(methods.includes('OPTIONS'), 'the form target should be checked with OPTIONS');
    assert.equal(paths.some((entry) => entry.startsWith('POST ')), false);

    // Metadata for the report header.
    assert.equal(result.meta.pageTitle, 'Leaky Fixture');
    assert.equal(result.meta.siteOrigin, base);
    assert.ok(result.meta.pagesChecked >= 1);
  });
});

test('a clean site produces no findings apart from the plain-HTTP fixture warning', async () => {
  const methods = [];
  await withServer((req, res) => {
    methods.push(req.method);
    const url = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
      });
      res.end(`<!doctype html>
<html lang="en">
  <head><title>Clean Fixture</title></head>
  <body>
    <h1>All clear</h1>
    <script src="/app.js"></script>
    <form action="/api/contact" method="post">
      <input type="email" name="email" required />
      <button type="submit">Send</button>
    </form>
  </body>
</html>`);
      return;
    }
    if (req.method === 'GET' && url.pathname === '/app.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end('document.addEventListener("submit", () => console.log("clean fixture"));\n');
      return;
    }
    if (url.pathname === '/api/contact' && req.method === 'OPTIONS') {
      res.writeHead(204, { allow: 'POST, OPTIONS', 'ratelimit-limit': '60', 'ratelimit-remaining': '59' });
      res.end();
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  }, async (base) => {
    const result = await scanLiveSite(`${base}/`, { allowPrivate: true });
    const { auth, keys, database, forms } = result.categories;

    assert.deepEqual(keys.findings, []);
    assert.deepEqual(forms.findings, []);
    assert.equal(forms.skipped, false);
    assert.equal(forms.stats.formsFound, 1);
    assert.equal(forms.stats.checkedActions, 1);
    assert.equal(forms.stats.dnsChecked, false, 'the local fixture is an IP address, so DNS checks are skipped');
    assert.match(forms.checks.join(' '), /Email DNS checks skipped/);
    assert.equal(database.skipped, true);
    // The only auth finding allowed is the plain-HTTP warning caused by the local fixture itself.
    assert.ok(auth.findings.every((finding) => finding.id === 'live-auth-http'));
    assert.match(auth.checks.join(' '), /None of those paths returned private JSON without a login/);
    assert.equal(result.meta.pageTitle, 'Clean Fixture');
    assert.ok(result.meta.pagesChecked >= 1);

    const unexpected = methods.filter((method) => method !== 'GET' && method !== 'OPTIONS');
    assert.deepEqual(unexpected, []);
  });
});

test('a site that blocks automated visitors returns a plain-English error', async () => {
  await withServer((req, res) => {
    res.writeHead(403, { 'content-type': 'text/html' });
    res.end('<html><body>Forbidden</body></html>');
  }, async (base) => {
    await assert.rejects(
      () => scanLiveSite(`${base}/`, { allowPrivate: true }),
      (error) => error instanceof NLeaksFetchError && error.code === 'ENLEAKS_BLOCKED_PAGE' && /answered 403/.test(error.message),
    );
  });
});

test('a non-HTML URL is rejected with a clear message', async () => {
  await withServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  }, async (base) => {
    await assert.rejects(
      () => scanLiveSite(`${base}/`, { allowPrivate: true }),
      (error) => error instanceof NLeaksFetchError && error.code === 'ENLEAKS_NOT_HTML',
    );
  });
});

// ---------------------------------------------------------------------------
// Cookie flag findings
// ---------------------------------------------------------------------------

function cookieIds(header, url = 'https://app.example.com/') {
  return inspectCookieFlags([header], url).findings.map((finding) => finding.id);
}

test('cookie flags: missing HttpOnly, Secure, and SameSite are separate findings', () => {
  const bare = inspectCookieFlags(['session=abc; Path=/'], 'https://app.example.com/');
  const ids = bare.findings.map((finding) => finding.id);
  assert.equal(ids.length, 3);
  assert.ok(ids.some((id) => id.startsWith('live-auth-cookie-httponly-')));
  assert.ok(ids.some((id) => id.startsWith('live-auth-cookie-secure-')));
  assert.ok(ids.some((id) => id.startsWith('live-auth-cookie-samesite-missing-')));
  for (const finding of bare.findings) {
    assert.equal(finding.severity, 'medium');
    assert.ok(finding.evidence.snippet.includes('NO HttpOnly'));
    assert.ok(finding.evidence.snippet.includes('NO Secure'));
    assert.ok(finding.evidence.snippet.includes('NO SameSite'));
  }

  const missingSameSite = inspectCookieFlags(['session=abc; HttpOnly; Secure; Path=/'], 'https://app.example.com/');
  assert.deepEqual(missingSameSite.findings.map((finding) => finding.id.split('-').slice(0, 5).join('-')), ['live-auth-cookie-samesite-missing']);
  assert.match(missingSameSite.findings[0].title, /does not set SameSite/);
  assert.match(missingSameSite.findings[0].evidence.snippet, /NO SameSite/);

  const lax = inspectCookieFlags(['session=abc; HttpOnly; Secure; SameSite=Lax'], 'https://app.example.com/');
  assert.deepEqual(lax.findings, []);
  assert.match(lax.checks.join(' '), /has HttpOnly, Secure, and SameSite=lax/);
});

test('cookie flags: SameSite=None without Secure stays a distinct high finding alongside missing flag findings', () => {
  const noneWithoutSecure = inspectCookieFlags(['session=abc; HttpOnly; SameSite=None'], 'https://app.example.com/');
  const ids = noneWithoutSecure.findings.map((finding) => finding.id);
  const sameSiteNone = noneWithoutSecure.findings.find((finding) => finding.id.startsWith('live-auth-cookie-samesite-') && !finding.id.startsWith('live-auth-cookie-samesite-missing-'));
  assert.ok(sameSiteNone, 'expected the distinct SameSite=None without Secure finding');
  assert.equal(sameSiteNone.severity, 'high');
  assert.match(sameSiteNone.title, /unsafe SameSite setup/);
  assert.ok(ids.some((id) => id.startsWith('live-auth-cookie-secure-')));
  assert.equal(ids.some((id) => id.startsWith('live-auth-cookie-samesite-missing-')), false);
  assert.equal(ids.some((id) => id.startsWith('live-auth-cookie-httponly-')), false);

  // On plain HTTP the Secure flag finding is suppressed, but SameSite=None without Secure is still unsafe.
  const plainHttp = cookieIds('session=abc; HttpOnly; SameSite=None', 'http://127.0.0.1:3000/');
  assert.equal(plainHttp.length, 1);
  assert.ok(plainHttp[0].startsWith('live-auth-cookie-samesite-'));

  // Unrelated cookies and CSRF cookies are ignored.
  assert.deepEqual(cookieIds('theme=dark; HttpOnly'), []);
  assert.deepEqual(cookieIds('csrf_token=abc'), []);
});

// ---------------------------------------------------------------------------
// Email DNS checks (SPF / DMARC / MX) — pure classifiers and injected resolvers
// ---------------------------------------------------------------------------

test('DNS classifiers read SPF, DMARC, and MX record shapes', () => {
  assert.equal(classifySpf([]).status, 'missing');
  assert.equal(classifySpf(['google-site-verification=abc']).status, 'missing');
  assert.equal(classifySpf([['v=spf1 include:_spf.google.com -all']]).status, 'ok');
  assert.equal(classifySpf(['v=spf1 include:sendgrid.net ~all']).status, 'ok');
  assert.equal(classifySpf(['v=spf1 ?all']).status, 'weak');
  assert.equal(classifySpf(['v=spf1 include:x.com']).status, 'weak');
  assert.equal(classifySpf(['v=spf1 +all']).status, 'permissive');
  assert.equal(classifySpf(['v=spf1 all']).status, 'permissive');
  assert.equal(classifySpf(['v=spf1 -all', 'v=spf1 ~all']).status, 'multiple');

  assert.equal(classifyDmarc([]).status, 'missing');
  assert.equal(classifyDmarc(['v=spf1 -all']).status, 'missing');
  assert.equal(classifyDmarc(['v=DMARC1; p=reject; rua=mailto:dmarc@example.com']).status, 'ok');
  assert.equal(classifyDmarc(['v=DMARC1; p=quarantine']).status, 'ok');
  assert.equal(classifyDmarc(['v=DMARC1; p=none']).status, 'none');
  assert.equal(classifyDmarc(['v=DMARC1; rua=mailto:dmarc@example.com']).status, 'invalid');
  assert.equal(classifyDmarc(['v=DMARC1; p=bogus']).status, 'invalid');

  assert.equal(classifyMx([]).status, 'missing');
  assert.equal(classifyMx([{ exchange: 'mx1.example.com', priority: 10 }]).status, 'ok');
  assert.equal(classifyMx([{ exchange: '.', priority: 0 }]).status, 'null');
  assert.equal(classifyMx(['mx1.example.com']).status, 'ok');
});

test('emailDomainFor and dnsSkipReason handle subdomains, shared hosts, and local targets', () => {
  assert.equal(emailDomainFor('www.shop.example.co.uk'), 'example.co.uk');
  assert.equal(emailDomainFor('app.example.com'), 'example.com');
  assert.equal(emailDomainFor('example.com'), 'example.com');
  assert.equal(emailDomainFor('127.0.0.1'), null);
  assert.equal(emailDomainFor('foo.vercel.app'), null);

  assert.equal(dnsSkipReason('example.com'), null);
  assert.match(dnsSkipReason('127.0.0.1'), /IP/);
  assert.match(dnsSkipReason('::1'), /IP/);
  assert.match(dnsSkipReason('localhost'), /Localhost/i);
  assert.match(dnsSkipReason('intranet'), /single-label/i);
  assert.match(dnsSkipReason('printer.local'), /internal or reserved/i);
  assert.match(dnsSkipReason('staging.test'), /internal or reserved/i);
  assert.match(dnsSkipReason('my-app.vercel.app'), /shared hosting/i);
  assert.match(dnsSkipReason('my-app.netlify.app'), /shared hosting/i);
  assert.match(dnsSkipReason('project.web.app'), /shared hosting/i);
  assert.match(dnsSkipReason('me.github.io'), /shared hosting/i);
  assert.match(dnsSkipReason('app.fly.dev'), /shared hosting/i);
});

test('runDnsChecks skips IPs, localhost, reserved names, and shared hosting without calling DNS', async () => {
  const hosts = ['127.0.0.1', '::1', 'localhost', 'intranet', 'printer.local', 'staging.test', 'my-app.vercel.app', 'my-app.netlify.app', 'project.web.app', 'me.github.io', 'app.fly.dev'];
  for (const host of hosts) {
    let called = false;
    const result = await runDnsChecks(host, {
      resolveTxt: async () => { called = true; return []; },
      resolveMx: async () => { called = true; return []; },
    });
    assert.equal(result.skipped, true, `${host} should be skipped`);
    assert.equal(called, false, `${host} should not trigger a lookup`);
    assert.deepEqual(result.findings, []);
    assert.equal(result.stats.dnsChecked, false);
    assert.ok(result.skipReason.length > 10);
  }
});

test('runDnsChecks turns permissive SPF and missing DMARC/MX into plain-English findings', async () => {
  const result = await runDnsChecks('www.badbrand.co.uk', {
    resolveTxt: async (name) => {
      if (name === 'badbrand.co.uk') return [['v=spf1 +all']];
      return [];
    },
    resolveMx: async () => [],
  });

  assert.equal(result.skipped, false);
  assert.equal(result.stats.dnsChecked, true);
  assert.equal(result.stats.dnsDomain, 'badbrand.co.uk');
  assert.deepEqual(result.statuses, { spf: 'permissive', dmarc: 'missing', mx: 'missing' });

  const byId = Object.fromEntries(result.findings.map((finding) => [finding.id.split('-').slice(0, 3).join('-'), finding]));
  assert.equal(result.findings.length, 3);
  assert.equal(byId['dns-spf-permissive'].severity, 'high');
  assert.equal(byId['dns-spf-permissive'].category, 'forms');
  assert.match(byId['dns-spf-permissive'].title, /badbrand\.co\.uk/);
  assert.equal(byId['dns-spf-permissive'].evidence.file, 'TXT badbrand.co.uk');
  assert.match(byId['dns-spf-permissive'].evidence.snippet, /v=spf1 \+all/);
  assert.equal(byId['dns-dmarc-missing'].severity, 'medium');
  assert.equal(byId['dns-dmarc-missing'].evidence.file, 'TXT _dmarc.badbrand.co.uk');
  assert.equal(byId['dns-mx-missing'].severity, 'medium');
  assert.equal(byId['dns-mx-missing'].evidence.file, 'MX badbrand.co.uk');
  assert.equal(byId['dns-mx-missing'].confidence, 'high');
  for (const finding of result.findings) {
    assert.ok(finding.what && finding.why && finding.fix && finding.fixCode, `${finding.title} should have full copy`);
  }
  assert.match(result.checks.join(' '), /badbrand\.co\.uk/);
});

test('runDnsChecks flags multiple SPF, DMARC p=none, invalid DMARC, and weak SPF; null MX is only a note', async () => {
  const okMx = async () => [{ exchange: 'mx.mail.example.net', priority: 10 }];
  const okDmarc = async () => [['v=DMARC1; p=reject; rua=mailto:dmarc@example.net']];
  const okSpf = async () => [['v=spf1 include:_spf.google.com -all']];

  const multiple = await runDnsChecks('brandone.com', {
    resolveTxt: async (name) => (name.startsWith('_dmarc')
      ? [['v=DMARC1; p=none; rua=mailto:dmarc@brandone.com']]
      : [['v=spf1 include:a.example -all'], ['v=spf1 include:b.example ~all']]),
    resolveMx: okMx,
  });
  assert.ok(multiple.findings.some((f) => f.id.startsWith('dns-spf-multiple-') && f.severity === 'high'));
  assert.ok(multiple.findings.some((f) => f.id.startsWith('dns-dmarc-none-') && f.severity === 'medium'));
  assert.equal(multiple.findings.some((f) => f.id.startsWith('dns-mx-')), false);

  const invalid = await runDnsChecks('brandtwo.com', {
    resolveTxt: async (name) => (name.startsWith('_dmarc')
      ? [['v=DMARC1; rua=mailto:dmarc@brandtwo.com']]
      : [['v=spf1 -all']]),
    resolveMx: okMx,
  });
  assert.equal(invalid.findings.length, 1);
  assert.ok(invalid.findings[0].id.startsWith('dns-dmarc-invalid-'));
  assert.equal(invalid.findings[0].severity, 'medium');

  const weak = await runDnsChecks('brandthree.com', {
    resolveTxt: async (name) => (name.startsWith('_dmarc') ? [['v=DMARC1; p=reject']] : [['v=spf1 ?all']]),
    resolveMx: okMx,
  });
  assert.equal(weak.findings.length, 1);
  assert.ok(weak.findings[0].id.startsWith('dns-spf-weak-'));
  assert.equal(weak.findings[0].severity, 'medium');

  const nullMx = await runDnsChecks('brandfour.com', {
    resolveTxt: async (name) => (name.startsWith('_dmarc') ? await okDmarc() : await okSpf()),
    resolveMx: async () => [{ exchange: '.', priority: 0 }],
  });
  assert.deepEqual(nullMx.findings, []);
  assert.deepEqual(nullMx.statuses, { spf: 'ok', dmarc: 'ok', mx: 'null' });
  assert.match(nullMx.checks.join(' '), /null MX/);
});

test('runDnsChecks reports every DNS lookup through onEvent', async () => {
  const events = [];
  await runDnsChecks('www.brand.co.uk', {
    resolveTxt: async (name) => (name.startsWith('_dmarc') ? [['v=DMARC1; p=reject']] : [['v=spf1 -all']]),
    resolveMx: async () => [{ exchange: 'mx1.brand.co.uk', priority: 10 }],
    onEvent: (detail) => events.push(detail),
  });
  assert.deepEqual(events, [
    'DNS TXT brand.co.uk → SPF ok',
    'DNS TXT _dmarc.brand.co.uk → DMARC ok',
    'DNS MX brand.co.uk → 1 mail server',
  ]);

  const skipped = [];
  await runDnsChecks('127.0.0.1', { onEvent: (detail) => skipped.push(detail) });
  assert.equal(skipped.length, 1);
  assert.match(skipped[0], /Email DNS checks skipped/);
});

test('runDnsChecks turns lookup failures into check notes instead of findings', async () => {
  const servfail = async () => {
    const error = new Error('server failure');
    error.code = 'ESERVFAIL';
    throw error;
  };
  const failed = await runDnsChecks('brandfive.com', { resolveTxt: servfail, resolveMx: servfail });
  assert.deepEqual(failed.findings, []);
  assert.equal(failed.stats.dnsChecked, true);
  assert.match(failed.checks.join(' '), /did not answer \(ESERVFAIL\)/);

  const timedOut = await runDnsChecks('brandsix.com', {
    resolveTxt: () => new Promise(() => {}),
    resolveMx: () => new Promise(() => {}),
    timeoutMs: 25,
  });
  assert.deepEqual(timedOut.findings, []);
  assert.match(timedOut.checks.join(' '), /did not answer \(ETIMEOUT\)/);

  const nodata = async () => {
    const error = new Error('no records');
    error.code = 'ENODATA';
    throw error;
  };
  const empty = await runDnsChecks('brandseven.com', { resolveTxt: nodata, resolveMx: nodata });
  assert.equal(empty.findings.length, 3, 'NODATA means missing records, which are findings');
  assert.equal(empty.checks.join(' ').includes('did not answer'), false);
});
