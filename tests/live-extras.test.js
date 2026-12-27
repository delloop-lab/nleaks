import test from 'node:test';
import assert from 'node:assert/strict';
import {
  corsIssue,
  inspectApiDoc,
  inspectBackupResponse,
  inspectDebugResponse,
  inspectGraphqlResponse,
  inspectHealthResponse,
  inspectRateLimitHeaders,
  inspectSecurityHeaders,
  scanLiveExposure,
} from '../server/scanner/live-extras.js';

function response(body, status = 200, contentType = 'application/json', extra = {}) {
  return {
    status,
    contentType,
    body: typeof body === 'string' ? body : JSON.stringify(body),
    headers: {},
    truncated: false,
    ...extra,
  };
}

const GOOD_HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
};

// ---------------------------------------------------------------------------
// Header, CORS, and rate-limit checks
// ---------------------------------------------------------------------------

test('security headers pass when all four are present, and missing headers are flagged with the right severity', () => {
  const good = inspectSecurityHeaders(GOOD_HEADERS, 'https://example.com/');
  assert.deepEqual(good.findings, []);
  assert.equal(good.checks.length, 4);
  assert.equal(good.stats.headersChecked, 4);

  const missingHttps = inspectSecurityHeaders({}, 'https://example.com/');
  assert.deepEqual(
    missingHttps.findings.map((finding) => `${finding.severity}:${finding.title}`),
    [
      'medium:Your site has no Content-Security-Policy',
      'medium:Your HTTPS site does not send HSTS',
      'medium:Your site can be framed by another website',
      'low:Your site lets browsers guess file types',
    ],
  );
  for (const finding of missingHttps.findings) {
    assert.equal(finding.category, 'exposure');
    assert.ok(finding.severityNote && finding.blastRadius);
    assert.equal(finding.playbook.length, 3);
    assert.match(finding.fixPrompt, /^Fix only this NLeaks finding\./);
  }

  const missingHttp = inspectSecurityHeaders({}, 'http://example.com/');
  assert.equal(missingHttp.findings.some((finding) => finding.id === 'live-exposure-header-hsts'), false, 'HSTS is not judged on plain HTTP');
  assert.ok(missingHttp.checks.some((check) => /HSTS is not checked on plain-HTTP targets/.test(check)));
  assert.equal(missingHttp.stats.headersChecked, 3);

  const cspFrames = inspectSecurityHeaders(
    { 'content-security-policy': "default-src 'self'; frame-ancestors 'self'", 'x-content-type-options': 'nosniff' },
    'http://example.com/',
  );
  assert.equal(cspFrames.findings.some((finding) => finding.id === 'live-exposure-header-xfo'), false, 'frame-ancestors counts as clickjacking protection');
  assert.ok(cspFrames.checks.some((check) => /frame-ancestors/.test(check)));

  const badValues = inspectSecurityHeaders(
    { 'strict-transport-security': 'max-age=0', 'x-frame-options': 'ALLOWALL', 'x-content-type-options': 'wrong' },
    'https://example.com/',
  );
  assert.ok(badValues.findings.some((finding) => finding.id === 'live-exposure-header-hsts' && /switched off/.test(finding.title)));
  assert.ok(badValues.findings.some((finding) => finding.id === 'live-exposure-header-xfo' && /invalid/.test(finding.what)));
  assert.ok(badValues.findings.some((finding) => finding.id === 'live-exposure-header-xcto'));
});

test('corsIssue only flags credentialed wildcard, null, or reflected origins', () => {
  const canary = 'https://nleaks-canary.example';
  assert.deepEqual(corsIssue({ 'access-control-allow-origin': canary, 'access-control-allow-credentials': 'true' }, canary), {
    type: 'reflect-credentials', acao: canary, acac: true,
  });
  assert.equal(corsIssue({ 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' }, canary).type, 'wildcard-credentials');
  assert.equal(corsIssue({ 'access-control-allow-origin': 'null', 'access-control-allow-credentials': 'true' }, canary).type, 'null-credentials');
  assert.equal(corsIssue({ 'access-control-allow-origin': '*' }, canary), null, 'wildcard without credentials is not flagged as credential theft');
  assert.equal(corsIssue({ 'access-control-allow-origin': 'https://www.example.com', 'access-control-allow-credentials': 'true' }, canary), null);
  assert.equal(corsIssue({}, canary), null);
});

test('rate-limit header check only flags answering endpoints and accepts either RateLimit-* or X-RateLimit-*', () => {
  const noAnswer = inspectRateLimitHeaders([{ status: 404, path: '/api/users', headers: {} }, { status: 0, path: '/api/x', headers: {} }]);
  assert.deepEqual(noAnswer.findings, []);
  assert.match(noAnswer.checks[0], /No API endpoint answered/);

  const limited = inspectRateLimitHeaders([
    { status: 200, path: '/api/users', headers: { 'X-RateLimit-Limit': '60', 'X-RateLimit-Remaining': '59' } },
    { status: 401, path: '/api/me', headers: {} },
  ]);
  assert.deepEqual(limited.findings, []);
  assert.match(limited.checks[0], /1 of 2 answering API endpoints sent rate-limit headers/);

  const unlimited = inspectRateLimitHeaders([
    { status: 200, path: '/api/users', headers: {} },
    { status: 401, path: '/api/me', headers: {} },
    { status: 404, path: '/api/nope', headers: {} },
  ]);
  assert.equal(unlimited.findings.length, 1);
  const [finding] = unlimited.findings;
  assert.equal(finding.category, 'auth');
  assert.equal(finding.severity, 'medium');
  assert.match(finding.title, /show no rate limiting/);
  assert.match(finding.what, /2 API endpoints answered/);
  assert.ok(finding.what.includes('/api/users, /api/me'));
  assert.equal(finding.playbook.length, 3);
});

// ---------------------------------------------------------------------------
// Response classifiers
// ---------------------------------------------------------------------------

test('inspectApiDoc recognises OpenAPI/Swagger JSON and Swagger/Redoc/Scalar UI pages', () => {
  const spec = inspectApiDoc('/openapi.json', response({ openapi: '3.1.0', info: { title: 'x' }, paths: { '/a': {}, '/b': {}, '/c': {} } }));
  assert.deepEqual(spec, { kind: 'schema', paths: 3, version: '3.1.0', title: 'Your OpenAPI specification is open to everyone' });

  const swagger2 = inspectApiDoc('/swagger.json', response({ swagger: '2.0', paths: { '/a': {} }, definitions: {} }));
  assert.equal(swagger2.kind, 'schema');
  assert.equal(swagger2.paths, 1);

  const ui = inspectApiDoc('/docs', response('<html><body><div id="swagger-ui"></div><script src="swagger-ui-bundle.js"></script></body></html>', 200, 'text/html'));
  assert.equal(ui.kind, 'ui');
  assert.equal(ui.marker, 'swagger-ui');

  const redoc = inspectApiDoc('/docs', response('<html><body><redoc spec-url="/openapi.json"></redoc></body></html>', 200, 'text/html'));
  assert.equal(redoc.kind, 'ui');
  assert.match(redoc.marker, /redoc/i);

  assert.equal(inspectApiDoc('/x', response({ openapi: '3.1.0' })), null, 'a spec needs paths or components/definitions');
  assert.equal(inspectApiDoc('/x', response({ hello: 'world' })), null);
  assert.equal(inspectApiDoc('/docs', response('<html><body>Our API guide</body></html>', 200, 'text/html')), null);
  assert.equal(inspectApiDoc('/openapi.json', response({ openapi: '3.1.0', paths: { '/a': {} } }, 404)), null);
});

test('inspectGraphqlResponse only flags a successful introspection payload', () => {
  const hit = inspectGraphqlResponse(response({ data: { __schema: { types: [{ name: 'Query' }, { name: 'User' }], queryType: { name: 'Query' }, mutationType: { name: 'Mutation' } } } }));
  assert.deepEqual(hit, { types: 2, queryType: 'Query', mutationType: 'Mutation' });

  assert.equal(inspectGraphqlResponse(response({ data: null, errors: [{ message: 'Introspection is disabled' }] })), null);
  assert.equal(inspectGraphqlResponse(response('<html><body>GraphQL Playground</body></html>', 200, 'text/html')), null);
  assert.equal(inspectGraphqlResponse(response({ data: { __schema: { types: [] } } }, 400)), null);
});

test('inspectDebugResponse detects env/config JSON, phpinfo and framework debug pages, and profiler indexes', () => {
  const env = inspectDebugResponse('/api/debug', response({ env: { NODE_ENV: 'production' }, database_url: 'postgres://x', uptime: 12 }));
  assert.equal(env.reason, 'JSON debug data');
  assert.deepEqual(env.fields, ['env', 'database_url']);

  const single = inspectDebugResponse('/debug/env', response({ env: { SECRET: 'x' } }));
  assert.equal(single.reason, 'JSON debug data', 'one sensitive field is enough on a debug path');

  const ordinary = inspectDebugResponse('/api/status', response({ ok: true, users: 4 }));
  assert.equal(ordinary, null);

  const php = inspectDebugResponse('/debug', response('<html><body><h1>phpinfo()</h1><p>PHP Version 8.3</p></body></html>', 200, 'text/html'));
  assert.equal(php.reason, 'debug page');

  const werkzeug = inspectDebugResponse('/oops', response('<html><body>Werkzeug Debugger</body></html>', 200, 'text/html'));
  assert.equal(werkzeug.reason, 'debug page');

  const pprof = inspectDebugResponse('/debug/pprof/', response('<html><a href="goroutine">goroutine profile</a> <a href="heap">heap profile</a></html>', 200, 'text/html'));
  assert.equal(pprof.reason, 'profiler index');

  const emptyIndex = inspectDebugResponse('/debug/pprof/', response('<html><body>Nothing here</body></html>', 200, 'text/html'));
  assert.equal(emptyIndex, null, 'an ordinary HTML page is not a profiler');

  const expvar = inspectDebugResponse('/debug/vars', response('{"cmdline":["app"],"memstats":{"Alloc":1}}', 200, 'text/plain'));
  assert.equal(expvar.reason, 'expvar data');
});

test('inspectBackupResponse detects SQL dumps, env backups, config backups, and zip/gzip archives', () => {
  const sql = inspectBackupResponse('/backup.sql', response('-- PostgreSQL database dump\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);', 200, 'text/plain'));
  assert.deepEqual(sql, { kind: 'sql', detail: 'CREATE TABLE' });

  const env = inspectBackupResponse('/.env.bak', response('DEBUG=false\nSTRIPE_SECRET_KEY=sk_live_example\nDATABASE_URL=postgres://x', 200, 'text/plain'));
  assert.equal(env.kind, 'environment file');
  assert.match(env.detail, /STRIPE_SECRET_KEY=••••••••/);
  assert.ok(env.detail.includes('DATABASE_URL=••••••••'));
  assert.equal(env.detail.includes('sk_live_example'), false, 'backup evidence masks values');

  const config = inspectBackupResponse('/config.json.bak', response({ database_url: 'postgres://x', api_key: 'abc' }));
  assert.equal(config.kind, 'config backup');
  assert.ok(config.detail.includes('database_url'));

  const zip = inspectBackupResponse('/backup.zip', { status: 200, contentType: 'application/zip', body: '', buffer: Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00]) });
  assert.equal(zip.kind, 'zip archive');
  const gz = inspectBackupResponse('/site.tar.gz', { status: 200, contentType: 'application/gzip', body: '', buffer: Buffer.from([0x1f, 0x8b, 0x08, 0x00]) });
  assert.equal(gz.kind, 'gzip archive');

  assert.equal(inspectBackupResponse('/backup.sql', response('<html><body>Page not found</body></html>', 200, 'text/html')), null);
  assert.equal(inspectBackupResponse('/backup.sql', response('SELECT 1;', 200, 'text/plain')), null);
  assert.equal(inspectBackupResponse('/index.html', response('<html>hi</html>', 200, 'text/html')), null);
});

test('inspectHealthResponse separates env/secret leakage from version/build detail', () => {
  const medium = inspectHealthResponse(response({ ok: true, database: 'connected', version: '1.2.3', env: 'production' }));
  assert.deepEqual(medium, { severity: 'medium', fields: ['database', 'env', 'version'] });

  const low = inspectHealthResponse(response({ status: 'ok', runtime: 'node', uptime: 10, commit: 'abc123' }));
  assert.deepEqual(low, { severity: 'low', fields: ['runtime', 'uptime', 'commit'] });

  assert.equal(inspectHealthResponse(response({ ok: true })), null);
  assert.equal(inspectHealthResponse(response({ status: 'healthy' })), null);
  assert.equal(inspectHealthResponse(response('<html><body>OK</body></html>', 200, 'text/html')), null);
  assert.equal(inspectHealthResponse(response({ ok: true, version: '1.0.0' }, 503)), null);
});

// ---------------------------------------------------------------------------
// Full live exposure sweep with an injected fetcher
// ---------------------------------------------------------------------------

test('scanLiveExposure runs read-only GET probes and reports docs, GraphQL, debug, backups, health, source maps, CORS, headers, and rate limits', async () => {
  const fetched = [];
  const fetchImpl = async (url, options = {}) => {
    fetched.push({ url, options });
    const parsed = new URL(url);
    if (parsed.pathname === '/openapi.json') {
      return response({ openapi: '3.1.0', info: { title: 'Demo' }, paths: { '/api/notes': {}, '/api/admin/users': {} } });
    }
    if (parsed.pathname === '/graphql' && parsed.searchParams.get('query')) {
      return response({ data: { __schema: { types: [{ name: 'Query' }, { name: 'Mutation' }], queryType: { name: 'Query' }, mutationType: { name: 'Mutation' } } } });
    }
    if (parsed.pathname === '/api/debug') {
      return response({ env: { STRIPE_SECRET: 'hidden' }, config: { region: 'us' } });
    }
    if (parsed.pathname === '/backup.sql') {
      return response('INSERT INTO users VALUES (1);', 200, 'text/plain');
    }
    if (parsed.pathname === '/api/health') {
      return response({ ok: true, version: '2.0.0' });
    }
    if (parsed.pathname === '/assets/app.js.map') {
      return response({ version: 3, sources: ['src/main.ts', 'src/admin.ts'], mappings: '' });
    }
    return { status: 404, contentType: 'text/plain', body: 'Not found', headers: {}, truncated: false };
  };

  const result = await scanLiveExposure({
    origin: 'https://example.com',
    finalUrl: 'https://example.com/',
    homepageHeaders: GOOD_HEADERS,
    assets: [
      { url: 'https://example.com/assets/app.js', kind: 'js', inline: false, text: 'console.log("hi");\n//# sourceMappingURL=app.js.map\n' },
      { url: 'https://example.com/assets/inline.js', kind: 'js', inline: true, text: 'alert(1)' },
      { url: 'https://example.com/assets/logo.png', kind: 'image', inline: false, text: '' },
    ],
    apiResponses: [
      {
        path: '/api/users',
        url: 'https://example.com/api/users',
        status: 200,
        headers: { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' },
      },
    ],
    fetchImpl,
  });

  const titles = result.findings.map((finding) => `${finding.severity}:${finding.category}:${finding.title}`);
  assert.ok(titles.includes('high:auth:Your API allows any website with credentials (wildcard CORS)'));
  assert.ok(titles.includes('medium:auth:Your API answers show no rate limiting'));
  assert.ok(titles.includes('medium:keys:A production source map is publicly readable'));
  assert.ok(titles.includes('high:exposure:Your OpenAPI specification is open to everyone'));
  assert.ok(titles.includes('high:exposure:GraphQL introspection is open to anyone'));
  assert.ok(titles.includes('high:exposure:A debug endpoint is publicly exposing app internals'));
  assert.ok(titles.includes('critical:exposure:A database backup is downloadable from your site'));
  assert.ok(titles.includes('low:exposure:Your health endpoint reveals more than up/down'));

  assert.equal(result.findings.every((finding) => finding.playbook?.length === 3 && finding.fixPrompt && finding.blastRadius), true);
  assert.ok(result.checksByCategory.auth.length >= 1);
  assert.ok(result.checksByCategory.auth.some((check) => /rate-limit headers/i.test(check)));
  assert.ok(result.checksByCategory.keys.length >= 1);
  assert.ok(result.checksByCategory.exposure.length >= 8);
  assert.ok(result.checksByCategory.exposure.some((check) => /Content-Security-Policy is present/.test(check)));
  assert.equal(result.stats.headersChecked, 4);
  assert.equal(result.stats.apiDocsFound, 1);
  assert.equal(result.stats.graphqlExposed, true);
  assert.equal(result.stats.debugFound, 1);
  assert.equal(result.stats.backupsFound, 1);
  assert.equal(result.stats.healthChecked, 6);

  // Read-only guarantee: every request is a GET (no method override at all), and introspection is a query string.
  for (const call of fetched) {
    assert.ok(call.options.method === undefined || call.options.method === 'GET', `non-GET request: ${call.options.method} ${call.url}`);
  }
  const graphqlCall = fetched.find((call) => call.url.startsWith('https://example.com/graphql'));
  assert.ok(graphqlCall.url.includes('query='));
  assert.ok(decodeURIComponent(graphqlCall.url).includes('__schema'));
  const mapCall = fetched.find((call) => call.url === 'https://example.com/assets/app.js.map');
  assert.ok(mapCall, 'the explicit sourceMappingURL is fetched');
  assert.equal(fetched.some((call) => call.url.includes('inline.js')), false, 'inline scripts are not fetched');
  assert.equal(fetched.some((call) => call.url.includes('logo.png')), false, 'non-JS/CSS assets are not fetched');
  assert.ok(fetched.some((call) => call.url === 'https://example.com/backup.sql'));
  assert.ok(fetched.some((call) => call.url === 'https://example.com/debug/vars'));
});

test('scanLiveExposure finds nothing on a clean site with good headers and only 404 probes', async () => {
  let count = 0;
  const fetchImpl = async (url) => {
    count += 1;
    const parsed = new URL(url);
    return { status: 404, contentType: 'text/plain', body: `No route for ${parsed.pathname}`, headers: {}, truncated: false };
  };
  const result = await scanLiveExposure({
    origin: 'https://clean.example',
    finalUrl: 'https://clean.example/',
    homepageHeaders: GOOD_HEADERS,
    assets: [],
    apiResponses: [],
    fetchImpl,
  });
  assert.deepEqual(result.findings, []);
  assert.ok(count > 30, 'the probe groups ran');
  assert.ok(result.checksByCategory.exposure.some((check) => /Checked 9 common API documentation paths/.test(check)));
  assert.ok(result.checksByCategory.exposure.some((check) => /Checked 6 common health paths/.test(check)));
  assert.ok(result.checksByCategory.exposure.some((check) => /Checked 8 common debug and profiler paths/.test(check)));
  assert.ok(result.checksByCategory.exposure.some((check) => /Checked 11 common backup/.test(check)));
});

test('scanLiveExposure detects a source map from the implicit .map convention when no comment is present', async () => {
  const fetchImpl = async (url) => {
    const parsed = new URL(url);
    if (parsed.pathname === '/static/chunk.js.map') {
      return response({ version: 3, sources: ['a.ts'], mappings: '' });
    }
    return { status: 404, contentType: 'text/plain', body: 'Not found', headers: {}, truncated: false };
  };
  const result = await scanLiveExposure({
    origin: 'https://example.com',
    finalUrl: 'https://example.com/',
    homepageHeaders: GOOD_HEADERS,
    assets: [{ url: 'https://example.com/static/chunk.js', kind: 'js', inline: false, text: 'console.log(1)' }],
    apiResponses: [],
    fetchImpl,
  });
  const map = result.findings.find((finding) => finding.id.startsWith('live-keys-sourcemap-'));
  assert.ok(map);
  assert.equal(map.severity, 'medium');
  assert.match(map.what, /static\/chunk\.js\.map/);
  assert.ok(result.checksByCategory.keys.some((check) => /Checked 1 source map location; 1 returned a public source map/.test(check)));
});
