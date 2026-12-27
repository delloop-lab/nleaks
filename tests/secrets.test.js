import test from 'node:test';
import assert from 'node:assert/strict';
import { maskSecret } from '../server/scanner/utils.js';
import { gitignoreCoversEnv, isPublicPrefixSecretName, isSecretKeyName, looksLikePlaceholder, scanSecretsForFiles } from '../server/scanner/secrets.js';
import { createRepo } from '../server/scanner/repo.js';

// Fake credentials assembled at runtime so repository secret scanners do not
// mistake this test file for a real leak.
const STRIPE_RAW = ['sk', 'live', '51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz1234567890abcdef'].join('_');
const STRIPE_MIDDLE = '51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz';
const PUBLISHABLE = ['pk', 'live', '51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz1234'].join('_');
const PLACEHOLDER_KEY = ['sk', 'live', 'x'.repeat(28)].join('_');
const TEST_MODE_KEY = ['sk', 'test', STRIPE_MIDDLE].join('_');

function repoFiles(map) {
  return createRepo(Object.entries(map).map(([path, text]) => ({ path, text }))).files;
}

test('maskSecret keeps a recognisable edge and never returns the full key', () => {
  const masked = maskSecret(STRIPE_RAW);
  assert.ok(masked.startsWith('sk_liv'), `expected provider prefix, got ${masked}`);
  assert.ok(masked.endsWith('cdef'), `expected last four chars, got ${masked}`);
  assert.ok(masked.includes('•'));
  assert.equal(masked.includes(STRIPE_MIDDLE), false);
  assert.ok(masked.length < STRIPE_RAW.length);

  const dbUrl = maskSecret('postgresql://app:supersecret@db.example.com:5432/prod');
  assert.equal(dbUrl.includes('supersecret'), false);
  assert.ok(dbUrl.includes('••••'));

  const key = maskSecret('-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----');
  assert.ok(key.startsWith('-----BEGIN RSA PRIVATE KEY-----'));
  assert.equal(key.includes('MIIEowIBAAKCAQEA'), false);

  assert.equal(maskSecret('abc').includes('abc'), false);
});

test('hardcoded Stripe live key is flagged and masked in every finding field', () => {
  const files = repoFiles({
    'lib/stripe.ts': `export const stripeKey = "${STRIPE_RAW}";\nexport const publishable = "${PUBLISHABLE}";\n`,
  });
  const findings = scanSecretsForFiles(files);

  assert.equal(findings.length, 1, 'only the secret key should be flagged, not pk_live');
  const [finding] = findings;
  assert.equal(finding.category, 'keys');
  assert.equal(finding.severity, 'critical');
  assert.equal(finding.confidence, 'high');
  assert.match(finding.title, /Stripe live secret key/i);
  assert.equal(finding.evidence.file, 'lib/stripe.ts');
  assert.equal(finding.evidence.line, 1);
  assert.ok(finding.evidence.snippet.includes('•'), 'snippet should be masked');
  assert.ok(finding.evidence.snippet.includes('cdef'), 'snippet should keep the last four characters');

  const serialized = JSON.stringify(findings);
  assert.equal(serialized.includes(STRIPE_RAW), false, 'raw key must never appear');
  assert.equal(serialized.includes(STRIPE_MIDDLE), false, 'key body must never appear');
  assert.equal(serialized.includes(PUBLISHABLE), false, 'publishable key must not be reported');
});

test('placeholders and test keys are not flagged', () => {
  assert.equal(looksLikePlaceholder(PLACEHOLDER_KEY), true);
  assert.equal(looksLikePlaceholder(TEST_MODE_KEY), true);
  assert.equal(looksLikePlaceholder(STRIPE_RAW), false);

  const files = repoFiles({
    'lib/stripe.ts': `export const stripeKey = "${PLACEHOLDER_KEY}";\nexport const example = "${STRIPE_RAW.replace('51H8', 'example')}";\n`,
  });
  const findings = scanSecretsForFiles(files);
  assert.deepEqual(findings, []);
});

test('private keys are flagged and masked', () => {
  const body = 'MIIEowIBAAKCAQEA7pX3v9fakefakefake';
  const files = repoFiles({
    'certs/deploy.pem': `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----\n`,
  });
  const findings = scanSecretsForFiles(files);
  assert.equal(findings.length, 1);
  assert.match(findings[0].title, /private key/i);
  const serialized = JSON.stringify(findings);
  assert.equal(serialized.includes(body), false);
});

test('a leaked .env file reports the variable behind the secret but none of the values', () => {
  const files = repoFiles({
    '.env': `STRIPE_SECRET_KEY=${STRIPE_RAW}\nDATABASE_URL=postgresql://app:realsecretpw@db.example.com:5432/prod\nNEXT_PUBLIC_APP_URL=https://example.com\n`,
  });
  assert.equal(files.length, 1);
  assert.equal(files[0].kind, 'env');
  const findings = scanSecretsForFiles(files);
  assert.ok(findings.length >= 1);
  const stripe = findings.find((finding) => /Stripe live secret key/i.test(finding.title));
  assert.ok(stripe, 'expected the Stripe key in .env to be flagged');
  assert.equal(stripe.severity, 'critical');
  assert.equal(stripe.evidence.file, '.env');
  assert.equal(stripe.evidence.line, 1);
  assert.ok(stripe.evidence.snippet.startsWith('STRIPE_SECRET_KEY=sk_liv'), 'snippet should name the variable and mask the value');
  assert.ok(stripe.evidence.snippet.includes('•'));
  assert.ok(stripe.evidence.snippet.includes('cdef'));

  const serialized = JSON.stringify(findings);
  assert.equal(serialized.includes(STRIPE_RAW), false);
  assert.equal(serialized.includes(STRIPE_MIDDLE), false);
  assert.equal(serialized.includes('realsecretpw'), false);
  assert.equal(serialized.includes('NEXT_PUBLIC_APP_URL'), false, 'publishable env values are not secrets');
});

test('test files are not treated as production leaks', () => {
  const files = repoFiles({
    'tests/stripe.test.ts': `export const stripeKey = "${STRIPE_RAW}";\n`,
  });
  assert.equal(files[0].isTest, true);
  // The scanner entry point used by a repo audit filters test files out.
  const prod = files.filter((file) => !file.isTest);
  assert.deepEqual(scanSecretsForFiles(prod), []);
});

test('secret key names and placeholder helpers behave sensibly', () => {
  assert.equal(isSecretKeyName('STRIPE_SECRET_KEY'), true);
  assert.equal(isSecretKeyName('NEXT_PUBLIC_SUPABASE_URL'), false);
  assert.equal(isSecretKeyName('errorMessage'), false);
  assert.equal(isSecretKeyName('placeholderText'), false);
});

// ---------------------------------------------------------------------------
// Public-prefix secret names
// ---------------------------------------------------------------------------

test('secret-like names behind public prefixes are recognised; public names are not', () => {
  const flagged = [
    'NEXT_PUBLIC_STRIPE_SECRET_KEY',
    'VITE_OPENAI_API_KEY',
    'REACT_APP_AUTH_TOKEN',
    'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY',
    'NEXT_PUBLIC_DATABASE_URL',
    'PUBLIC_WEBHOOK_SECRET',
    'NUXT_PUBLIC_PRIVATE_KEY',
    'EXPO_PUBLIC_WEBHOOK_SECRET',
    'NEXT_PUBLIC_STRIPE_PUBLISHABLE_SECRET',
  ];
  for (const name of flagged) {
    assert.equal(isPublicPrefixSecretName(name), true, `${name} should be flagged`);
  }

  const allowed = [
    'NEXT_PUBLIC_SUPABASE_ANON_KEY',
    'NEXT_PUBLIC_SUPABASE_URL',
    'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY',
    'NEXT_PUBLIC_STRIPE_PK',
    'VITE_CLERK_PUBLISHABLE_KEY',
    'VITE_FIREBASE_API_KEY',
    'NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN',
    'NEXT_PUBLIC_GOOGLE_MAPS_API_KEY',
    'NEXT_PUBLIC_RECAPTCHA_SITE_KEY',
    'NEXT_PUBLIC_MAPBOX_ACCESS_TOKEN',
    'NEXT_PUBLIC_POSTHOG_KEY',
    'NEXT_PUBLIC_SENTRY_DSN',
    'NEXT_PUBLIC_SITE_NAME',
    'NEXT_PUBLIC_APP_URL',
    'NEXT_PUBLIC_OAUTH_CLIENT_ID',
    'PUBLIC_GA_MEASUREMENT_ID',
    'STRIPE_SECRET_KEY',
  ];
  for (const name of allowed) {
    assert.equal(isPublicPrefixSecretName(name), false, `${name} should be allowed`);
  }
});

test('a secret-named NEXT_PUBLIC_ variable in code is critical even with no value stored', () => {
  const files = repoFiles({
    'lib/config.ts': `export const stripeSecret = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\nexport const publicUrl = process.env.NEXT_PUBLIC_APP_URL;\n`,
    'components/Again.tsx': `const again = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\nconst anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;\nconst site = process.env.NEXT_PUBLIC_SITE_NAME;\n`,
  });
  const findings = scanSecretsForFiles(files);
  assert.equal(findings.length, 1, 'only the secret-named variable should be flagged');
  const [finding] = findings;
  assert.equal(finding.category, 'keys');
  assert.equal(finding.severity, 'critical');
  assert.equal(finding.confidence, 'high');
  assert.match(finding.id, /^keys-public-env-name-/);
  assert.match(finding.title, /NEXT_PUBLIC_STRIPE_SECRET_KEY/);
  assert.equal(finding.evidence.file, 'lib/config.ts');
  assert.equal(finding.evidence.line, 1);
  assert.deepEqual(finding.evidence.additionalLocations, ['components/Again.tsx:1']);
  assert.match(finding.fix, /STRIPE_SECRET_KEY/);
  assert.match(finding.fixCode, /STRIPE_SECRET_KEY/);

  const serialized = JSON.stringify(findings);
  assert.equal(serialized.includes('NEXT_PUBLIC_APP_URL'), false);
  assert.equal(serialized.includes('NEXT_PUBLIC_SUPABASE_ANON_KEY'), false);
});

test('an env assignment with a public secret name masks its value in evidence', () => {
  const secretValue = 'super-secret-live-value-1234567890';
  const files = repoFiles({
    '.env.local': `NEXT_PUBLIC_STRIPE_SECRET_KEY=${secretValue}\nNEXT_PUBLIC_APP_URL=https://app.example.com\n`,
  });
  const envFile = files.find((file) => file.path === '.env.local');
  assert.equal(envFile.kind, 'env');
  const findings = scanSecretsForFiles(files);
  const publicFinding = findings.find((finding) => finding.id.startsWith('keys-public-env-name-'));
  assert.ok(publicFinding, 'expected the public env name finding');
  assert.equal(publicFinding.evidence.snippet, 'NEXT_PUBLIC_STRIPE_SECRET_KEY=••••••••');
  const serialized = JSON.stringify(findings);
  assert.equal(serialized.includes(secretValue), false);
  assert.equal(serialized.includes('NEXT_PUBLIC_APP_URL'), false);
});

// ---------------------------------------------------------------------------
// Committed .env files
// ---------------------------------------------------------------------------

test('a committed .env file is flagged on its own, lists only secret variable names, and notes .gitignore', () => {
  const appUrl = 'https://app.notes-app.io';
  const dbPassword = 'realsecretpw';
  const files = repoFiles({
    '.env': `DATABASE_URL=postgresql://app:${dbPassword}@db.prod-db.net:5432/prod\nNEXT_PUBLIC_APP_URL=${appUrl}\n`,
    '.gitignore': 'node_modules\n.env\n',
  });
  const findings = scanSecretsForFiles(files);
  const committed = findings.filter((finding) => finding.id.startsWith('keys-committed-env-'));
  assert.equal(committed.length, 1);
  const [finding] = committed;
  assert.equal(finding.category, 'keys');
  assert.equal(finding.severity, 'critical');
  assert.equal(finding.confidence, 'high');
  assert.equal(finding.title, 'Your .env file is committed to the repository');
  assert.equal(finding.evidence.file, '.env');
  assert.match(finding.evidence.snippet, /DATABASE_URL/);
  assert.match(finding.evidence.snippet, /values hidden/);
  assert.match(finding.what, /\.gitignore.*lists `\.env`/);

  const serialized = JSON.stringify(committed);
  assert.equal(serialized.includes(dbPassword), false);
  assert.equal(serialized.includes(appUrl), false);
  assert.equal(serialized.includes('NEXT_PUBLIC_APP_URL'), false);
});

test('a committed .env with no real secrets is still high severity, and a missing .gitignore rule is called out', () => {
  const files = repoFiles({
    '.env': 'APP_NAME=Notes\nLOG_LEVEL=debug\n',
  });
  const findings = scanSecretsForFiles(files);
  const committed = findings.filter((finding) => finding.id.startsWith('keys-committed-env-'));
  assert.equal(committed.length, 1);
  assert.equal(committed[0].severity, 'high');
  assert.match(committed[0].what, /does not cover `\.env`/);
  assert.match(committed[0].evidence.snippet, /2 variables defined/);
});

test('template env files (.env.example, .env.sample) are not flagged as committed env files', () => {
  for (const name of ['.env.example', '.env.sample', '.env.template']) {
    const files = repoFiles({
      [name]: 'NEXT_PUBLIC_APP_URL=https://app.example.com\nDATABASE_URL=\n',
    });
    assert.deepEqual(scanSecretsForFiles(files), [], `${name} should not be flagged`);
  }
});

test('gitignoreCoversEnv handles wildcards, comments, roots, and negations', () => {
  const gi = (text) => [{ path: '.gitignore', text }];
  assert.equal(gitignoreCoversEnv(gi('.env\n'), '.env'), true);
  assert.equal(gitignoreCoversEnv(gi('/.env\n'), '.env'), true);
  assert.equal(gitignoreCoversEnv(gi('.env*\n'), '.env'), true);
  assert.equal(gitignoreCoversEnv(gi('**/.env\n'), '.env'), true);
  assert.equal(gitignoreCoversEnv(gi('# .env\nnode_modules\n'), '.env'), false);
  assert.equal(gitignoreCoversEnv(gi('.env*\n!.env\n'), '.env'), false);
  assert.equal(gitignoreCoversEnv(gi('.env\n'), '.env.production'), false);
  assert.equal(gitignoreCoversEnv(gi('.env*\n'), '.env.production'), true);
});
