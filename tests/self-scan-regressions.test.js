import test from 'node:test';
import assert from 'node:assert/strict';
import { createRepo } from '../server/scanner/repo.js';
import { scanSecretsForFiles } from '../server/scanner/secrets.js';
import { scanRepoAuth } from '../server/scanner/auth.js';
import { scanAccessControls } from '../server/scanner/access.js';
import { scanStaticSecurity } from '../server/scanner/static-security.js';
import { scanFormsAndWebhooks } from '../server/scanner/forms.js';
import { scanHygiene } from '../server/scanner/hygiene.js';

function filesOf(map) {
  return createRepo(Object.entries(map).map(([path, text]) => ({ path, text }))).files;
}

function withPrefix(findings, prefix) {
  return findings.filter((finding) => finding.id.startsWith(prefix));
}

// ---------------------------------------------------------------------------
// Secrets and auth: example/prose strings must not look like real env reads
// ---------------------------------------------------------------------------

test('self-scan regressions: public env names in UI copy and example strings are ignored, real env reads still flag', () => {
  const files = filesOf({
    'src/components/SpecimenCard.jsx': `export function Card() {
  return <pre><code>NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_example</code></pre>;
}
`,
    'server/demo.js': `export const sample = {
  what: "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY is a public name",
  note: 'read it with process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY',
};
`,
    'src/config.ts': `export const stripeSecret = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n`,
    'src/admin.ts': `export const adminKey = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n`,
  });

  const publicNames = withPrefix(scanSecretsForFiles(files), 'keys-public-env-name-');
  assert.deepEqual(publicNames.map((finding) => finding.evidence.file).sort(), ['src/admin.ts', 'src/config.ts']);

  const serviceRole = withPrefix(scanRepoAuth(files).findings, 'auth-service-role-public-');
  assert.deepEqual(serviceRole.map((finding) => finding.evidence.file), ['src/admin.ts']);
});

test('self-scan regressions: placeholder new_password database URLs and example snippets are not leaks', () => {
  const realDbUrl = ['postgres://app:', 's3cretPass99', '@db.prod-db.net:5432/prod'].join('');
  const files = filesOf({
    'server/fix-snippet.ts': `# example only\nexport const fix = 'DATABASE_URL="postgres://app_user:new_password@db.host/provider?sslmode=require"';\n`,
    'lib/db.ts': `export const url = "${realDbUrl}";\n`,
  });

  const dbUrls = withPrefix(scanSecretsForFiles(files), 'keys-db-url-');
  assert.deepEqual(dbUrls.map((finding) => finding.evidence.file), ['lib/db.ts']);
  assert.equal(JSON.stringify(dbUrls).includes('s3cretPass99'), false, 'real database password must stay masked');
});

test('self-scan regressions: secret fallbacks inside strings/templates are ignored while real JS and Python fallbacks flag', () => {
  const result = scanRepoAuth(filesOf({
    'src/pages/Landing.jsx': `export function Landing() {
  const items = ['Hardcoded fallbacks like process.env.JWT_SECRET || "dev-secret-change-me"'];
  return <p>{items[0]}</p>;
}
`,
    'server/demo.js': `export const fixCode = \`
const token = process.env.JWT_SECRET || "dev-secret-change-me";
\`;
`,
    'lib/config.ts': `export const jwtSecret = process.env.JWT_SECRET || "dev-secret-change-me";\n`,
    'api/settings.py': `import os\nSESSION_SECRET = os.environ.get("SESSION_SECRET", "hardcoded-session-secret")\n`,
  }));

  const fallbacks = withPrefix(result.findings, 'keys-secret-fallback-');
  assert.deepEqual(fallbacks.map((finding) => finding.evidence.file).sort(), ['api/settings.py', 'lib/config.ts']);
  assert.equal(JSON.stringify(fallbacks).includes('dev-secret-change-me'), false, 'fallback literals stay masked');
});

// ---------------------------------------------------------------------------
// Static security: example strings vs. real sinks and upload handling
// ---------------------------------------------------------------------------

test('self-scan regressions: SQL, dynamic execution, weak hashing, and XSS example strings do not flag; real sinks still do', () => {
  const result = scanStaticSecurity(filesOf({
    'server/example-strings.js': `export const fixCode = \`
const rows = await pool.query(\\\`SELECT * FROM notes WHERE title ILIKE '%\${search}%'\\\`);
eval(userInput);
setTimeout("run()", 10);
createHash("md5").update(password);
el.innerHTML = comment.body;
md5(password);
\`;
export const labels = { rehypeRaw: "rehypeRaw", note: "dangerouslySetInnerHTML uses rehypeRaw" };
`,
    'lib/search.ts': `export async function find(pool, search) {
  return pool.query(\`SELECT * FROM notes WHERE title ILIKE '%\${search}%'\`);
}
`,
    'lib/run.js': `export function run(userInput) {
  return eval(userInput);
}
`,
    'lib/hash.js': `import crypto from "node:crypto";

export function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}
`,
    'components/Unsafe.jsx': `import ReactMarkdown from "react-markdown";
import rehypeRaw from "rehype-raw";

export function Doc({ markdown }) {
  return <ReactMarkdown rehypePlugins={[rehypeRaw]}>{markdown}</ReactMarkdown>;
}
`,
    'components/Safe.jsx': `export function Note() {
  return <p>Use dangerouslySetInnerHTML only with sanitized HTML; rehypeRaw is optional.</p>;
}
`,
  }));

  assert.deepEqual(withPrefix(result.findings, 'code-sql-injection-').map((finding) => finding.evidence.file), ['lib/search.ts']);
  assert.deepEqual(withPrefix(result.findings, 'code-dynamic-exec-').map((finding) => finding.evidence.file), ['lib/run.js']);
  assert.deepEqual(withPrefix(result.findings, 'code-weak-hash-').map((finding) => finding.evidence.file), ['lib/hash.js']);
  assert.deepEqual(withPrefix(result.findings, 'code-xss-sink-').map((finding) => finding.evidence.file), ['components/Unsafe.jsx']);
});

test('self-scan regressions: bare upload-library lists and example strings are not upload handlers, and ZIP magic checks satisfy validation', () => {
  const result = scanStaticSecurity(filesOf({
    'server/demo.js': `export const fixCode = \`
import multer from "multer";
const upload = multer({ dest: "public/uploads/" });
await fs.writeFile("public/uploads/" + file.originalname, file.buffer);
\`;
`,
    'server/scanner/supply-chain.js': `export const POPULAR = ["multer", "busboy", "formidable", "react"];\n`,
    'app/api/archive/route.ts': `import multer from "multer";

const MAX_FILE_SIZE = 5 * 1024 * 1024;
const ALLOWED_MIME = ["application/zip"];
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_SIZE },
  fileFilter: (req, file, cb) => cb(null, ALLOWED_MIME.includes(file.mimetype)),
});

export async function POST(req: Request) {
  const file = req.file;
  if (!looksLikeZip(file.buffer)) return new Response("Bad zip", { status: 400 });
  return Response.json({ ok: true });
}
`,
    'app/api/zip-bytes/route.ts': `import multer from "multer";

const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
const ALLOWED_MIME = ["application/zip"];
const ZIP_MAGIC = [0x50, 0x4b, 0x03, 0x04];
const upload = multer({ limits: { fileSize: MAX_UPLOAD_BYTES }, fileFilter: (req, file, cb) => cb(null, ALLOWED_MIME.includes(file.mimetype)) });

export async function POST(req: Request) {
  const file = req.file;
  const head = file.buffer.subarray(0, ZIP_MAGIC.length);
  if (!ZIP_MAGIC.every((byte, index) => head[index] === byte)) {
    return new Response("Bad zip", { status: 400 });
  }
  return Response.json({ ok: true });
}
`,
  }));

  assert.equal(result.stats.uploadHandlers, 2);
  assert.deepEqual(withPrefix(result.findings, 'code-upload-validation-'), []);
  assert.deepEqual(withPrefix(result.findings, 'code-upload-public-'), []);
});

// ---------------------------------------------------------------------------
// Access controls: request-body snippets and webhook lookalikes
// ---------------------------------------------------------------------------

test('self-scan regressions: body-trust snippets in strings are ignored while real destructuring still flags', () => {
  const result = scanAccessControls(filesOf({
    'server/pricing.js': `export const fixCode = \`
const { price } = await req.json();
await prisma.order.update({ data: { price } });
\`;
export const note = "never do const { price } = await req.json()";
`,
    'pages/api/orders.js': `export default async function handler(req, res) {
  const { price } = await req.json();
  return res.json({ price });
}
`,
  }));

  const bodyTrust = withPrefix(result.findings, 'auth-body-trust-');
  assert.deepEqual(bodyTrust.map((finding) => finding.evidence.file), ['pages/api/orders.js']);
  assert.match(bodyTrust[0].title, /price/);
});

test('self-scan regressions: scanner-like signature strings are not webhooks, while a real signed route still needs idempotency', () => {
  const fake = scanAccessControls(filesOf({
    'server/scanner/example.js': `const SIGNATURE_PATTERN = /constructEvent/;
const method = "POST";
export const fixCode = \`stripe.webhooks.constructEvent(raw, sig, secret)\`;
`,
    'server/demo.js': `export const docs = "POST a webhook and verify with constructEvent or wh.verify";\n`,
  }));
  assert.deepEqual(fake.findings, []);
  assert.equal(fake.stats.signedWebhooksChecked, 0);

  const real = scanAccessControls(filesOf({
    'app/api/billing/route.ts': `export async function POST(req: Request) {
  const raw = await req.text();
  const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature"), secret);
  await prisma.order.create({ data: { id: event.id } });
  return Response.json({ received: true });
}
`,
  }));
  const idempotency = withPrefix(real.findings, 'forms-webhook-idempotency-');
  assert.deepEqual(idempotency.map((finding) => finding.evidence.file), ['app/api/billing/route.ts']);
});

// ---------------------------------------------------------------------------
// Forms and webhooks: demos, catch blocks, and localhost banners
// ---------------------------------------------------------------------------

test('self-scan regressions: form snippets in strings are ignored while a real actionless JSX form flags', () => {
  const result = scanFormsAndWebhooks(filesOf({
    'server/demo.js': `export const demo = {
  check: "Checked <form> elements for missing actions",
  fixCode: \`<form action="/api/contact" method="post"><button>Send</button></form>\`,
  snippet: "const { error } = await supabase.from('waitlist').insert({ email });",
};
`,
    'src/Signup.jsx': `export function Signup() {
  return <form><button type="submit">Join</button></form>;
}
`,
  }));

  const dead = withPrefix(result.findings, 'forms-dead-');
  assert.deepEqual(dead.map((finding) => finding.evidence.file), ['src/Signup.jsx']);
  assert.deepEqual(withPrefix(result.findings, 'forms-unchecked-supabase-'), []);
});

test('self-scan regressions: unchecked Supabase writes inside strings are ignored while real writes still flag', () => {
  const result = scanFormsAndWebhooks(filesOf({
    'server/demo.js': `export const demo = {
  snippet: "const { error } = await supabase.from('waitlist').insert({ email });",
};
`,
    'app/api/waitlist/route.ts': `export async function POST(req: Request) {
  const { email } = await req.json();
  const { error } = await supabase.from("waitlist").insert({ email });
  return Response.json({ ok: true });
}
`,
  }));

  const unchecked = withPrefix(result.findings, 'forms-unchecked-supabase-');
  assert.deepEqual(unchecked.map((finding) => finding.evidence.file), ['app/api/waitlist/route.ts']);
});

test('self-scan regressions: JWT/JSON decode catches are ignored, empty catches around real requests flag', () => {
  const result = scanFormsAndWebhooks(filesOf({
    'server/scanner/secrets.js': `export const note = "Used near supabase, resend, fetch(), onSubmit, and webhook code.";
export function decodeJwt(jwt) {
  try {
    return JSON.parse(Buffer.from(jwt, "base64").toString("utf8"));
  } catch {}
}
`,
    'lib/submit.ts': `export async function send(form: FormData) {
  try {
    await fetch("/api/contact", { method: "POST", body: form });
  } catch {}
}
`,
  }));

  const empty = withPrefix(result.findings, 'forms-empty-catch-');
  assert.deepEqual(empty.map((finding) => finding.evidence.file), ['lib/submit.ts']);
});

test('self-scan regressions: startup localhost banners are ignored while real localhost API calls flag', () => {
  const result = scanFormsAndWebhooks(filesOf({
    'server/index.js': `const port = process.env.PORT || 3000;
console.log(\`API running at http://localhost:\${port}\`);
export const ready = true;
`,
    'lib/payments.ts': `export const apiBase = "http://localhost:4000";\n`,
  }));

  const localhost = withPrefix(result.findings, 'forms-localhost-');
  assert.deepEqual(localhost.map((finding) => finding.evidence.file), ['lib/payments.ts']);
});

// ---------------------------------------------------------------------------
// Hygiene: local database ignore patterns
// ---------------------------------------------------------------------------

test('self-scan regressions: gitignore including SQLite and database patterns clears the weak-ignore finding', () => {
  const result = scanHygiene(filesOf({
    '.gitignore': [
      'node_modules/',
      '.env',
      '.env.*',
      '!.env.example',
      '.DS_Store',
      '*.sqlite',
      '*.sqlite3',
      '*.sqlite-shm',
      '*.sqlite-wal',
      '*.db',
      '*.db-shm',
      '*.db-wal',
    ].join('\n'),
  }));

  assert.deepEqual(withPrefix(result.findings, 'keys-gitignore-weak-'), []);
  assert.equal(result.stats.gitignoreWeak, false);
});
