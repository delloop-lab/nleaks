import test from 'node:test';
import assert from 'node:assert/strict';
import { scanStaticSecurity } from '../server/scanner/static-security.js';
import { createRepo } from '../server/scanner/repo.js';

function scan(files) {
  const repo = createRepo(Object.entries(files).map(([path, text]) => ({ path, text })));
  return scanStaticSecurity(repo.files);
}

const byCategory = (result, category) => result.findings.filter((finding) => finding.category === category);

test('raw SQL string interpolation and unsafe raw queries are flagged; parameterized queries are not', () => {
  const result = scan({
    'app/api/search/route.ts': `export async function GET(req: Request) {
  const id = req.query.id;
  return db.query(\`SELECT * FROM users WHERE id = \${id}\`);
}
`,
    'app/api/notes/route.ts': `export async function POST(req: Request) {
  const sort = req.body.sort;
  const rows = await prisma.$queryRawUnsafe("SELECT * FROM notes ORDER BY " + sort);
  return Response.json(rows);
}
`,
    'lib/reports.js': `export async function loadReports(db, tenant) {
  const sql = \`SELECT total FROM invoices WHERE tenant_id = '\${tenant}'\`;
  return db.query(sql);
}
`,
    'lib/safe.ts': `export async function getNote(pool, id, search) {
  const { rows } = await pool.query("SELECT id, title FROM notes WHERE id = $1 AND title ILIKE $2", [id, \`%\${search}%\`]);
  const tagged = await prisma.$queryRaw\`SELECT * FROM notes WHERE user_id = \${userId}\`;
  return { rows, tagged };
}
`,
  });
  const codeFindings = byCategory(result, 'code').filter((finding) => finding.id.startsWith('code-sql-injection-'));
  assert.equal(codeFindings.length, 3);

  const requestControlled = codeFindings.find((finding) => finding.evidence.file === 'app/api/search/route.ts');
  assert.ok(requestControlled);
  assert.equal(requestControlled.severity, 'critical');
  assert.match(requestControlled.title, /request data directly into the string/);
  assert.equal(requestControlled.evidence.line, 3);
  assert.match(requestControlled.fix, /parameterized/i);

  const unsafe = codeFindings.find((finding) => finding.title.includes('$queryRawUnsafe'));
  assert.ok(unsafe);
  assert.equal(unsafe.severity, 'critical');

  const templateVar = codeFindings.find((finding) => finding.evidence.file === 'lib/reports.js');
  assert.ok(templateVar);
  assert.equal(templateVar.severity, 'high');
  assert.match(templateVar.title, /pasting values into the string/);

  for (const finding of codeFindings) {
    assert.ok(finding.blastRadius.length > 30);
    assert.equal(finding.playbook.length, 3);
    assert.ok(finding.fixPrompt.includes('Fix only this NLeaks finding'));
    assert.equal(finding.fingerprint.length, 16);
  }
  assert.equal(codeFindings.some((finding) => finding.evidence.file === 'lib/safe.ts'), false);
  assert.equal(result.stats.sqlInterpolation, 3);
});

test('eval, new Function, string timers, and interpolated shell commands are flagged, including request-controlled ones', () => {
  const result = scan({
    'app/api/run/route.ts': `export async function POST(req: Request) {
  const code = await req.text();
  return Response.json({ value: eval(code) });
}
`,
    'lib/template.js': `export function render(template) {
  return new Function("data", "return \`" + template + "\`")({});
}
`,
    'lib/timers.js': `export function schedule() {
  setTimeout("refreshWidgets()", 1000);
}
`,
    'lib/convert.js': `import { exec } from "node:child_process";
export function convert(name) {
  return exec(\`convert \${name}.png \${name}.jpg\`);
}
`,
    'lib/commented.js': `export function safe(input) {
  // eval(input) used to live here
  /* new Function(input) */
  return input.trim();
}
`,
  });
  const exec = byCategory(result, 'code');
  assert.equal(exec.length, 4);

  const evalFinding = exec.find((finding) => finding.evidence.file === 'app/api/run/route.ts');
  assert.equal(evalFinding.severity, 'critical');
  assert.ok(evalFinding.what.includes('request'));

  const fn = exec.find((finding) => finding.evidence.file === 'lib/template.js');
  assert.ok(fn);
  assert.match(fn.title, /new Function/);
  assert.equal(fn.severity, 'medium');

  const timer = exec.find((finding) => finding.evidence.file === 'lib/timers.js');
  assert.ok(timer);
  assert.match(timer.title, /setTimeout\/setInterval/);

  const shell = exec.find((finding) => finding.evidence.file === 'lib/convert.js');
  assert.ok(shell);
  assert.equal(shell.severity, 'high');
  assert.match(shell.title, /shell command/);

  assert.equal(exec.some((finding) => finding.evidence.file === 'lib/commented.js'), false, 'comments are masked before scanning');
  assert.equal(result.stats.dynamicExecution, 4);
});

test('server-side fetches of request-supplied URLs are flagged as SSRF; fixed URLs are not', () => {
  const result = scan({
    'app/api/proxy/route.ts': `export async function GET(req: Request) {
  const response = await fetch(req.query.url);
  return new Response(await response.text());
}
`,
    'app/api/preview/route.ts': `export async function POST(req: Request) {
  const target = req.body.url;
  return fetch(target);
}
`,
    'app/api/webhook-test/route.ts': `export async function POST(req: Request) {
  const { endpoint } = await req.json();
  const response = await fetch(endpoint);
  return Response.json({ status: response.status });
}
`,
    'app/api/instagram/route.ts': `export async function POST(req: Request) {
  const target = req.body.endpoint;
  return fetch(\`https://graph.instagram.com/\${target}\`);
}
`,
    'app/api/safe/route.ts': `const allow = new Map([["docs", "https://docs.example.com/"]]);
export async function GET(req: Request) {
  const base = allow.get(String(req.query.target ?? ""));
  if (!base) return Response.json({ error: "Unknown" }, { status: 400 });
  return fetch(base, { redirect: "manual" });
}
`,
    'api/thumbnail.py': `import requests
from flask import request

def thumbnail():
    url = request.args.get("url")
    return requests.get(url).content
`,
    'api/fetch.py': `import requests
from flask import request

def proxy():
    return requests.get(request.args.get("url")).content
`,
  });
  const code = byCategory(result, 'code');
  const ssrf = code.filter((finding) => finding.id.startsWith('code-ssrf-'));
  assert.equal(ssrf.length, 5);
  assert.equal(result.stats.ssrf, 5);

  const direct = ssrf.find((finding) => finding.evidence.file === 'app/api/proxy/route.ts');
  assert.equal(direct.severity, 'critical');
  assert.equal(direct.confidence, 'high');
  assert.match(direct.what, /request value passed directly as the URL/);
  assert.ok(direct.why.includes('169.254.169.254'));

  const assigned = ssrf.find((finding) => finding.evidence.file === 'app/api/preview/route.ts');
  assert.equal(assigned.severity, 'high');
  assert.equal(assigned.confidence, 'medium');

  const destructured = ssrf.find((finding) => finding.evidence.file === 'app/api/webhook-test/route.ts');
  assert.ok(destructured, 'destructured request variables are tracked');

  const python = ssrf.find((finding) => finding.evidence.file === 'api/thumbnail.py');
  assert.ok(python);
  assert.equal(python.severity, 'high');
  assert.equal(python.confidence, 'medium');
  const pythonDirect = ssrf.find((finding) => finding.evidence.file === 'api/fetch.py');
  assert.ok(pythonDirect);
  assert.equal(pythonDirect.severity, 'critical');
  assert.equal(pythonDirect.confidence, 'high');

  assert.equal(ssrf.some((finding) => finding.evidence.file === 'app/api/safe/route.ts'), false);
  assert.equal(ssrf.some((finding) => finding.evidence.file === 'app/api/instagram/route.ts'), false, 'a URL built around a fixed host is not flagged');
});

test('weak password hashing is flagged with the right severity, and strong hashing is left alone', () => {
  const result = scan({
    'lib/hash.ts': `import crypto from "node:crypto";
import bcrypt from "bcryptjs";

export function badPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

export function shaPassword(password) {
  return crypto.createHash("sha256").update(password).digest("hex");
}

export function lowCost(password) {
  return bcrypt.hash(password, 8);
}

export function goodCost(password) {
  return bcrypt.hash(password, 12);
}
`,
    'api/auth.py': `import hashlib
import bcrypt

def hash_password(password):
    data = password.encode()
    return hashlib.md5(data).hexdigest()

def hash_password_v2(password):
    return hashlib.sha256(password).hexdigest()

def verify(password, stored):
    return bcrypt.hashpw(password, bcrypt.gensalt(rounds=12)) == stored
`,
    'lib/argon.ts': `import argon2 from "argon2";
export async function hashPassword(password) {
  return argon2.hash(password, { type: argon2.argon2id });
}
`,
  });
  const weak = result.findings.filter((finding) => finding.id.startsWith('code-weak-hash-'));
  assert.equal(weak.length, 5);

  const titles = weak.map((finding) => `${finding.severity}:${finding.title}`);
  assert.ok(titles.includes('high:Passwords are hashed with MD5'));
  assert.ok(titles.includes('medium:Passwords are hashed with unsalted SHA-256'));
  assert.ok(titles.includes('medium:Passwords are hashed with bcrypt with cost 8'));

  const nodeMd5 = weak.find((finding) => finding.evidence.file === 'lib/hash.ts' && finding.title.includes('MD5'));
  assert.ok(nodeMd5);
  assert.match(nodeMd5.fix, /Argon2id|bcrypt/);
  assert.match(nodeMd5.fixCode, /bcrypt|argon2/i);
  assert.equal(nodeMd5.playbook.length, 3);

  const pythonMd5 = weak.find((finding) => finding.evidence.file === 'api/auth.py' && finding.title.includes('MD5'));
  assert.ok(pythonMd5, 'hashlib.md5 with a password on the previous line should still be found');
  assert.match(pythonMd5.fixCode, /argon2|bcrypt/i);
  assert.ok(pythonMd5.confidence === 'high');

  assert.equal(weak.filter((finding) => finding.evidence.file === 'lib/argon.ts').length, 0);
  assert.equal(weak.some((finding) => finding.title.includes('cost 12')), false);
  assert.equal(result.stats.weakPasswordHashing, 5);
});

test('test files are skipped by the static security scanner', () => {
  const result = scan({
    'tests/security.test.ts': `const password = "x";
eval(input);
const hash = crypto.createHash("md5").update(password).digest("hex");
`,
    'src/__tests__/api.ts': `export const handler = (req) => fetch(req.body.url);`,
    'src/app.ts': `export const ok = true;`,
  });
  assert.equal(result.findings.length, 0);
  assert.equal(result.stats.filesScanned, 1);
  assert.match(result.checks[0], /Read 1 source file/);
});
