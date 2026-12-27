import test from 'node:test';
import assert from 'node:assert/strict';
import { scanRepoAuth } from '../server/scanner/auth.js';
import { scanAccessControls } from '../server/scanner/access.js';
import { scanStaticSecurity } from '../server/scanner/static-security.js';
import { createRepo } from '../server/scanner/repo.js';

function repoFiles(map) {
  return createRepo(Object.entries(map).map(([path, text]) => ({ path, text }))).files;
}

function scanStatic(map) {
  return scanStaticSecurity(repoFiles(map));
}

function byIdPrefix(findings, prefix) {
  return findings.filter((finding) => finding.id.startsWith(prefix));
}

const MIDDLEWARE_GUARD = `import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

export async function middleware(request: NextRequest) {
  const token = await getToken({ req: request });
  if (!token) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/api/:path*"],
};
`;

// ---------------------------------------------------------------------------
// Auth: IDOR / ownership scoping
// ---------------------------------------------------------------------------

test('auth: an authenticated handler keyed by a request id without an owner scope is flagged as IDOR', () => {
  const files = repoFiles({
    'app/api/notes/[id]/route.ts': `import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await getServerSession(authOptions);
  if (!session?.user) return Response.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const note = await prisma.note.findFirst({ where: { id } });
  return Response.json(note);
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.routesFlagged, 0, 'the route is guarded, so only the ownership gap should be reported');
  assert.equal(stats.idorChecked, 1);
  assert.equal(stats.idorFlagged, 1);
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.equal(finding.id.startsWith('auth-idor-'), true);
  assert.equal(finding.category, 'auth');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.confidence, 'medium');
  assert.match(finding.title, /looks up a record by id without checking who owns it/);
  assert.match(finding.evidence.file, /app\/api\/notes\/\[id\]\/route\.ts/);
  assert.match(finding.fix, /userId|tenantId|organizationId/);
  assert.equal(finding.playbook.length, 3);
});

test('auth: middleware suppression does not hide IDOR on a handler keyed only by id', () => {
  const files = repoFiles({
    'middleware.ts': MIDDLEWARE_GUARD,
    'app/api/notes/[id]/route.ts': `import { prisma } from "@/lib/prisma";

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  await prisma.note.delete({ where: { id } });
  return Response.json({ ok: true });
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.middlewareGuard, 'middleware.ts');
  assert.equal(stats.routesFlagged, 0, 'missing-auth is suppressed by middleware');
  assert.equal(stats.idorChecked, 1);
  assert.equal(stats.idorFlagged, 1);
  const idor = byIdPrefix(findings, 'auth-idor-');
  assert.equal(idor.length, 1);
  assert.match(idor[0].title, /^DELETE \/api\/notes\/:id looks up a record by id/);
});

test('auth: a handler that scopes the lookup to the session user is not flagged as IDOR', () => {
  const files = repoFiles({
    'app/api/notes/[id]/route.ts': `import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await getServerSession(authOptions);
  if (!session?.user) return Response.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const note = await prisma.note.findFirst({ where: { id, userId: session.user.id } });
  if (!note) return Response.json({ error: "Not found" }, { status: 404 });
  return Response.json(note);
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.routesFlagged, 0);
  assert.equal(stats.idorChecked, 1);
  assert.equal(stats.idorFlagged, 0);
  assert.equal(byIdPrefix(findings, 'auth-idor-').length, 0);
});

test('auth: tenant-scoped queries also clear the IDOR check', () => {
  const files = repoFiles({
    'routes/invoices.js': `router.get("/api/invoices/:id", async (req, res) => {
  if (!req.user) return res.status(401).end();
  const invoice = await prisma.invoice.findFirst({
    where: { id: req.params.id, tenantId: req.user.tenantId },
  });
  res.json(invoice);
});
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.idorChecked, 1);
  assert.equal(stats.idorFlagged, 0);
  assert.equal(byIdPrefix(findings, 'auth-idor-').length, 0);
});

// ---------------------------------------------------------------------------
// Auth: Server Actions and RSC loaders
// ---------------------------------------------------------------------------

test('auth: a Server Action guarded only by a client-side isPro flag is still flagged', () => {
  const files = repoFiles({
    'app/actions/notes.ts': `"use server";

import { prisma } from "@/lib/prisma";

export async function createNote(formData: FormData) {
  const isPro = formData.get("isPro") === "true";
  if (!isPro) return { error: "Pro only" };
  const title = String(formData.get("title") ?? "");
  const note = await prisma.note.create({ data: { title } });
  return { id: note.id };
}

export async function deleteOwnNote(noteId: string) {
  const session = await auth();
  if (!session?.user) throw new Error("Unauthorized");
  await prisma.note.delete({ where: { id: noteId, userId: session.user.id } });
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.serverActionsChecked, 2);
  assert.equal(stats.serverActionsFlagged, 1);
  const actions = byIdPrefix(findings, 'auth-server-action-');
  assert.equal(actions.length, 1);
  assert.equal(actions[0].category, 'auth');
  assert.equal(actions[0].severity, 'high');
  assert.equal(actions[0].confidence, 'medium');
  assert.match(actions[0].title, /Server Action “createNote” does not check who is calling/);
  assert.match(actions[0].why, /isPro/);
  assert.match(actions[0].fixCode, /auth\(\)/);
});

test('auth: inline "use server" actions are checked, and client files are ignored', () => {
  const files = repoFiles({
    'lib/actions.ts': `import { prisma } from "./prisma";

export async function renameNote(id: string, title: string) {
  "use server";
  await prisma.note.update({ where: { id }, data: { title } });
}

export async function safeRename(id: string, title: string) {
  "use server";
  const session = await auth();
  if (!session?.user) throw new Error("Unauthorized");
  await prisma.note.update({ where: { id, userId: session.user.id }, data: { title } });
}
`,
    'app/actions/client.ts': `"use client";
export async function fakeAction() {
  "use server";
  await prisma.note.deleteMany();
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.serverActionsChecked, 2);
  assert.equal(stats.serverActionsFlagged, 1);
  const actions = byIdPrefix(findings, 'auth-server-action-');
  assert.equal(actions.length, 1);
  assert.match(actions[0].title, /renameNote/);
  assert.equal(actions[0].evidence.file, 'lib/actions.ts');
});

test('auth: RSC pages that load data without auth are flagged; guarded pages are left alone', () => {
  const files = repoFiles({
    'app/notes/[id]/page.tsx': `import { prisma } from "@/lib/prisma";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const note = await prisma.note.findUnique({ where: { id } });
  return <article>{note.title}</article>;
}
`,
    'app/dashboard/page.tsx': `import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { prisma } from "@/lib/prisma";

export default async function DashboardPage() {
  const session = await auth();
  if (!session?.user) redirect("/login");
  const notes = await prisma.note.findMany({ where: { userId: session.user.id } });
  return <ul>{notes.map((note) => <li key={note.id}>{note.title}</li>)}</ul>;
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.rscChecked, 2);
  assert.equal(stats.rscFlagged, 1);
  const rsc = byIdPrefix(findings, 'auth-rsc-');
  assert.equal(rsc.length, 1);
  assert.equal(rsc[0].category, 'auth');
  assert.equal(rsc[0].severity, 'high');
  assert.equal(rsc[0].confidence, 'medium');
  assert.match(rsc[0].title, /loads data without checking who is asking/);
  assert.match(rsc[0].evidence.file, /app\/notes\/\[id\]\/page\.tsx/);
});

// ---------------------------------------------------------------------------
// Auth: cron routes
// ---------------------------------------------------------------------------

test('auth: cron routes without CRON_SECRET / Bearer verification are flagged', () => {
  const files = repoFiles({
    'app/api/cron/cleanup/route.ts': `import { prisma } from "@/lib/prisma";

export async function GET() {
  await prisma.session.deleteMany({ where: { expired: true } });
  return Response.json({ ok: true });
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.cronRoutesChecked, 1);
  assert.equal(stats.cronRoutesFlagged, 1);
  assert.equal(stats.routesFlagged, 0, 'a GET cron route is not treated as an open data route');
  const cron = byIdPrefix(findings, 'auth-cron-');
  assert.equal(cron.length, 1);
  assert.equal(cron[0].category, 'auth');
  assert.equal(cron[0].severity, 'high');
  assert.equal(cron[0].confidence, 'medium');
  assert.match(cron[0].title, /Cron endpoint \/api\/cron\/cleanup does not verify the scheduler secret/);
  assert.match(cron[0].fixCode, /CRON_SECRET/);
});

test('auth: cron routes that verify CRON_SECRET on the Authorization header are not flagged', () => {
  const files = repoFiles({
    'app/api/cron/cleanup/route.ts': `import { prisma } from "@/lib/prisma";

export async function GET(req: Request) {
  const auth = req.headers.get("authorization");
  if (auth !== \`Bearer \${process.env.CRON_SECRET}\`) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }
  await prisma.session.deleteMany({ where: { expired: true } });
  return Response.json({ ok: true });
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.cronRoutesChecked, 1);
  assert.equal(stats.cronRoutesFlagged, 0);
  assert.equal(byIdPrefix(findings, 'auth-cron-').length, 0);
  assert.deepEqual(findings, []);
});

test('auth: Pages API cron handlers are checked for cron protection too', () => {
  const files = repoFiles({
    'pages/api/cron/digest.ts': `export default function handler(req, res) {
  res.json({ ok: true });
}
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.cronRoutesChecked, 1);
  assert.equal(stats.cronRoutesFlagged, 1);
  const cron = byIdPrefix(findings, 'auth-cron-');
  assert.equal(cron.length, 1);
  assert.match(cron[0].title, /Cron endpoint \/api\/cron\/digest/);
});

// ---------------------------------------------------------------------------
// Secrets: hardcoded fallbacks
// ---------------------------------------------------------------------------

test('keys: hardcoded secret fallbacks are flagged with masked evidence; public and non-secret env vars are ignored', () => {
  const files = repoFiles({
    'lib/config.ts': `export const jwtSecret = process.env.JWT_SECRET || "dev-secret-change-me";
export const stripeKey = process.env.STRIPE_API_KEY ?? "sk_test_1234567890";
export const cookieSecret = process.env.COOKIE_SECRET || "super-secret-cookie";
export const port = process.env.PORT || "3000";
export const publishable = process.env.NEXT_PUBLIC_STRIPE_API_KEY || "pk_test_123456";
export const databaseUrl = process.env.DATABASE_URL || "postgres://user:pass@localhost/db";
`,
    'api/settings.py': `import os

SESSION_SECRET = os.environ.get("SESSION_SECRET", "hardcoded-session-secret")
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.secretFallbacks, 4);
  const fallbacks = byIdPrefix(findings, 'keys-secret-fallback-');
  assert.equal(fallbacks.length, 4);
  for (const finding of fallbacks) assert.equal(finding.category, 'keys');

  const jwt = fallbacks.find((finding) => finding.evidence.file === 'lib/config.ts' && /jwt/i.test(finding.title));
  assert.ok(jwt);
  assert.equal(jwt.severity, 'critical');
  assert.equal(jwt.confidence, 'high');
  assert.match(jwt.evidence.snippet, /JWT_SECRET/);
  assert.equal(jwt.evidence.snippet.includes('dev-secret-change-me'), false, 'literal fallback must be masked in evidence');
  assert.match(jwt.evidence.snippet, /dev-/);

  const stripe = fallbacks.find((finding) => finding.evidence.file === 'lib/config.ts' && /stripe api key/i.test(finding.title));
  assert.ok(stripe);
  assert.equal(stripe.severity, 'high');
  assert.equal(stripe.evidence.snippet.includes('sk_test_1234567890'), false);

  const cookie = fallbacks.find((finding) => /cookie/i.test(finding.title));
  assert.ok(cookie);
  assert.equal(cookie.severity, 'critical');

  const python = fallbacks.find((finding) => finding.evidence.file === 'api/settings.py');
  assert.ok(python);
  assert.match(python.title, /session secret/i);
  assert.equal(python.fixLanguage, 'python');
  assert.match(python.fixCode, /os\.environ\.get\("SESSION_SECRET"\)/);
  assert.equal(python.evidence.snippet.includes('hardcoded-session-secret'), false);

  assert.equal(fallbacks.some((finding) => /port/i.test(finding.title)), false);
  assert.equal(fallbacks.some((finding) => /publishable/i.test(finding.title)), false);
  assert.equal(fallbacks.some((finding) => /database url/i.test(finding.title)), false);
});

// ---------------------------------------------------------------------------
// Webhook event-id unique constraint cross-check
// ---------------------------------------------------------------------------

const DEDUPING_WEBHOOK = `import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const raw = await req.text();
  const event = stripe.webhooks.constructEvent(
    raw,
    req.headers.get("stripe-signature")!,
    process.env.STRIPE_WEBHOOK_SECRET!,
  );
  const seen = await prisma.webhookEvent.findUnique({ where: { eventId: event.id } });
  if (seen) return Response.json({ received: true });
  await prisma.webhookEvent.create({ data: { eventId: event.id, type: event.type } });
  return Response.json({ received: true });
}
`;

test('access: a deduping webhook handler is flagged when no schema gives the event id a unique constraint', () => {
  const files = repoFiles({
    'app/api/webhooks/stripe/route.ts': DEDUPING_WEBHOOK,
    'prisma/schema.prisma': `generator client {
  provider = "prisma-client-js"
}

model WebhookEvent {
  id        String   @id @default(cuid())
  eventId   String
  type      String
  createdAt DateTime @default(now())
}
`,
  });
  const result = scanAccessControls(files);
  assert.equal(result.findings.length, 1);
  const [finding] = result.findings;
  assert.equal(finding.id.startsWith('forms-webhook-event-unique-'), true);
  assert.equal(finding.category, 'forms');
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.confidence, 'medium');
  assert.match(finding.title, /no unique constraint on the event id/i);
  assert.match(finding.evidence.file, /webhooks\/stripe\/route\.ts/);
  assert.equal(result.stats.webhookSchemasChecked, 1);
  assert.equal(result.stats.webhooksWithDedupeChecked, 1);
  assert.equal(result.stats.missingEventUnique, 1);
});

test('access: Prisma @unique, @@unique, or an event-id primary key satisfies the webhook unique check', () => {
  const schemas = [
    `model WebhookEvent {
  id      String @id @default(cuid())
  eventId String @unique
}
`,
    `model WebhookEvent {
  id      String @id @default(cuid())
  eventId String

  @@unique([eventId])
}
`,
    `model WebhookEvent {
  eventId String @id
  type    String
}
`,
  ];
  for (const schema of schemas) {
    const files = repoFiles({
      'app/api/webhooks/stripe/route.ts': DEDUPING_WEBHOOK,
      'prisma/schema.prisma': schema,
    });
    const result = scanAccessControls(files);
    assert.equal(byIdPrefix(result.findings, 'forms-webhook-event-unique-').length, 0, schema);
    assert.equal(result.stats.webhooksWithDedupeChecked, 1);
    assert.equal(result.stats.missingEventUnique, 0);
  }
});

test('access: SQL schemas satisfy the unique check only with a real UNIQUE/PRIMARY KEY/CREATE UNIQUE INDEX on event_id', () => {
  const missing = repoFiles({
    'app/api/webhooks/stripe/route.ts': DEDUPING_WEBHOOK,
    'db/migrations/001_init.sql': `CREATE TABLE webhook_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id text NOT NULL,
  type text NOT NULL,
  created_at timestamptz DEFAULT now()
);
`,
  });
  const missingResult = scanAccessControls(missing);
  const missingHits = byIdPrefix(missingResult.findings, 'forms-webhook-event-unique-');
  assert.equal(missingHits.length, 1);
  assert.equal(missingResult.stats.webhookSchemasChecked, 1);
  assert.equal(missingResult.stats.missingEventUnique, 1);

  const coveredSchemas = [
    `CREATE TABLE webhook_events (
  id uuid PRIMARY KEY,
  event_id text NOT NULL UNIQUE
);
`,
    `CREATE TABLE webhook_events (
  id uuid PRIMARY KEY,
  event_id text NOT NULL,
  UNIQUE (event_id)
);
`,
    `CREATE TABLE webhook_events (
  id uuid PRIMARY KEY,
  event_id text NOT NULL
);
CREATE UNIQUE INDEX webhook_events_event_id_idx ON webhook_events (event_id);
`,
    `CREATE TABLE processed_stripe_events (
  stripe_event_id text PRIMARY KEY,
  processed_at timestamptz DEFAULT now()
);
`,
  ];
  for (const sql of coveredSchemas) {
    const files = repoFiles({
      'app/api/webhooks/stripe/route.ts': DEDUPING_WEBHOOK,
      'db/migrations/001_init.sql': sql,
    });
    const result = scanAccessControls(files);
    assert.equal(byIdPrefix(result.findings, 'forms-webhook-event-unique-').length, 0, sql);
    assert.equal(result.stats.missingEventUnique, 0);
  }
});

test('access: Drizzle schemas are checked for unique event-id columns and indexes', () => {
  const missing = repoFiles({
    'app/api/webhooks/stripe/route.ts': DEDUPING_WEBHOOK,
    'db/schema.ts': `import { pgTable, text, timestamp } from "drizzle-orm/pg-core";

export const webhookEvents = pgTable("webhook_events", {
  id: text("id").primaryKey(),
  eventId: text("event_id").notNull(),
  createdAt: timestamp("created_at").defaultNow(),
});
`,
  });
  const missingResult = scanAccessControls(missing);
  assert.equal(byIdPrefix(missingResult.findings, 'forms-webhook-event-unique-').length, 1);

  const inlineUnique = repoFiles({
    'app/api/webhooks/stripe/route.ts': DEDUPING_WEBHOOK,
    'db/schema.ts': `import { pgTable, text } from "drizzle-orm/pg-core";

export const webhookEvents = pgTable("webhook_events", {
  id: text("id").primaryKey(),
  eventId: text("event_id").notNull().unique(),
});
`,
  });
  assert.equal(byIdPrefix(scanAccessControls(inlineUnique).findings, 'forms-webhook-event-unique-').length, 0);

  const uniqueIndex = repoFiles({
    'app/api/webhooks/stripe/route.ts': DEDUPING_WEBHOOK,
    'db/schema.ts': `import { pgTable, text, uniqueIndex } from "drizzle-orm/pg-core";

export const webhookEvents = pgTable("webhook_events", {
  id: text("id").primaryKey(),
  eventId: text("event_id").notNull(),
}, (table) => ({
  eventIdIdx: uniqueIndex("webhook_event_id_idx").on(table.eventId),
}));
`,
  });
  assert.equal(byIdPrefix(scanAccessControls(uniqueIndex).findings, 'forms-webhook-event-unique-').length, 0);
});

test('access: no schema files means the unique constraint check is skipped, not flagged', () => {
  const files = repoFiles({ 'app/api/webhooks/stripe/route.ts': DEDUPING_WEBHOOK });
  const result = scanAccessControls(files);
  assert.equal(byIdPrefix(result.findings, 'forms-webhook-event-unique-').length, 0);
  assert.equal(result.stats.webhookSchemasChecked, 0);
  assert.equal(result.stats.missingEventUnique, 0);
});

// ---------------------------------------------------------------------------
// Risky code: unbounded DELETE / UPDATE
// ---------------------------------------------------------------------------

test('code: unbounded raw SQL DML, TRUNCATE, and empty Prisma/Mongoose deletes are flagged as high', () => {
  const result = scanStatic({
    'db/maintenance.sql': `DELETE FROM sessions;
UPDATE users SET active = false;
TRUNCATE TABLE audit_logs;
DELETE FROM notes WHERE id = $1;
UPDATE notes SET title = $1 WHERE id = $2;
`,
    'lib/cleanup.ts': `export async function purge() {
  await prisma.session.deleteMany();
  await prisma.note.updateMany({ data: { archived: true } });
  await prisma.old.deleteMany({});
  await prisma.note.deleteMany({ where: {} });
  await Session.remove({});
  await db.execute("DELETE FROM sessions");
  await db.execute("UPDATE notes SET archived = true");
}
`,
    'lib/scoped.ts': `export async function tidy(userId) {
  await prisma.note.deleteMany({ where: { userId } });
  await prisma.note.updateMany({ where: { id, userId }, data: { archived: true } });
  await Session.deleteMany({ expired: true });
  await Session.remove({ expired: true });
  await db.execute("DELETE FROM notes WHERE id = $1", [id]);
}
`,
  });
  const dml = byIdPrefix(result.findings, 'code-unbounded-dml-');
  assert.equal(dml.length, 10);
  assert.equal(result.stats.unboundedDml, 10);
  for (const finding of dml) {
    assert.equal(finding.category, 'code');
    assert.equal(finding.severity, 'high');
  }

  const sql = dml.filter((finding) => finding.evidence.file === 'db/maintenance.sql');
  assert.equal(sql.length, 3);
  assert.ok(sql.every((finding) => finding.confidence === 'high'));
  assert.deepEqual(
    sql.map((finding) => finding.title).sort(),
    [
      'A DELETE statement removes every row in the table',
      'A TRUNCATE statement wipes a whole table',
      'An UPDATE statement changes every row in the table',
    ],
  );

  const prisma = dml.filter((finding) => finding.evidence.file === 'lib/cleanup.ts' && finding.evidence.snippet.includes('prisma.'));
  assert.equal(prisma.length, 4);
  assert.ok(prisma.every((finding) => finding.confidence === 'medium'));
  assert.equal(prisma.every((finding) => finding.title === 'A Prisma bulk delete/update has no where filter'), true);

  const mongo = dml.find((finding) => finding.title.includes('Mongoose delete'));
  assert.ok(mongo);
  assert.equal(mongo.evidence.snippet.includes('Session.remove({})'), true);

  const codeSql = dml.filter((finding) => finding.evidence.snippet.includes('db.execute'));
  assert.equal(codeSql.length, 2);
  assert.ok(codeSql.every((finding) => finding.title.includes('removes every row') || finding.title.includes('changes every row')));

  assert.equal(dml.some((finding) => finding.evidence.file === 'lib/scoped.ts'), false, 'scoped queries are not flagged');
});

test('code: seed, script, migration, and test files are excluded from the unbounded DML check', () => {
  const result = scanStatic({
    'scripts/reset.ts': 'await prisma.note.deleteMany();\n',
    'prisma/seed.ts': 'await prisma.user.deleteMany();\n',
    'db/migrations/000_cleanup.sql': 'DELETE FROM notes;\nTRUNCATE TABLE sessions;\n',
    'tests/cleanup.test.ts': 'await prisma.note.deleteMany();\nDELETE FROM notes;\n',
  });
  assert.equal(byIdPrefix(result.findings, 'code-unbounded-dml-').length, 0);
  assert.equal(result.stats.unboundedDml, 0);
});

// ---------------------------------------------------------------------------
// Risky code: upload validation
// ---------------------------------------------------------------------------

test('code: upload handlers without size/type validation and public-folder writes are flagged', () => {
  const result = scanStatic({
    'app/api/upload/route.ts': `import multer from "multer";

const upload = multer({ dest: "uploads/" });

export async function POST(req: Request) {
  const file = req.file;
  await fs.writeFile("public/uploads/" + file.originalname, file.buffer);
  return Response.json({ ok: true });
}
`,
  });
  const upload = byIdPrefix(result.findings, 'code-upload-validation-');
  assert.equal(upload.length, 1);
  assert.equal(upload[0].category, 'code');
  assert.equal(upload[0].severity, 'high');
  assert.equal(upload[0].confidence, 'medium');
  assert.equal(upload[0].title, 'File upload handler has no size cap or type allowlist');

  const publicWrite = byIdPrefix(result.findings, 'code-upload-public-');
  assert.equal(publicWrite.length, 1);
  assert.equal(publicWrite[0].category, 'code');
  assert.equal(publicWrite[0].severity, 'medium');
  assert.match(publicWrite[0].title, /written into a public folder/);
  assert.match(publicWrite[0].what, /visitor-supplied filename/);

  assert.equal(result.stats.uploadHandlers, 1);
  assert.equal(result.stats.uploadValidationGaps, 2);
});

test('code: missing size cap, missing type allowlist, and missing magic-byte check are reported distinctly', () => {
  const result = scanStatic({
    'app/api/avatar/route.ts': `import multer from "multer";

const upload = multer({
  dest: "uploads/",
  fileFilter: (req, file, cb) => cb(null, ["image/png", "image/jpeg"].includes(file.mimetype)),
});
`,
    'app/api/photo/route.ts': `export async function POST(req: Request) {
  const form = await req.formData();
  const file = form.get("file");
  if (file.size > 2 * 1024 * 1024) return Response.json({ error: "Too big" }, { status: 413 });
  const allowed = ["image/png", "image/jpeg"];
  if (!allowed.includes(file.type)) return Response.json({ error: "Bad type" }, { status: 415 });
  return Response.json({ ok: true });
}
`,
    'app/api/document/route.ts': `const MAX_FILE_SIZE = 5 * 1024 * 1024;
const ALLOWED_MIME = ["application/pdf"];
export async function POST(req: Request) {
  const form = await req.formData();
  const file = form.get("file");
  if (file.size > MAX_FILE_SIZE) return Response.json({ error: "Too big" }, { status: 413 });
  if (!ALLOWED_MIME.includes(file.type)) return Response.json({ error: "Bad type" }, { status: 415 });
  const head = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  if (!Buffer.from(head).toString("latin1").startsWith("%PDF")) {
    return Response.json({ error: "Not a PDF" }, { status: 415 });
  }
  return Response.json({ ok: true });
}
`,
  });
  const gaps = byIdPrefix(result.findings, 'code-upload-validation-');
  assert.equal(gaps.length, 2);
  assert.equal(result.stats.uploadHandlers, 3);
  assert.equal(result.stats.uploadValidationGaps, 2);

  const sizeGap = gaps.find((finding) => finding.evidence.file === 'app/api/avatar/route.ts');
  assert.ok(sizeGap);
  assert.equal(sizeGap.title, 'File upload handler does not cap the file size');
  assert.equal(sizeGap.severity, 'medium');

  const magicGap = gaps.find((finding) => finding.evidence.file === 'app/api/photo/route.ts');
  assert.ok(magicGap);
  assert.equal(magicGap.title, 'Upload handler checks the declared file type, not the file’s actual bytes');
  assert.equal(magicGap.severity, 'medium');

  assert.equal(gaps.some((finding) => finding.evidence.file === 'app/api/document/route.ts'), false, 'size + allowlist + magic bytes is clean');
});

// ---------------------------------------------------------------------------
// Risky code: XSS sinks
// ---------------------------------------------------------------------------

test('code: dynamic content in raw HTML sinks is flagged, while constants, JSON-LD, and sanitized values are not', () => {
  const result = scanStatic({
    'components/UnsafeNote.tsx': `export function UnsafeNote({ note }) {
  return <div dangerouslySetInnerHTML={{ __html: note.body }} />;
}
`,
    'components/SafeNote.tsx': `import DOMPurify from "dompurify";

export function SafeNote({ note }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(note.body) }} />;
}
`,
    'components/StaticNote.tsx': `export function StaticNote() {
  return <div dangerouslySetInnerHTML={{ __html: "<p>Hello</p>" }} />;
}
`,
    'components/ProductLd.tsx': `export function ProductLd({ product }) {
  return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(product) }} />;
}
`,
    'components/BareImport.tsx': `import DOMPurify from "dompurify";

export function BadNote({ comment }) {
  return <p dangerouslySetInnerHTML={{ __html: comment.text }} />;
}
`,
    'public/app.js': `export function show(el, comment, userInput) {
  el.innerHTML = comment.text;
  el.outerHTML = "<b>" + userInput + "</b>";
  el.insertAdjacentHTML("beforeend", comment.body);
  document.write(userInput);
}
`,
    'public/static.js': `export function swap(el) {
  el.innerHTML = "<b>static</b>";
}
`,
    'public/safe.js': `export function safe(el, userContent) {
  el.innerHTML = DOMPurify.sanitize(userContent);
  el.insertAdjacentHTML("beforeend", DOMPurify.sanitize(userContent));
}
`,
    'components/Markdown.tsx': `import ReactMarkdown from "react-markdown";
import rehypeRaw from "rehype-raw";

export function Doc({ markdown }) {
  return <ReactMarkdown rehypePlugins={[rehypeRaw]}>{markdown}</ReactMarkdown>;
}
`,
    'components/SafeMarkdown.tsx': `import ReactMarkdown from "react-markdown";
import rehypeRaw from "rehype-raw";

export function UnusedImport({ markdown }) {
  return <ReactMarkdown>{markdown}</ReactMarkdown>;
}
`,
  });
  const xss = byIdPrefix(result.findings, 'code-xss-sink-');
  assert.equal(result.stats.xssSinks, xss.length);
  for (const finding of xss) {
    assert.equal(finding.category, 'code');
    assert.equal(finding.severity, 'high');
    assert.equal(finding.confidence, 'medium');
  }

  assert.equal(xss.some((finding) => finding.evidence.file === 'components/SafeNote.tsx'), false, 'sanitized values are exempt');
  assert.equal(xss.some((finding) => finding.evidence.file === 'components/StaticNote.tsx'), false, 'constant HTML is exempt');
  assert.equal(xss.some((finding) => finding.evidence.file === 'components/ProductLd.tsx'), false, 'JSON-LD is exempt');
  assert.equal(xss.some((finding) => finding.evidence.file === 'public/safe.js'), false, 'sanitized values are exempt');
  assert.equal(xss.some((finding) => finding.evidence.file === 'public/static.js'), false, 'static innerHTML is exempt');

  const noteSink = xss.find((finding) => finding.evidence.file === 'components/UnsafeNote.tsx');
  assert.ok(noteSink, 'dynamic note.body in dangerouslySetInnerHTML should be flagged');
  assert.match(noteSink.title, /dangerouslySetInnerHTML/);
  const bareImport = xss.find((finding) => finding.evidence.file === 'components/BareImport.tsx');
  assert.ok(bareImport, 'a bare DOMPurify import does not exempt a raw sink');

  const js = xss.filter((finding) => finding.evidence.file === 'public/app.js');
  assert.equal(js.length, 4);
  const jsTitles = js.map((finding) => finding.title);
  assert.ok(jsTitles.some((title) => title.includes('.innerHTML')));
  assert.ok(jsTitles.some((title) => title.includes('.outerHTML')));
  assert.ok(jsTitles.some((title) => title.includes('insertAdjacentHTML')));
  assert.ok(jsTitles.some((title) => title.includes('document.write')));

  const rehype = xss.find((finding) => finding.evidence.file === 'components/Markdown.tsx');
  assert.ok(rehype);
  assert.match(rehype.title, /rehypeRaw/);
  assert.equal(xss.some((finding) => finding.evidence.file === 'components/SafeMarkdown.tsx'), false, 'an unused import is ignored');
});

// ---------------------------------------------------------------------------
// Risky code: build config
// ---------------------------------------------------------------------------

test('code: weakened Next.js and Vite build settings are flagged, strict configs are not', () => {
  const result = scanStatic({
    'next.config.js': `/** @type {import('next').NextConfig} */
const nextConfig = {
  typescript: { ignoreBuildErrors: true },
  eslint: { ignoreDuringBuilds: true },
  images: {
    remotePatterns: [{ protocol: "https", hostname: "**" }],
    dangerouslyAllowSVG: true,
  },
  productionBrowserSourceMaps: true,
};
module.exports = nextConfig;
`,
    'vite.config.js': `import { defineConfig } from "vite";

export default defineConfig({
  build: { sourcemap: true },
});
`,
    'apps/web/next.config.mjs': `export default {
  images: { remotePatterns: [{ hostname: "images.example.com" }] },
  typescript: { ignoreBuildErrors: false },
  eslint: { ignoreDuringBuilds: false },
  productionBrowserSourceMaps: false,
};
`,
    'apps/web/vite.config.ts': `export default { build: { sourcemap: false } };\n`,
  });
  const flags = byIdPrefix(result.findings, 'code-build-config-');
  assert.equal(flags.length, 6);
  assert.equal(result.stats.buildConfigFlags, 6);
  for (const finding of flags) assert.equal(finding.category, 'code');

  const titles = flags.map((finding) => `${finding.severity}:${finding.title}`).sort();
  assert.deepEqual(titles, [
    'high:Your Next.js build ignores TypeScript errors',
    'medium:Your Next.js build ignores ESLint errors',
    'medium:Your production build publishes browser source maps',
    'medium:Your image config allows any remote host',
    'medium:Your image optimizer is allowed to serve remote SVGs',
    'medium:Your Vite production build publishes source maps',
  ].sort());
  assert.equal(flags.some((finding) => /apps\/web\//.test(finding.evidence.file)), false);
});

// ---------------------------------------------------------------------------
// Risky code: open redirects
// ---------------------------------------------------------------------------

test('code: request-controlled redirect destinations are flagged; literal, relative, and allowlisted redirects are not', () => {
  const result = scanStatic({
    'app/api/go/route.ts': `import { redirect } from "next/navigation";

export async function GET(request: Request) {
  const url = new URL(request.url);
  redirect(url.searchParams.get("next"));
}
`,
    'routes/login.js': `router.get("/login", (req, res) => {
  res.redirect(req.query.returnTo);
});
`,
    'public/app.js': `export function go() {
  window.location.href = req.query.next;
}
`,
    'routes/safe.js': `router.get("/login", (req, res) => {
  const next = req.query.next;
  if (typeof next !== "string" || !next.startsWith("/")) return res.redirect("/");
  res.redirect(next);
});
export function viaParam(req, res) {
  res.redirect(\`/login?next=\${req.query.next}\`);
}
export function fixed(req, res) {
  res.redirect("/dashboard");
}
`,
    'app/api/oauth/callback/route.ts': `import { NextResponse } from "next/server";

export async function GET(request: Request) {
  const url = new URL(request.url);
  const target = new URL("/dashboard?tab=" + (url.searchParams.get("tab") ?? ""), request.url);
  return NextResponse.redirect(new URL("/dashboard?tab=" + (url.searchParams.get("tab") ?? ""), request.url));
}
`,
  });
  const redirects = byIdPrefix(result.findings, 'code-open-redirect-');
  assert.equal(redirects.length, 3);
  assert.equal(result.stats.openRedirects, 3);
  for (const finding of redirects) {
    assert.equal(finding.category, 'code');
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.confidence, 'medium');
    assert.match(finding.title, /redirect forwards visitors to an attacker-chosen URL/);
  }
  const files = redirects.map((finding) => finding.evidence.file).sort();
  assert.deepEqual(files, ['app/api/go/route.ts', 'public/app.js', 'routes/login.js']);
  assert.equal(redirects.some((finding) => finding.evidence.file === 'routes/safe.js'), false);
  assert.equal(redirects.some((finding) => finding.evidence.file === 'app/api/oauth/callback/route.ts'), false);
});
