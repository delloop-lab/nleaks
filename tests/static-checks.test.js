import test from 'node:test';
import assert from 'node:assert/strict';
import { scanRepoAuth } from '../server/scanner/auth.js';
import { scanFormsAndWebhooks } from '../server/scanner/forms.js';
import { createRepo } from '../server/scanner/repo.js';

function repoFiles(map) {
  return createRepo(Object.entries(map).map(([path, text]) => ({ path, text }))).files;
}

function byTitle(findings, pattern) {
  return findings.filter((finding) => pattern.test(finding.title));
}

function safeFindings(result) {
  const { findings, stats } = result;
  return { findings, stats };
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

const OPEN_NOTES_ROUTE = `import { prisma } from "@/lib/prisma";

export async function GET() {
  const notes = await prisma.note.findMany();
  return Response.json(notes);
}
`;

const GUARDED_NOTES_ROUTE = `import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export async function GET() {
  const session = await getServerSession(authOptions);
  if (!session?.user) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }
  const notes = await prisma.note.findMany({ where: { userId: session.user.id } });
  return Response.json(notes);
}
`;

test('auth: a Next.js data route with no auth check is flagged as medium confidence', () => {
  const { findings, stats } = scanRepoAuth(repoFiles({ 'app/api/notes/route.ts': OPEN_NOTES_ROUTE }));

  assert.equal(stats.routesChecked, 1);
  assert.equal(stats.routesFlagged, 1);
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.equal(finding.category, 'auth');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.confidence, 'medium');
  assert.equal(finding.title, 'GET /api/notes does not check who is asking');
  assert.equal(finding.evidence.file, 'app/api/notes/route.ts');
  assert.equal(finding.evidence.line, 3);
  assert.match(finding.fixCode, /getServerSession/);
  assert.match(finding.why, /\/api\/notes/);
});

test('auth: a handler that checks the session is not flagged', () => {
  const { findings, stats } = scanRepoAuth(repoFiles({ 'app/api/notes/route.ts': GUARDED_NOTES_ROUTE }));
  assert.equal(stats.routesChecked, 1);
  assert.equal(stats.routesFlagged, 0);
  assert.deepEqual(findings, []);
});

test('auth: public routes are never flagged even when they query the database', () => {
  const files = repoFiles({
    'app/api/health/route.ts': `export async function GET() {\n  const rows = await prisma.$queryRaw\`select 1\`;\n  return Response.json({ ok: true, rows });\n}\n`,
    'app/api/webhooks/stripe/route.ts': `export async function POST(req: Request) {\n  await prisma.order.update({ where: { id: 1 }, data: { paid: true } });\n  return Response.json({ received: true });\n}\n`,
  });
  const { findings } = scanRepoAuth(files);
  assert.equal(byTitle(findings, /health|webhooks/i).length, 0);
});

test('auth: admin and account routes are flagged for every HTTP method that touches data', () => {
  const files = repoFiles({
    'app/api/admin/users/route.ts': `import { prisma } from "@/lib/prisma";\n\nexport async function GET() {\n  return Response.json(await prisma.user.findMany());\n}\n\nexport async function DELETE(req: Request) {\n  const { id } = await req.json();\n  await prisma.user.delete({ where: { id } });\n  return Response.json({ deleted: true });\n}\n`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.routesFlagged, 2);
  assert.deepEqual(
    findings.map((finding) => finding.title).sort(),
    ['DELETE /api/admin/users does not check who is asking', 'GET /api/admin/users does not check who is asking'],
  );
});

test('auth: Next.js middleware that guards /api is taken into account', () => {
  const files = repoFiles({
    'middleware.ts': `import { NextResponse } from "next/server";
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
  matcher: ["/api/:path*", "/dashboard/:path*"],
};
`,
    'app/api/admin/users/route.ts': `import { prisma } from "@/lib/prisma";\n\nexport async function GET() {\n  return Response.json(await prisma.user.findMany());\n}\n`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.middlewareGuard, 'middleware.ts');
  assert.equal(stats.routesFlagged, 0);
  assert.equal(byTitle(findings, /does not check who is asking/).length, 0);
});

test('auth: middleware whose matcher excludes /api does not suppress route findings', () => {
  const files = repoFiles({
    'middleware.ts': `import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

export async function middleware(request: NextRequest) {
  const token = await getToken({ req: request });
  if (!token) return NextResponse.redirect(new URL("/login", request.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!api|_next/static|_next/image|favicon.ico).*)"],
};
`,
    'app/api/admin/users/route.ts': `import { prisma } from "@/lib/prisma";\n\nexport async function GET() {\n  return Response.json(await prisma.user.findMany());\n}\n`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.middlewareGuard, null);
  assert.equal(stats.routesFlagged, 1);
});

test('auth: Express routes without a guard are flagged, with an Express-specific fix', () => {
  const files = repoFiles({
    'routes/orders.js': `import express from "express";
import { prisma } from "../lib/prisma.js";

const router = express.Router();

router.get("/api/orders", async (req, res) => {
  const orders = await prisma.order.findMany();
  res.json(orders);
});

export default router;
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.routesFlagged, 1);
  assert.equal(findings[0].title, 'GET /api/orders does not check who is asking');
  assert.equal(findings[0].confidence, 'medium');
  assert.match(findings[0].fixCode, /requireAuth/);
});

test('auth: an Express global auth middleware suppresses per-route findings', () => {
  const files = repoFiles({
    'server.js': `import express from "express";
import { requireAuth } from "./auth.js";

const app = express();
app.use(requireAuth);

app.get("/api/orders", async (req, res) => {
  const orders = await prisma.order.findMany();
  res.json(orders);
});
`,
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.expressGlobalGuard, 'server.js');
  assert.equal(stats.routesFlagged, 0);
  assert.deepEqual(findings, []);
});

test('auth: an Express route that checks req.user is not flagged', () => {
  const files = repoFiles({
    'routes/orders.js': `router.get("/api/orders", async (req, res) => {
  if (!req.user) return res.status(401).json({ error: "Unauthorized" });
  const orders = await prisma.order.findMany({ where: { userId: req.user.id } });
  res.json(orders);
});
`,
  });
  const { findings } = scanRepoAuth(files);
  assert.deepEqual(findings, []);
});

test('auth: FastAPI routes and dependency auth are handled', () => {
  const open = repoFiles({
    'main.py': `from fastapi import FastAPI

app = FastAPI()

@app.get("/api/orders")
async def list_orders():
    return await db.orders.find_many()
`,
  });
  const openResult = scanRepoAuth(open);
  assert.equal(openResult.findings.length, 1);
  assert.equal(openResult.findings[0].title, 'GET /api/orders does not check who is asking');
  assert.match(openResult.findings[0].fixCode, /Depends\(get_current_user\)/);

  const guarded = repoFiles({
    'main.py': `from fastapi import FastAPI, Depends

app = FastAPI()

@app.get("/api/orders")
async def list_orders(current_user = Depends(get_current_user)):
    return await db.orders.find_many(where={"user_id": current_user.id})
`,
  });
  assert.deepEqual(scanRepoAuth(guarded).findings, []);
});

test('auth: Supabase public tables without RLS are flagged when the repo uses Supabase', () => {
  const withoutRls = repoFiles({
    'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } }),
    'supabase/migrations/001_init.sql': 'create table public.notes (\n  id uuid primary key default gen_random_uuid(),\n  user_id uuid references auth.users(id),\n  body text not null\n);\n',
  });
  const result = scanRepoAuth(withoutRls);
  assert.equal(result.stats.supabase, true);
  assert.equal(result.stats.rlsTablesChecked, 1);
  const rls = byTitle(result.findings, /Row Level Security/);
  assert.equal(rls.length, 1);
  assert.equal(rls[0].severity, 'high');
  assert.equal(rls[0].confidence, 'medium');
  assert.match(rls[0].title, /notes/);
  assert.match(rls[0].fixCode, /ENABLE ROW LEVEL SECURITY/);
  assert.equal(rls[0].evidence.file, 'supabase/migrations/001_init.sql');
  assert.equal(rls[0].evidence.line, 1);

  const withRls = repoFiles({
    'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } }),
    'supabase/migrations/001_init.sql': 'create table public.notes (\n  id uuid primary key default gen_random_uuid(),\n  user_id uuid references auth.users(id),\n  body text not null\n);\nalter table public.notes enable row level security;\n',
  });
  assert.equal(byTitle(scanRepoAuth(withRls).findings, /Row Level Security/).length, 0);
});

test('auth: RLS tables are not flagged in repos that do not use Supabase', () => {
  const files = repoFiles({
    'package.json': JSON.stringify({ dependencies: { next: '15.0.0' } }),
    'supabase/migrations/001_init.sql': 'create table public.notes (\n  id uuid primary key,\n  body text\n);\n',
  });
  const { findings, stats } = scanRepoAuth(files);
  assert.equal(stats.supabase, false);
  assert.deepEqual(findings, []);
});

test('auth: a NEXT_PUBLIC_ service-role key is flagged as critical', () => {
  const files = repoFiles({
    'lib/supabase-admin.ts': 'export const admin = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);\n',
  });
  const { findings } = scanRepoAuth(files);
  const hit = findings.find((finding) => /service-role key is marked as public/i.test(finding.title));
  assert.ok(hit, 'expected public service-role finding');
  assert.equal(hit.severity, 'critical');
});

// ---------------------------------------------------------------------------
// Forms, fetches, and webhooks
// ---------------------------------------------------------------------------

const UNSIGNED_WEBHOOK = `import { NextResponse } from "next/server";

export async function POST(req: Request) {
  const event = JSON.parse(await req.text());
  if (event.type === "checkout.session.completed") {
    console.log("paid", event.data.object.id);
  }
  return NextResponse.json({ received: true });
}
`;

test('forms: a webhook route with no signature verification is critical', () => {
  const files = repoFiles({ 'app/api/webhooks/stripe/route.ts': UNSIGNED_WEBHOOK });
  const result = scanFormsAndWebhooks(files);
  assert.equal(result.stats.webhooks, 1);
  assert.equal(result.findings.length, 1);
  const [finding] = result.findings;
  assert.equal(finding.category, 'forms');
  assert.equal(finding.severity, 'critical');
  assert.equal(finding.title, 'Your webhook accepts requests from anyone');
  assert.equal(finding.evidence.file, 'app/api/webhooks/stripe/route.ts');
  assert.equal(finding.evidence.line, 3);
  assert.match(finding.fixCode, /constructEvent/);
});

test('forms: a properly verified webhook using the raw body is not flagged', () => {
  const files = repoFiles({
    'app/api/webhooks/stripe/route.ts': `import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const raw = await req.text();
  const signature = req.headers.get("stripe-signature");
  if (!signature) return new Response("Missing signature", { status: 400 });
  let event;
  try {
    event = stripe.webhooks.constructEvent(raw, signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch (error) {
    return new Response("Invalid signature", { status: 400 });
  }
  return Response.json({ received: event.type });
}
`,
  });
  const result = scanFormsAndWebhooks(files);
  assert.equal(result.stats.webhooks, 1);
  assert.deepEqual(result.findings, []);
});

test('forms: a webhook that parses JSON before verifying is flagged as high severity', () => {
  const files = repoFiles({
    'app/api/webhooks/stripe/route.ts': `import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const payload = await req.json();
  const signature = req.headers.get("stripe-signature");
  const event = stripe.webhooks.constructEvent(JSON.stringify(payload), signature!, process.env.STRIPE_WEBHOOK_SECRET!);
  return Response.json({ received: event.type });
}
`,
  });
  const result = scanFormsAndWebhooks(files);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].title, 'Your webhook parses JSON before checking the signature');
  assert.equal(result.findings[0].severity, 'high');
});

test('forms: a fetch POST that shows success without checking response.ok is flagged', () => {
  const files = repoFiles({
    'components/ContactForm.tsx': `"use client";
import { useState } from "react";

export default function ContactForm() {
  const [sent, setSent] = useState(false);

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    await fetch("/api/contact", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.co" }),
    });
    setSent(true);
  }

  return (
    <form onSubmit={handleSubmit}>
      <input name="email" type="email" required />
      <button type="submit">{sent ? "Sent" : "Send"}</button>
    </form>
  );
}
`,
  });
  const result = scanFormsAndWebhooks(files);
  const hits = byTitle(result.findings, /says “sent” even when the request fails/);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].severity, 'high');
  assert.equal(hits[0].confidence, 'high');
  assert.equal(hits[0].evidence.file, 'components/ContactForm.tsx');
  assert.equal(hits[0].evidence.line, 9);
  assert.match(hits[0].what, /without ever checking `response\.ok`/);
  assert.match(hits[0].fixCode, /if \(!res\.ok\)/);
});

test('forms: checking res.ok before showing success clears the finding', () => {
  const files = repoFiles({
    'components/ContactForm.tsx': `"use client";
import { useState } from "react";

export default function ContactForm() {
  const [sent, setSent] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    const res = await fetch("/api/contact", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.co" }),
    });
    if (!res.ok) {
      setError("Something went wrong. Please try again.");
      return;
    }
    setSent(true);
  }

  return (
    <form onSubmit={handleSubmit}>
      <input name="email" type="email" required />
      <button type="submit">{sent ? "Sent" : "Send"}</button>
      {error ? <p>{error}</p> : null}
    </form>
  );
}
`,
  });
  const result = scanFormsAndWebhooks(files);
  assert.equal(byTitle(result.findings, /says “sent” even when the request fails/).length, 0);
});

test('forms: unrelated code files produce no findings', () => {
  const files = repoFiles({
    'lib/format.ts': 'export const formatMoney = (cents: number) => `$${(cents / 100).toFixed(2)}`;\n',
  });
  const result = safeFindings(scanFormsAndWebhooks(files));
  assert.deepEqual(result.findings, []);
  assert.equal(result.stats.forms, 0);
  assert.equal(result.stats.webhooks, 0);
});

// ---------------------------------------------------------------------------
// Form / fetch targets with no matching API route
// ---------------------------------------------------------------------------

test('forms: a form action and a fetch target with no matching route are flagged as high', () => {
  const files = repoFiles({
    'components/Signup.tsx': `export default function Signup() {
  return (
    <form action="/api/waitlist" method="post">
      <input name="email" type="email" required />
      <button type="submit">Join</button>
    </form>
  );
}
`,
    'lib/api.ts': `export async function sendContact() {
  return fetch("/api/contact", { method: "POST" });
}
`,
  });
  const result = scanFormsAndWebhooks(files);
  const missing = result.findings.filter((finding) => finding.id.startsWith('forms-missing-route-'));
  assert.equal(missing.length, 2);
  assert.equal(result.stats.missingRoutes, 2);
  assert.equal(result.stats.apiRoutesFound, 0);

  for (const finding of missing) {
    assert.equal(finding.category, 'forms');
    assert.equal(finding.severity, 'high');
    assert.equal(finding.confidence, 'high');
    assert.match(finding.fixCode, /export async function POST/);
  }

  const formFinding = missing.find((finding) => /\/api\/waitlist/.test(finding.title));
  assert.ok(formFinding);
  assert.match(formFinding.title, /this form will 404/);
  assert.match(formFinding.what, /components\/Signup\.tsx:3/);
  assert.equal(formFinding.evidence.file, 'components/Signup.tsx');
  assert.equal(formFinding.evidence.line, 3);
  assert.match(formFinding.fixCode, /app\/api\/waitlist\/route\.ts/);

  const fetchFinding = missing.find((finding) => /\/api\/contact/.test(finding.title));
  assert.ok(fetchFinding);
  assert.match(fetchFinding.title, /this request will 404/);
  assert.match(fetchFinding.what, /POST request/);
  assert.equal(fetchFinding.evidence.file, 'lib/api.ts');
  assert.equal(fetchFinding.evidence.line, 2);
});

test('forms: matching Next App Router (groups + dynamic), Pages API, Express, and Python routes clear the finding', () => {
  const files = repoFiles({
    'app/api/contact/route.ts': `export async function POST() { return Response.json({ ok: true }); }\n`,
    'src/app/(marketing)/api/leads/[id]/route.ts': `export async function GET() { return Response.json({ ok: true }); }\n`,
    'pages/api/notes/index.ts': `export default function handler(req, res) { res.json({ ok: true }); }\n`,
    'routes/orders.js': `import express from "express";
const router = express.Router();
router.post("/api/orders/:id", (req, res) => res.json({ ok: true }));
export default router;
`,
    'main.py': `from fastapi import FastAPI
app = FastAPI()

@app.post("/api/items/{item_id}")
def create_item(item_id: str):
    return {"ok": True}
`,
    'lib/client.ts': `export async function calls() {
  await fetch("/api/contact", { method: "POST" });
  await fetch("/api/leads/42");
  await fetch("/api/notes");
  await fetch("/api/orders/order_123", { method: "POST" });
  await fetch("/api/items/7", { method: "POST" });
}
`,
    'components/Forms.tsx': `export default function Forms() {
  return (
    <>
      <form action="/api/contact" method="post"><button>Send</button></form>
      <form action={\`/api/leads/\${leadId}\`} method="post"><button>Save</button></form>
      <form action={"/api/orders/order_123"} method="post"><button>Pay</button></form>
    </>
  );
}
`,
  });
  const result = scanFormsAndWebhooks(files);
  const missing = result.findings.filter((finding) => finding.id.startsWith('forms-missing-route-'));
  assert.deepEqual(missing, [], `expected every target to match a route, got: ${missing.map((f) => f.title).join(' | ')}`);
  assert.equal(result.stats.missingRoutes, 0);
  assert.ok(result.stats.apiRoutesFound >= 5);
});

test('forms: external, env-based, commented, non-/api, and dynamic-handler targets are ignored', () => {
  const files = repoFiles({
    'components/Contact.tsx': `export default function Contact({ handler }: { handler: () => void }) {
  const send = async () => {
    await fetch("https://api.stripe.com/v1/charges");
    await fetch(\`\${process.env.NEXT_PUBLIC_API_URL}/api/contact\`);
    await fetch(apiBase + "/api/contact");
    await fetch("/pricing");
    // await fetch("/api/commented-out");
    /* fetch("/api/block-commented") */
  };
  return (
    <>
      <form action={handler} onSubmit={handler}><button>Send</button></form>
      <form action="/pricing"><button>Search</button></form>
    </>
  );
}
`,
  });
  const result = scanFormsAndWebhooks(files);
  assert.equal(result.findings.filter((finding) => finding.id.startsWith('forms-missing-route-')).length, 0);
  assert.equal(result.stats.missingRoutes, 0);
});

test('forms: a catch-all /api rewrite in next.config suppresses missing-route findings', () => {
  const files = repoFiles({
    'next.config.js': `module.exports = {
  async rewrites() {
    return [{ source: "/api/:path*", destination: "https://api.example.com/:path*" }];
  },
};
`,
    'lib/client.ts': `export const load = () => fetch("/api/users/1");\n`,
  });
  const result = scanFormsAndWebhooks(files);
  assert.equal(result.findings.filter((finding) => finding.id.startsWith('forms-missing-route-')).length, 0);
  assert.equal(result.stats.missingRoutes, 0);
});

// ---------------------------------------------------------------------------
// Leftover localhost URLs in production code
// ---------------------------------------------------------------------------

test('forms: leftover localhost URLs in production code are flagged by context', () => {
  const files = repoFiles({
    'lib/payments.ts': `import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function createCheckout() {
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    success_url: "http://localhost:3000/thanks",
    cancel_url: "http://localhost:3000/pricing",
  });
  const apiBase = process.env.NEXT_PUBLIC_API_URL || "http://localhost:4000";
  const allowedOrigins = ["https://app.example.com", "http://localhost:5173"];
  const preview = "http://127.0.0.1:8080/preview";
  return { session, apiBase, allowedOrigins, preview };
}
`,
  });
  const result = scanFormsAndWebhooks(files);
  const localhost = result.findings.filter((finding) => finding.id.startsWith('forms-localhost-'));
  assert.equal(localhost.length, 5);
  assert.equal(result.stats.localhostLeftovers, 5);
  for (const finding of localhost) {
    assert.equal(finding.category, 'forms');
    assert.equal(finding.severity, 'high');
    assert.equal(finding.evidence.file, 'lib/payments.ts');
    assert.match(finding.fix, /environment variable/);
  }

  const success = localhost.find((finding) => /localhost:3000\/thanks/.test(finding.title));
  assert.ok(success);
  assert.match(success.title, /A redirect URL still points to/);
  assert.equal(success.confidence, 'high');
  assert.equal(success.evidence.line, 7);

  const api = localhost.find((finding) => /localhost:4000/.test(finding.title));
  assert.ok(api);
  assert.match(api.title, /Your app still calls/);
  assert.equal(api.confidence, 'medium', 'a fallback after || is medium confidence');

  const cors = localhost.find((finding) => /localhost:5173/.test(finding.title));
  assert.ok(cors);
  assert.match(cors.title, /Your CORS settings still trust/);
  assert.equal(cors.confidence, 'high');

  const generic = localhost.find((finding) => /A localhost URL is hardcoded/.test(finding.title));
  assert.ok(generic);
  assert.match(generic.evidence.snippet, /http:\/\/127\.0\.0\.1:8080\/preview/);
  assert.equal(generic.confidence, 'high');
});

test('forms: localhost in dev-only branches, tests, scripts, config, docs, comments, and database URLs is ignored', () => {
  const files = repoFiles({
    'lib/dev.ts': `const base = process.env.NODE_ENV === "development" ? "http://localhost:3000" : "https://app.example.com";
const devApi = import.meta.env.DEV ? "http://localhost:4000" : "/api";
if (__DEV__) connect("http://localhost:4100");
// const old = "http://localhost:3000/old";
/* "http://localhost:5173" */
export { base, devApi };
`,
    'tests/local.test.ts': `const base = "http://localhost:3000";\n`,
    'scripts/seed.ts': `const base = "http://localhost:3000";\n`,
    'next.config.mjs': `export default { env: { SITE: "http://localhost:3000" } };\n`,
    'docs/setup.md': 'Run it at http://localhost:3000\n',
    'lib/db.ts': `export const databaseUrl = "postgresql://app:pw@localhost:5432/app";\n`,
  });
  const result = scanFormsAndWebhooks(files);
  const localhost = result.findings.filter((finding) => finding.id.startsWith('forms-localhost-'));
  assert.deepEqual(localhost, []);
  assert.equal(result.stats.localhostLeftovers, 0);
});

test('forms: the same leftover localhost URL across files is reported once with additional locations', () => {
  const files = repoFiles({
    'lib/a.ts': `export const SITE_URL = "http://localhost:3000";\n`,
    'lib/b.ts': `const redirectTo = "http://localhost:3000";\nexport default redirectTo;\n`,
  });
  const result = scanFormsAndWebhooks(files);
  const localhost = result.findings.filter((finding) => finding.id.startsWith('forms-localhost-'));
  assert.equal(localhost.length, 1);
  assert.equal(localhost[0].evidence.file, 'lib/a.ts');
  assert.deepEqual(localhost[0].evidence.additionalLocations, ['lib/b.ts:1']);
});
