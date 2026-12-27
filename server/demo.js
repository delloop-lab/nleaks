import { buildReport } from './scanner/index.js';

/**
 * A hand-written sample report so visitors can see what NLeaks produces before
 * running a scan. Everything here is fictional, and the "secrets" are masked.
 */
export function buildDemoReport() {
  const now = new Date();
  const createdAt = new Date(now.getTime() - 1000 * 60 * 4).toISOString();
  const completedAt = new Date(now.getTime() - 1000 * 60 * 3 - 1000 * 48).toISOString();

  const authFindings = [
    {
      id: 'demo-auth-route-notes',
      category: 'auth',
      severity: 'high',
      title: 'GET /api/notes does not check who is asking',
      what: 'The GET handler in `app/api/notes/route.ts` reads or writes database data, but nothing in the handler checks for a signed-in user, session, or API key.',
      why: 'If this ships as written, anyone who guesses `/api/notes` can call it directly. They can read or change other people’s data without logging in.',
      fix: 'Verify the caller’s session at the top of the handler and return 401 before touching the database. Then make sure the signed-in user actually owns the row they are asking for — an auth check alone does not stop one user reading another user’s record.',
      fixCode: `import { getServerSession } from "next-auth";\nimport { authOptions } from "@/lib/auth";\n\nexport async function GET() {\n  const session = await getServerSession(authOptions);\n  if (!session?.user) {\n    return Response.json({ error: "Unauthorized" }, { status: 401 });\n  }\n\n  const notes = await prisma.note.findMany({\n    where: { userId: session.user.id },\n  });\n  return Response.json(notes);\n}`,
      fixLanguage: 'ts',
      evidence: {
        file: 'app/api/notes/route.ts',
        line: 4,
        snippet: 'export async function GET() {\n  const notes = await prisma.note.findMany();\n  return Response.json(notes);\n}',
      },
      confidence: 'medium',
    },
    {
      id: 'demo-auth-rls-notes',
      category: 'auth',
      severity: 'high',
      title: 'Public table “notes” has no Row Level Security in your migrations',
      what: 'Your SQL creates `public.notes`, but none of the migrations enable or force Row Level Security on it. Your repo uses Supabase, where public tables are reachable through the API with an anon key unless RLS is on.',
      why: 'Supabase ships a public anon key to every visitor. If RLS was not switched on by hand in the dashboard, anyone can read, insert, update, or delete rows in this table through the Supabase API.',
      fix: 'Enable RLS on `public.notes` in a migration, then add a policy for every operation your app needs. If the table is meant to be public, add an explicit read policy so writes stay locked down.',
      fixCode: `ALTER TABLE public."notes" ENABLE ROW LEVEL SECURITY;\n\nCREATE POLICY "Users manage their own notes"\n  ON public."notes"\n  FOR ALL\n  USING (auth.uid() = user_id)\n  WITH CHECK (auth.uid() = user_id);`,
      fixLanguage: 'sql',
      evidence: {
        file: 'supabase/migrations/20260112090000_init.sql',
        line: 18,
        snippet: 'create table public.notes (\n  id uuid primary key default gen_random_uuid(),\n  user_id uuid references auth.users(id),\n  body text not null\n);',
      },
      confidence: 'medium',
    },
    {
      id: 'demo-auth-route-share',
      category: 'auth',
      severity: 'critical',
      title: 'Your Supabase service-role key is marked as public',
      what: '`.env.local:7` defines `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` and imports it in browser code. Any env var with a public prefix is baked into the JavaScript sent to every visitor.',
      why: 'The Supabase service-role key ignores Row Level Security. If it reaches the browser, anyone can read, change, or delete every row in your database — even if your policies are perfect.',
      fix: 'Remove the public prefix. Rename it to `SUPABASE_SERVICE_ROLE_KEY`, recreate the key in Supabase, and never import the admin client into a Client Component or public file.',
      fixCode: `# .env.local — server only, no NEXT_PUBLIC_ prefix\nSUPABASE_SERVICE_ROLE_KEY=your_new_service_role_key\n\n// lib/supabase-admin.ts — import this only from server code\nimport { createClient } from "@supabase/supabase-js";\nexport const supabaseAdmin = createClient(\n  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n  process.env.SUPABASE_SERVICE_ROLE_KEY!,\n);`,
      fixLanguage: 'ts',
      evidence: {
        file: '.env.local',
        line: 7,
        snippet: 'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIs••••••••••••',
      },
      confidence: 'high',
    },
  ];

  const keyFindings = [
    {
      id: 'demo-keys-stripe',
      category: 'keys',
      severity: 'critical',
      title: 'Your browser code exposes a Stripe live secret key',
      what: 'We found a Stripe live secret key in `.env.local:4`. It sits behind a public env prefix, which means your build tool bakes it into the JavaScript sent to every visitor.',
      why: 'With a live secret key, someone can move money, issue refunds, read customer details, or change your account settings. For Stripe keys, that means real charges on your real account.',
      fix: 'Revoke this key in your provider dashboard now and create a replacement. Store the new key in a server-only environment variable and only call the provider from a server route or edge function. Deleting the line is not enough once the key has been public.',
      fixCode: `// .env.local — server only, never NEXT_PUBLIC_ or VITE_\n// STRIPE_SECRET_KEY=sk_live_the_new_key\n\n// app/api/checkout/route.ts\nimport Stripe from "stripe";\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!); // stays on the server`,
      fixLanguage: 'ts',
      evidence: {
        file: '.env.local',
        line: 4,
        snippet: 'NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_••••••••4xQp',
      },
      confidence: 'high',
    },
    {
      id: 'demo-keys-openai',
      category: 'keys',
      severity: 'high',
      title: 'An OpenAI API key is hardcoded in your repo',
      what: 'We found an OpenAI API key in `lib/ai.ts:7`. It is committed to source control, so anyone with repo access, a copied clone, or a CI log can read it.',
      why: 'Anyone who finds this key can make requests on your OpenAI account. They can burn through your credits, hit rate limits, and rack up a bill in your name.',
      fix: 'Revoke the key at platform.openai.com/api-keys, create a new one, and store it in a server-only environment variable. Call OpenAI from a server route or edge function — not from the browser.',
      fixCode: `// lib/ai.ts — runs on the server only\nimport OpenAI from "openai";\n\nconst client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });`,
      fixLanguage: 'ts',
      evidence: {
        file: 'lib/ai.ts',
        line: 7,
        snippet: 'const client = new OpenAI({ apiKey: "sk-proj-••••••••k9Qz" });',
      },
      confidence: 'high',
    },
  ];

  const codeFindings = [
    {
      id: 'demo-code-sql',
      category: 'code',
      severity: 'critical',
      title: 'A SQL query is built by pasting values into the string',
      what: '`lib/search.ts:12` builds a SQL query by interpolating the request’s search term directly into the query string. The database receives the final mixed string, not code plus separate values.',
      why: 'When a value like a search term is pasted into SQL, a quote in that value can end the query early and start a new one. An attacker can read other users’ rows, edit or delete data, or sometimes run commands on the database server.',
      fix: 'Use parameterized queries (placeholders like $1) and pass values in a separate array. With Prisma, use the tagged-template `$queryRaw` instead of string concatenation; with node-postgres use `pool.query(text, values)`.',
      fixCode: '// Node-postgres: values stay separate from SQL\nconst { rows } = await pool.query(\n  "SELECT id, title FROM notes WHERE user_id = $1 AND title ILIKE $2",\n  [session.user.id, `%${search}%`],\n);',
      fixLanguage: 'ts',
      evidence: {
        file: 'lib/search.ts',
        line: 12,
        snippet: 'const rows = await pool.query(`SELECT * FROM notes WHERE title ILIKE \'%${search}%\'`);',
      },
      confidence: 'high',
    },
    {
      id: 'demo-code-upload',
      category: 'code',
      severity: 'high',
      title: 'File upload handler has no size cap or type allowlist',
      what: '`app/api/avatar/route.ts` accepts user uploads, but we found no maximum file size and no allowed MIME/extension list. The handler trusts whatever bytes and size the visitor sends.',
      why: 'An upload handler without a size cap can be filled until storage or the bill runs out. Without a type allowlist, visitors can upload HTML or SVG and, if the file is served from your domain, run script against other users.',
      fix: 'Reject files larger than a fixed limit before reading them, allow only the specific MIME types and extensions you need, and check the first bytes (magic numbers) before storing or serving the file.',
      fixCode: 'const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;\nconst ALLOWED = new Set(["image/png", "image/jpeg", "image/webp"]);\n\nconst file = form.get("file");\nif (!(file instanceof File) || file.size > MAX_UPLOAD_BYTES) {\n  return Response.json({ error: "File too large" }, { status: 413 });\n}\nif (!ALLOWED.has(file.type)) {\n  return Response.json({ error: "Unsupported file type" }, { status: 415 });\n}\n// Store under a random name and verify magic bytes before saving.',
      fixLanguage: 'ts',
      evidence: {
        file: 'app/api/avatar/route.ts',
        line: 6,
        snippet: 'const form = await req.formData();\nconst file = form.get("avatar") as File;\nconst bytes = Buffer.from(await file.arrayBuffer());\nawait writeFile(path.join(process.cwd(), "public/uploads", file.name), bytes);',
      },
      confidence: 'medium',
    },
    {
      id: 'demo-code-dependency',
      category: 'code',
      severity: 'high',
      title: 'A dependency has a known vulnerability in package-lock.json',
      what: '`package-lock.json` pins `jsonwebtoken@8.5.1`, and the OSV database lists a known advisory for that version.',
      why: 'Known vulnerabilities are public. Anyone can read the advisory and run the published exploit against every app still pinned to the affected version.',
      fix: 'Upgrade the package to a patched version, run your tests, and regenerate the lockfile. If a direct upgrade is blocked, check the advisory for a workaround.',
      fixCode: 'npm install jsonwebtoken@9.0.2\nnpm test\n# commit package.json and package-lock.json together',
      fixLanguage: 'bash',
      evidence: {
        file: 'package-lock.json',
        line: 1840,
        snippet: '"node_modules/jsonwebtoken": {\n  "version": "8.5.1",\n  "dependencies": { "jws": "^3.2.2" }\n}',
      },
      confidence: 'high',
    },
  ];

  const databaseFindings = [
    {
      id: 'demo-db-note-user',
      category: 'database',
      severity: 'high',
      title: 'Note.userId has no database index',
      what: '`Note.userId` is a foreign key to `User`, but nothing in `prisma/schema.prisma` indexes it.',
      why: 'Every time your app loads a user’s notes, Postgres has to scan the whole Note table. That is instant with 50 rows and painfully slow with 50,000 — usually right when launch traffic arrives.',
      fix: 'Add `@@index([userId])` to the Note model, then create a migration. Put it in the model block below your fields, not on a single field.',
      fixCode: 'model Note {\n  id        String @id @default(cuid())\n  userId    String\n  user      User   @relation(fields: [userId], references: [id])\n  createdAt DateTime @default(now())\n\n  @@index([userId])\n}',
      fixLanguage: 'prisma',
      evidence: {
        file: 'prisma/schema.prisma',
        line: 14,
        snippet: 'model Note {\n  id     String @id @default(cuid())\n  userId String\n  user   User   @relation(fields: [userId], references: [id])\n}',
      },
      confidence: 'high',
    },
    {
      id: 'demo-db-tag-note',
      category: 'database',
      severity: 'high',
      title: 'TagOnNote.tagId has no database index',
      what: '`TagOnNote.tagId` is a foreign key to `Tag`, but the schema only indexes `noteId`.',
      why: 'Loading every note with a tag scans the join table. At launch traffic, that turns a quick tag filter into the slowest query in your app.',
      fix: 'Add `@@index([tagId])` to TagOnNote, then create a migration.',
      fixCode: 'model TagOnNote {\n  noteId String\n  tagId  String\n  note   Note @relation(fields: [noteId], references: [id])\n  tag    Tag  @relation(fields: [tagId], references: [id])\n\n  @@id([noteId, tagId])\n  @@index([tagId])\n}',
      fixLanguage: 'prisma',
      evidence: {
        file: 'prisma/schema.prisma',
        line: 41,
        snippet: 'model TagOnNote {\n  noteId String\n  tagId  String\n  @@id([noteId, tagId])\n}',
      },
      confidence: 'high',
    },
  ];

  const formFindings = [
    {
      id: 'demo-forms-webhook',
      category: 'forms',
      severity: 'critical',
      title: 'Your webhook accepts requests from anyone',
      what: 'The POST handler in `app/api/webhooks/stripe/route.ts` never checks a signature or shared secret before trusting the request. We found no verification call in the handler.',
      why: 'Webhook URLs are easy to guess. Without verification, anyone can send a fake “payment succeeded” or “subscription active” event and trigger whatever this handler does — granting access, marking an order paid, or sending email.',
      fix: 'Read the raw request body, verify the provider’s signature with your signing secret before parsing or acting on the event, and reject bad signatures with a 400.',
      fixCode: `export async function POST(req: Request) {\n  const raw = await req.text(); // raw body, NOT req.json()\n  const signature = req.headers.get("stripe-signature");\n  if (!signature) return new Response("Missing signature", { status: 400 });\n\n  let event;\n  try {\n    event = stripe.webhooks.constructEvent(\n      raw,\n      signature,\n      process.env.STRIPE_WEBHOOK_SECRET!,\n    );\n  } catch {\n    return new Response("Invalid signature", { status: 400 });\n  }\n\n  // Only now trust the event and update the database.\n  return Response.json({ received: true });\n}`,
      fixLanguage: 'ts',
      evidence: {
        file: 'app/api/webhooks/stripe/route.ts',
        line: 2,
        snippet: 'export async function POST(req: Request) {\n  const event = await req.json();\n  if (event.type === "checkout.session.completed") {\n    await prisma.user.update({ data: { plan: "pro" }, where: { id: event.data.object.client_reference_id } });\n  }\n  return Response.json({ received: true });\n}',
      },
      confidence: 'high',
    },
    {
      id: 'demo-forms-waitlist',
      category: 'forms',
      severity: 'high',
      title: 'Your form says “sent” even when the request fails',
      what: 'In `components/WaitlistForm.tsx:14`, the form sends a POST request and then shows a success state without ever checking `response.ok`. A 400, 401, 422, or 500 all look like success to this code.',
      why: 'A failed save, an expired token, or a rejected validation still tells the visitor “you’re in.” They never hear from you, and you never see the lead.',
      fix: 'Check `response.ok` before showing success, and show an error state when the request fails.',
      fixCode: `const res = await fetch("/api/waitlist", {\n  method: "POST",\n  headers: { "Content-Type": "application/json" },\n  body: JSON.stringify({ email }),\n});\n\nif (!res.ok) {\n  setError("Something went wrong. Please try again.");\n  return;\n}\n\nsetSent(true);`,
      fixLanguage: 'tsx',
      evidence: {
        file: 'components/WaitlistForm.tsx',
        line: 14,
        snippet: 'await fetch("/api/waitlist", { method: "POST", body: JSON.stringify({ email }) });\nsetSent(true);',
      },
      confidence: 'high',
    },
    {
      id: 'demo-forms-unchecked',
      category: 'forms',
      severity: 'high',
      title: 'Form entries can vanish when Supabase rejects them',
      what: 'In `app/api/waitlist/route.ts:9`, the code awaits a Supabase write and receives an `error`, but never turns that error into a failure. Supabase returns errors in the response instead of throwing, so the success path still runs.',
      why: 'If the write fails (missing table, an RLS policy, a bad key, a constraint), the form still tells the visitor they’re on the list. You never get their details, and they think they signed up.',
      fix: 'Check `error` immediately after the Supabase write and return a 500 (or show an error state) before showing success. Logging it is not enough if the user is still told it worked.',
      fixCode: `const { error } = await supabase.from("waitlist").insert({ email });\nif (error) {\n  console.error("Save failed:", error);\n  return Response.json({ error: "Could not save" }, { status: 500 });\n}`,
      fixLanguage: 'ts',
      evidence: {
        file: 'app/api/waitlist/route.ts',
        line: 9,
        snippet: 'const { error } = await supabase.from("waitlist").insert({ email });\nreturn Response.json({ ok: true });',
      },
      confidence: 'high',
    },
    {
      id: 'demo-forms-empty-catch',
      category: 'forms',
      severity: 'medium',
      title: 'A failed request is swallowed by an empty catch block',
      what: 'In `app/api/contact/route.ts:27`, an error is caught and then ignored. The `catch` block has no code in it.',
      why: 'When the request fails, nothing is logged, nothing is shown, and the page looks like it worked. You will never know a launch-day submission vanished.',
      fix: 'Log the error on the server and return a real error response. Never leave a `catch` block empty around a form or webhook request.',
      fixCode: `try {\n  await sendContactEmail(values);\n} catch (error) {\n  console.error("Contact form failed:", error);\n  return Response.json({ error: "Could not send" }, { status: 500 });\n}`,
      fixLanguage: 'ts',
      evidence: {
        file: 'app/api/contact/route.ts',
        line: 27,
        snippet: 'try {\n  await sendContactEmail(values);\n} catch {}',
      },
      confidence: 'high',
    },
  ];

  const exposureFindings = [
    {
      id: 'demo-exposure-headers',
      category: 'exposure',
      severity: 'medium',
      title: 'Your live site sends no Content-Security-Policy header',
      what: 'A GET to `https://notes-app.example/` returned 200 OK without `Content-Security-Policy`. The response also lacked `X-Content-Type-Options` and `Referrer-Policy`.',
      why: 'Without a CSP, any injected script — from a compromised dependency, a bad ad snippet, or a user-content bug — runs with full access to the page session. The other missing headers make MIME sniffing and referrer leaks easier.',
      fix: 'Send a restrictive Content-Security-Policy from your host or middleware, then add `X-Content-Type-Options: nosniff` and a sensible `Referrer-Policy`. Start in report-only mode if needed, then enforce it.',
      fixCode: `// next.config.js\nconst securityHeaders = [\n  { key: "Content-Security-Policy", value: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'" },\n  { key: "X-Content-Type-Options", value: "nosniff" },\n  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },\n];\n\nmodule.exports = { async headers() { return [{ source: "/(.*)", headers: securityHeaders }]; } };`,
      fixLanguage: 'js',
      evidence: {
        file: 'https://notes-app.example/',
        snippet: 'GET https://notes-app.example/ → 200 OK · missing Content-Security-Policy, X-Content-Type-Options, Referrer-Policy',
      },
      confidence: 'high',
    },
    {
      id: 'demo-exposure-apidocs',
      category: 'exposure',
      severity: 'high',
      title: 'Your OpenAPI specification is open to everyone',
      what: '`GET https://notes-app.example/openapi.json` returned 200 OK with an OpenAPI document listing 14 API paths, including `/api/admin/users` and `/api/notes`.',
      why: 'A public API specification maps every endpoint, parameter, and auth scheme for an attacker. It points straight at the routes you forgot were public instead of making them guess.',
      fix: 'Gate the docs UI and the OpenAPI JSON behind authentication in production, or serve them only on an internal network / preview deployment.',
      fixCode: `// Express: gate docs and the spec behind auth in production\nif (process.env.NODE_ENV !== "production") {\n  app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(spec));\n  app.get("/openapi.json", (_req, res) => res.json(spec));\n}\n\n# nginx: block them at the edge\nlocation ~ ^/(openapi\\.json|swagger\\.json|api-docs|swagger-ui|docs)(/|$) { deny all; }`,
      fixLanguage: 'nginx',
      evidence: {
        file: 'https://notes-app.example/openapi.json',
        snippet: 'GET /openapi.json → 200 OK · API specification (14 paths)',
      },
      confidence: 'high',
    },
  ];

  const raw = {
    auth: {
      findings: authFindings,
      checks: [
        'Read 7 route and server files for API handlers that touch data without checking a session.',
        'Checked 4 public tables for Row Level Security in your SQL migrations.',
        'Checked for Supabase service-role keys used in client-side code.',
      ],
      stats: { routesChecked: 6, filesChecked: 7, supabase: true, rlsTablesChecked: 4 },
    },
    keys: {
      findings: keyFindings,
      checks: [
        'Scanned 118 source and config files for provider key formats, database URLs, private keys, and hardcoded secrets.',
        'Flagged secret-like env names behind public prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, and similar) because those values ship to every browser.',
        'Checked for hardcoded secret env fallbacks like `process.env.SECRET || "literal"` (1 finding).',
        'Publishable keys (Stripe `pk_`, Supabase anon keys, and public env values) are meant to be public and were not flagged.',
      ],
      stats: { filesScanned: 118 },
    },
    exposure: {
      findings: exposureFindings,
      checks: [
        'Checked the live homepage response for Content-Security-Policy, HSTS, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy.',
        'Probed 14 common API documentation paths; `/openapi.json` was public.',
        'Sent a read-only GraphQL introspection query and probed 18 debug/profiler paths, common backup files, and health endpoints.',
      ],
      stats: {
        headersChecked: 4,
        apiDocsFound: 1,
        graphqlExposed: false,
        debugFound: 0,
        backupsFound: 0,
        healthChecked: 7,
      },
    },
    code: {
      findings: codeFindings,
      checks: [
        'Read 118 source files for interpolated raw SQL, unbounded DELETE/UPDATE, eval/new Function, request-controlled server-side fetches (SSRF), weak password hashing, unvalidated uploads, raw HTML sinks, weakened build configs, and open redirects.',
        'Checked Next.js/Vite build configs for ignored type/lint errors, wildcard image hosts, disabled SVG checks, and public source maps; none were found.',
        'Checked 41 lockfile packages against npm and OSV; 1 known vulnerability found.',
      ],
      stats: { filesScanned: 118, sqlInterpolation: 1, uploadHandlers: 1, uploadValidationGaps: 1 },
    },
    database: {
      findings: databaseFindings,
      checks: [
        'Read 5 tables from your Prisma schema.',
        'Checked 4 foreign keys. 2 have a covering index.',
        'Only foreign keys are checked automatically. Lookups on columns like `status` or `createdAt` need judgement calls.',
      ],
      stats: { sources: ['Prisma schema'], tables: 5, foreignKeys: 4, covered: 2 },
    },
    forms: {
      findings: formFindings,
      checks: [
        'Looked through 38 JS/TS files for forms, fetch handlers, Supabase writes, and Resend calls.',
        'Checked <form> elements for missing actions/handlers, POST requests that show success without checking `response.ok`, destructured `error` values that are ignored, and empty catch blocks.',
        'Checked 1 webhook handler for signature verification and raw-body handling.',
      ],
      stats: { filesChecked: 38, forms: 2, webhooks: 1 },
    },
  };

  // A fictional previous scan so the sample report also demonstrates the
  // new / still-open / resolved comparison view. Three current findings are
  // left out (shown as new) and one old finding is added (shown as resolved).
  const previousFindings = [...authFindings, ...keyFindings, ...exposureFindings, ...codeFindings, ...databaseFindings, ...formFindings]
    .filter((finding) => !['demo-auth-route-notes', 'demo-keys-openai', 'demo-exposure-apidocs'].includes(finding.id))
    .map((finding) => ({
      id: finding.id,
      category: finding.category,
      severity: finding.severity,
      title: finding.title,
      evidence: finding.evidence,
    }));
  previousFindings.push({
    id: 'demo-keys-env-previous',
    category: 'keys',
    severity: 'high',
    title: 'An old environment file was committed to the repo',
    evidence: { file: '.env.production' },
  });
  const previousReport = {
    id: 'demo-previous',
    createdAt: new Date(now.getTime() - 1000 * 60 * 60 * 24 * 6).toISOString(),
    findings: previousFindings,
  };

  const report = buildReport({
    id: 'demo',
    kind: 'repo',
    target: 'github.com/acme/notes-app',
    source: 'github',
    meta: {
      repoName: 'acme/notes-app',
      fileCount: 142,
      totalBytes: 612 * 1024,
      source: 'github',
      ref: 'main',
      demo: true,
    },
    raw,
    durationMs: 4820,
    createdAt,
    previousReport,
  });
  return { ...report, demo: true };
}
