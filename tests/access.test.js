import test from 'node:test';
import assert from 'node:assert/strict';
import { isAlwaysTrueCondition, scanAccessControls } from '../server/scanner/access.js';
import { createRepo } from '../server/scanner/repo.js';
import { leakyRepoFiles } from './fixtures.js';

function repoOf(files) {
  return createRepo(Object.entries(files).map(([path, text]) => ({ path, text })));
}

test('isAlwaysTrueCondition recognises trivial always-true expressions only', () => {
  for (const expr of ['true', '(true)', '((TRUE))', '1 = 1', "'true'::boolean", 'true::boolean']) {
    assert.equal(isAlwaysTrueCondition(expr), true, `${expr} should be always true`);
  }
  for (const expr of ['', 'auth.uid() = user_id', 'false', 'role = true', 'true AND owner = auth.uid()']) {
    assert.equal(isAlwaysTrueCondition(expr), false, `${expr} should not be always true`);
  }
});

test('always-true RLS policies are flagged by role, while restrictive and service_role policies are left alone', () => {
  const repo = repoOf({
    'supabase/migrations/001.sql': `
create policy "Anyone reads notes" on public.notes for select to anon using (true);

create policy "Signed in users can update anything" on public.notes
  for update to authenticated
  using (true)
  with check (true);

create policy "Public insert" on public.notes for insert using (1 = 1);

create policy "Service role does what it wants" on public.notes for all to service_role using (true);

create policy "Restrictive lock" on public.notes as restrictive for select to anon using (true);

create policy "Own rows only" on public.notes for select to authenticated using (auth.uid() = user_id);

create policy "Admins only" on public.notes for delete to authenticated using (is_admin = true);
`,
  });
  const result = scanAccessControls(repo.files);
  const rls = result.findings.filter((finding) => finding.id.startsWith('auth-rls-permissive-'));
  assert.equal(rls.length, 3);
  assert.equal(result.stats.policiesChecked, 7);
  assert.equal(result.stats.permissivePolicies, 3);

  const anonRead = rls.find((finding) => finding.title.includes('Anyone reads notes'));
  assert.ok(anonRead, 'public anon policy should be reported');
  assert.equal(anonRead.severity, 'critical');
  assert.match(anonRead.title, /lets anyone read every row of public\.notes/);
  assert.match(anonRead.what, /USING \(true\)/);
  assert.equal(anonRead.evidence.file, 'supabase/migrations/001.sql');

  const signedIn = rls.find((finding) => finding.title.includes('Signed in users can update anything'));
  assert.ok(signedIn);
  assert.equal(signedIn.severity, 'high');
  assert.match(signedIn.title, /any signed-in user/);
  assert.match(signedIn.what, /USING \(true\)/);

  const publicInsert = rls.find((finding) => finding.title.includes('Public insert'));
  assert.ok(publicInsert);
  assert.equal(publicInsert.severity, 'critical');
  assert.match(publicInsert.what, /WITH CHECK \(true\)|USING \(true\)/);

  for (const finding of rls) {
    assert.equal(finding.category, 'auth');
    assert.ok(finding.blastRadius.length > 30);
    assert.equal(finding.playbook.length, 3);
    assert.match(finding.fixPrompt, /Fix only this NLeaks finding/);
  }
});

test('always-true storage policies and public bucket creation are flagged', () => {
  const repo = repoOf({
    'supabase/migrations/storage.sql': `
create policy "Anyone can upload" on storage.objects for insert to anon with check (true);

create policy "Anyone can list" on storage.objects for select to public using (true);

create policy "Anyone can manage" on storage.objects for all to authenticated using (true) with check (true);

create policy "Own folder only" on storage.objects for all to authenticated
  using ((storage.foldername(name))[1] = auth.uid()::text)
  with check ((storage.foldername(name))[1] = auth.uid()::text);

insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);

insert into storage.buckets (id, name, public) values ('private', 'private', false);
`,
  });
  const result = scanAccessControls(repo.files);
  const storage = result.findings.filter((finding) => finding.id.startsWith('auth-storage-policy-'));
  assert.equal(storage.length, 3);
  assert.equal(result.stats.storagePoliciesFlagged, 3);

  const upload = storage.find((finding) => finding.title.includes('Anyone can upload'));
  assert.equal(upload.severity, 'critical');
  assert.match(upload.title, /lets anyone upload files to the bucket/);

  const list = storage.find((finding) => finding.title.includes('Anyone can list'));
  assert.equal(list.severity, 'high');
  assert.match(list.title, /lets anyone list and download every file/);

  const manage = storage.find((finding) => finding.title.includes('Anyone can manage'));
  assert.equal(manage.severity, 'critical');
  assert.match(manage.title, /read, upload, overwrite, and delete files/);

  const buckets = result.findings.filter((finding) => finding.id.startsWith('auth-storage-public-bucket-'));
  assert.equal(buckets.length, 1);
  assert.equal(buckets[0].severity, 'medium');
  assert.match(buckets[0].title, /Storage bucket “avatars” is created as public/);
  assert.equal(result.stats.publicBuckets, 1);
  assert.equal(result.findings.some((finding) => finding.title.includes('private')), false);
});

test('routes that trust role, price, credits, or owner ids from the request body are flagged', () => {
  const repo = repoOf({
    'app/api/notes/route.ts': `import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const { title, role, price } = await req.json();
  return Response.json({ title, role, price });
}

export async function PATCH(req: Request) {
  return Response.json({ role: req.body.role });
}
`,
    'app/api/notes/[id]/route.ts': `export async function PATCH(request: Request) {
  const data = await request.json();
  return prisma.note.update({ where: { id: "1" }, data: req.body });
}
`,
    'pages/api/orders.ts': `export default function handler(req, res) {
  const userId = req.body.userId;
  res.json({ ok: true, userId });
}
`,
    'lib/helper.ts': `export function helper(req) {
  return req.body.role;
}
`,
    'components/AdminButton.tsx': `"use client";
export function AdminButton() {
  return fetch("/api/admin", { body: JSON.stringify({ role: "admin" }) });
}
`,
  });
  const result = scanAccessControls(repo.files);
  const bodyFindings = result.findings.filter((finding) => finding.id.startsWith('auth-body-trust-'));
  assert.equal(bodyFindings.length, 3, 'three server handlers trust body fields; lib/ and client files are skipped');
  assert.equal(result.stats.trustedFields, 3);

  const destructured = bodyFindings.find((finding) => finding.evidence.file === 'app/api/notes/route.ts' && finding.title.includes('role'));
  assert.ok(destructured, 'destructured role and price should be flagged');
  assert.equal(destructured.severity, 'high');
  assert.match(destructured.title, /`role`, `price`/);
  assert.match(destructured.fixPrompt, /Fix only this NLeaks finding/);

  const direct = bodyFindings.find((finding) => finding.evidence.file === 'pages/api/orders.ts');
  assert.ok(direct);
  assert.match(direct.title, /client-supplied `userId`/);

  const wholeBody = bodyFindings.find((finding) => finding.title.includes('saves the whole request body'));
  assert.ok(wholeBody);
  assert.match(wholeBody.what, /passes the client-supplied request body straight into a database write/);

  assert.equal(bodyFindings.some((finding) => finding.evidence?.file === 'lib/helper.ts'), false);
  assert.equal(bodyFindings.some((finding) => finding.evidence?.file === 'components/AdminButton.tsx'), false);
});

test('signed webhook handlers without an idempotency guard are flagged, and guarded ones are not', () => {
  const repo = repoOf({
    'app/api/webhooks/stripe/route.ts': `import Stripe from "stripe";

export async function POST(req: Request) {
  const raw = await req.text();
  const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature"), secret);
  if (event.type === "checkout.session.completed") {
    await prisma.user.update({ where: { id: event.data.object.client_reference_id }, data: { plan: "pro" } });
  }
  return Response.json({ received: true });
}
`,
    'app/api/webhooks/clerk/route.ts': `import { Webhook } from "svix";

export async function POST(req: Request) {
  const payload = await req.text();
  const event = wh.verify(payload, headers);
  await prisma.webhookEvent.create({ data: { id: event.id, type: event.type } });
  return Response.json({ received: true });
}
`,
    'app/api/webhooks/github/route.ts': `import { createHmac } from "node:crypto";

export async function POST(req: Request) {
  const body = await req.text();
  const signature = createHmac("sha256", process.env.SECRET).update(body).digest("hex");
  // no event dedupe here
  return Response.json({ ok: true });
}
`,
    'app/api/webhooks/custom/route.ts': `export async function POST(req: Request) {
  const event = await req.json();
  return Response.json({ received: true, event });
}
`,
  });
  const result = scanAccessControls(repo.files);
  const idempotency = result.findings.filter((finding) => finding.id.startsWith('forms-webhook-idempotency-'));
  const flaggedPaths = idempotency.map((finding) => finding.evidence.file).sort();
  assert.deepEqual(flaggedPaths, ['app/api/webhooks/github/route.ts', 'app/api/webhooks/stripe/route.ts']);
  assert.equal(result.stats.signedWebhooksChecked, 3, 'the unsigned custom webhook is handled by the forms scanner, not here');
  assert.equal(result.stats.missingIdempotency, 2);

  const [finding] = idempotency;
  assert.equal(finding.category, 'forms');
  assert.equal(finding.severity, 'medium');
  assert.match(finding.title, /does not guard against duplicate deliveries/);
  assert.equal(finding.playbook.length, 3);
  assert.match(finding.fixPrompt, /Fix only this NLeaks finding/);
});

test('the leaky fixture triggers none of the new access-control findings during a repo audit', async () => {
  const repo = repoOf(leakyRepoFiles());
  const result = scanAccessControls(repo.files);
  assert.deepEqual(result.findings.map((finding) => finding.title), []);
  assert.equal(result.stats.permissivePolicies, 0);
  assert.equal(result.stats.trustedFields, 0);
  assert.equal(result.stats.missingIdempotency, 0);
});
