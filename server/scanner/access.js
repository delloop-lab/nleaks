import { splitSqlStatements } from './database.js';
import {
  classifyJs,
  clampText,
  findingBase,
  findMatching,
  hashValue,
  jsCodeOnly,
  lineInfo,
  normalizePath,
  stripJsComments,
} from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

// ---------------------------------------------------------------------------
// SQL policies: overly permissive RLS and public storage buckets
// ---------------------------------------------------------------------------

function unquoteIdent(raw) {
  return String(raw ?? '').trim().replace(/^["'`[]+|["'`\]]+$/g, '').replace(/""/g, '"').trim();
}

function tableRef(raw) {
  const parts = String(raw ?? '').split('.').map(unquoteIdent).filter(Boolean);
  if (parts.length === 0) return { schema: 'public', name: '', key: '' };
  if (parts.length === 1) return { schema: 'public', name: parts[0].toLowerCase(), key: parts[0].toLowerCase() };
  return {
    schema: parts[parts.length - 2].toLowerCase(),
    name: parts[parts.length - 1].toLowerCase(),
    key: `${parts[parts.length - 2].toLowerCase()}.${parts[parts.length - 1].toLowerCase()}`,
  };
}

function extractCondition(rest, keyword) {
  const match = new RegExp(`\\b${keyword}\\s*\\(`, 'i').exec(rest);
  if (!match) return '';
  const open = match.index + match[0].length - 1;
  const close = findMatching(rest, open, '(', ')');
  if (close === -1) return '';
  return rest.slice(open + 1, close).trim();
}

function unwrapParens(expr) {
  let text = String(expr ?? '').trim();
  while (text.startsWith('(') && text.endsWith(')')) {
    const close = findMatching(text, 0, '(', ')');
    if (close !== text.length - 1) break;
    text = text.slice(1, -1).trim();
  }
  return text;
}

/** True when a policy condition is effectively always true. */
export function isAlwaysTrueCondition(expr) {
  const text = unwrapParens(expr).replace(/\s+/g, ' ').trim().toLowerCase();
  if (!text) return false;
  return /^(?:true|1\s*=\s*1|'true'::boolean|true::boolean)$/.test(text);
}

function parsePolicy(text) {
  const match = text.match(/^CREATE\s+POLICY\s+("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)\s+ON\s+([^\s]+)([\s\S]*)$/i);
  if (!match) return null;
  const name = unquoteIdent(match[1]);
  const ref = tableRef(match[2]);
  const rest = match[3] ?? '';
  const permissiveMode = /\bAS\s+RESTRICTIVE\b/i.test(rest) ? 'restrictive' : 'permissive';
  const command = (rest.match(/\bFOR\s+(SELECT|INSERT|UPDATE|DELETE|ALL)\b/i)?.[1] ?? 'ALL').toUpperCase();
  const roleMatch = rest.match(/\bTO\s+([\s\S]+?)(?=\bUSING\b|\bWITH\s+CHECK\b|$)/i);
  const rolesRaw = roleMatch ? roleMatch[1] : 'public';
  const roles = rolesRaw
    .split(',')
    .map((role) => unquoteIdent(role).toLowerCase())
    .filter(Boolean);
  const using = extractCondition(rest, 'USING');
  const withCheck = extractCondition(rest, 'WITH\\s+CHECK');
  return {
    name,
    ref,
    permissiveMode,
    command,
    roles: roles.length > 0 ? roles : ['public'],
    using,
    withCheck,
    usingTrue: isAlwaysTrueCondition(using),
    withCheckTrue: isAlwaysTrueCondition(withCheck),
  };
}

const PUBLIC_ROLES = new Set(['public', 'anon', 'anonymous']);

function scanSqlPolicies(sqlFiles, findings, stats) {
  const files = [...sqlFiles].filter((file) => !file.isTest).sort((a, b) => a.path.localeCompare(b.path));
  const seen = new Set();

  for (const file of files) {
    const statements = splitSqlStatements(file.text);
    for (const statement of statements) {
      const text = statement.text;
      const policy = parsePolicy(text);
      if (policy) {
        stats.policiesChecked += 1;
        if (policy.permissiveMode === 'restrictive') continue;
        const hasTrueCheck = policy.usingTrue || policy.withCheckTrue;
        if (!hasTrueCheck) continue;
        if (policy.roles.length === 1 && policy.roles[0] === 'service_role') continue;

        const isStorage = policy.ref.schema === 'storage' && policy.ref.name === 'objects';
        const publicRole = policy.roles.some((role) => PUBLIC_ROLES.has(role));
        const writes = ['INSERT', 'UPDATE', 'DELETE', 'ALL'].includes(policy.command);
        const loc = lineInfo(file.text, statement.offset);
        const conditionText = policy.usingTrue ? 'USING (true)' : 'WITH CHECK (true)';
        const roleLabel = policy.roles.join(', ');

        if (isStorage) {
          stats.storagePoliciesFlagged += 1;
          const id = `auth-storage-policy-${shortHash(`${policy.ref.key}:${policy.name}`)}`;
          if (seen.has(id)) continue;
          seen.add(id);
          const severity = writes ? 'critical' : 'high';
          const action = policy.command === 'SELECT'
            ? 'list and download every file in the bucket'
            : policy.command === 'INSERT'
              ? 'upload files to the bucket'
              : policy.command === 'UPDATE'
                ? 'overwrite file metadata in the bucket'
                : policy.command === 'DELETE'
                  ? 'delete files from the bucket'
                  : 'read, upload, overwrite, and delete files in the bucket';
          findings.push(
            findingBase({
              id,
              category: 'auth',
              severity,
              title: `Storage policy “${policy.name}” lets ${publicRole ? 'anyone' : 'any signed-in user'} ${action}`,
              what: `Policy \`${policy.name}\` on \`storage.objects\` is \`FOR ${policy.command}\` for \`${roleLabel}\` with \`${conditionText}\`. That condition matches every object in every bucket.`,
              why: 'Supabase Storage uses the same anon key that ships to every browser and checks access through these policies. A policy that is always true turns the bucket into public storage: strangers can list, read, replace, or delete files whenever the command allows it.',
              fix: 'Replace the true condition with an ownership check (for example `(storage.foldername(name))[1] = auth.uid()::text`). Keep bucket listings private unless a bucket is meant to serve public assets, and never allow anonymous writes.',
              fixCode: `-- Allow each signed-in user to manage only files under their own user id folder\nDROP POLICY "${policy.name}" ON storage.objects;\n\nCREATE POLICY "Users manage own files"\n  ON storage.objects\n  FOR ALL\n  TO authenticated\n  USING (\n    bucket_id = 'uploads'\n    AND (storage.foldername(name))[1] = auth.uid()::text\n  )\n  WITH CHECK (\n    bucket_id = 'uploads'\n    AND (storage.foldername(name))[1] = auth.uid()::text\n  );`,
              fixLanguage: 'sql',
              evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 240) },
              confidence: 'high',
              blastRadius: writes
                ? 'Anyone with the public anon key can upload, overwrite, or delete files in Supabase Storage, affecting every user and any public site data served from that bucket.'
                : 'Anyone with the public anon key can list and download every file in the bucket, exposing private uploads, documents, and customer data.',
              playbook: [
                'List the buckets this policy touches and decide which should be private.',
                'Replace the always-true condition with a bucket and ownership or role check, scoped to authenticated users.',
                `Apply a migration that drops and recreates the "${policy.name}" policy.`,
              ],
            }),
          );
          continue;
        }

        stats.permissivePolicies += 1;
        const id = `auth-rls-permissive-${shortHash(`${policy.ref.key}:${policy.name}`)}`;
        if (seen.has(id)) continue;
        seen.add(id);
        const severity = publicRole ? 'critical' : 'high';
        const operation = policy.command === 'ALL' ? 'read and change' : policy.command === 'SELECT' ? 'read' : 'change';
        findings.push(
          findingBase({
            id,
            category: 'auth',
            severity,
            title: `RLS policy “${policy.name}” lets ${publicRole ? 'anyone' : 'any signed-in user'} ${operation} every row of ${policy.ref.key}`,
            what: `Policy \`${policy.name}\` on \`${policy.ref.key}\` is \`FOR ${policy.command}\` for \`${roleLabel}\` with \`${conditionText}\`. That condition is always true, so every row passes the policy.`,
            why: 'Row Level Security only protects rows when policies actually restrict them. A `USING (true)` or `WITH CHECK (true)` policy allows the whole table through the Supabase API using the public anon key, which is the same as turning RLS off for that operation.',
            fix: `Tighten the policy on \`${policy.ref.key}\` so it checks \`auth.uid()\` or another ownership/role column. Remove the true condition, set \`TO authenticated\`, and avoid letting anonymous callers ${operation} rows.`,
            fixCode: `-- Replace the always-true condition with an ownership or role check\nDROP POLICY "${policy.name}" ON ${policy.ref.key};\n\nCREATE POLICY "Users access their own rows"\n  ON ${policy.ref.key}\n  FOR ${policy.command === 'ALL' ? 'ALL' : policy.command}\n  TO authenticated\n  USING (auth.uid() = user_id)\n  WITH CHECK (auth.uid() = user_id);`,
            fixLanguage: 'sql',
            evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 240) },
            confidence: 'high',
            blastRadius: publicRole
              ? `Anyone on the internet can ${operation} every row in ${policy.ref.key} with the public anon key. All tenant and customer data in that table is exposed.`
              : `Any signed-in account can ${operation} every row in ${policy.ref.key}, including other users’ and other tenants’ records.`,
            playbook: [
              `Inspect this policy on ${policy.ref.key} and decide which roles should really run ${policy.command}.`,
              'Replace the true condition with auth.uid() ownership or a role check, scoped to authenticated users.',
              'Run a read/write test as a second user and confirm they cannot touch the first user’s rows.',
            ],
          }),
        );
        continue;
      }

      // Public storage buckets created directly (INSERT/UPDATE storage.buckets ... public = true).
      if (/\b(?:INSERT\s+INTO|UPDATE)\s+storage\.buckets\b/i.test(text)) {
        const colsMatch = text.match(/\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)/i);
        let publicBucket = /public\s*=\s*true/i.test(text);
        let bucketName = '';
        if (colsMatch) {
          const cols = colsMatch[1].split(',').map((col) => unquoteIdent(col).toLowerCase());
          const vals = colsMatch[2].split(',').map((val) => unquoteIdent(val).toLowerCase());
          const publicIndex = cols.indexOf('public');
          if (publicIndex !== -1 && (vals[publicIndex] === 'true' || vals[publicIndex] === "'true'")) publicBucket = true;
          const nameIndex = cols.indexOf('name');
          if (nameIndex !== -1) bucketName = unquoteIdent(colsMatch[2].split(',')[nameIndex]);
        }
        if (publicBucket) {
          stats.publicBuckets += 1;
          const loc = lineInfo(file.text, statement.offset);
          const id = `auth-storage-public-bucket-${shortHash(`${file.path}:${bucketName || loc.line}`)}`;
          if (seen.has(id)) continue;
          seen.add(id);
          findings.push(
            findingBase({
              id,
              category: 'auth',
              severity: 'medium',
              title: `Storage bucket${bucketName ? ` “${bucketName}”` : ''} is created as public`,
              what: `\`${file.path}:${loc.line}\` creates or updates a Supabase Storage bucket with \`public = true\`.`,
              why: 'Public buckets skip Supabase’s download access checks. Anyone who knows or guesses a file path can download it, and public buckets are easy to leave containing private uploads by mistake.',
              fix: 'Keep buckets private by default and serve files through signed URLs. Only make a bucket public if every file in it is intended for the whole internet, and write a policy restricting uploads.',
              fixCode: `-- Keep uploads private; create signed URLs on the server instead\nINSERT INTO storage.buckets (id, name, public)\nVALUES ('uploads', 'uploads', false);`,
              fixLanguage: 'sql',
              evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 240) },
              confidence: 'medium',
              blastRadius: 'Any file whose path becomes known can be downloaded without a login, which can expose private uploads and customer documents.',
              playbook: [
                `Confirm every file that will live in${bucketName ? ` the “${bucketName}” bucket` : ' this bucket'} is safe to publish.`,
                'Set public = false and serve private files through short-lived signed URLs.',
                'List the bucket without a login and confirm downloads are denied.',
              ],
            }),
          );
        }
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Routes that trust sensitive request fields instead of session context
// ---------------------------------------------------------------------------

const SENSITIVE_FIELDS = new Set([
  'role', 'roles', 'isadmin', 'is_admin', 'admin', 'plan', 'subscription', 'tier', 'permissions',
  'credits', 'credit', 'balance', 'price', 'unitprice', 'unit_price', 'amount', 'total', 'subtotal',
  'discount', 'ownerid', 'owner_id', 'userid', 'user_id', 'accountid', 'account_id', 'tenantid', 'tenant_id',
  'orgid', 'org_id', 'organizationid', 'organization_id', 'paid', 'ispaid', 'is_paid', 'stripe_customer_id',
]);

const SENSITIVE_NAME_PATTERN = [...SENSITIVE_FIELDS].map((name) => name.replace('_', '[_]?')).join('|');

function isServerCodeFile(file) {
  const path = normalizePath(file.path);
  if (file.kind !== 'code') return false;
  if (/\.[cm]?[jt]sx?$/i.test(path)) {
    if (/^\s*['"]use client['"]/i.test(file.text)) return false;
    return /(?:^|\/)(?:api|routes?|controllers?|actions?|server|handlers?|middleware|graphql|trpc)(?:\/|\.)/i.test(path)
      || /\b(?:export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)|app\.(?:post|put|patch|delete)\s*\(|router\.(?:post|put|patch|delete)\s*\()/.test(file.text);
  }
  if (/\.py$/i.test(path)) {
    return /(?:^|\/)(?:api|routes?|views?|server|handlers?)(?:\/|\.)/i.test(path) || /@(?:app|router|bp)\.(?:post|put|patch|delete)/.test(file.text);
  }
  return false;
}

function scanTrustedBodyFields(files, findings, stats) {
  for (const file of files) {
    if (!file || file.isTest || !isServerCodeFile(file)) continue;
    stats.routeFilesChecked += 1;
    const isJs = /\.[cm]?[jt]sx?$/i.test(normalizePath(file.path));
    // Ignore example snippets inside strings/templates and prose comments; offsets stay aligned.
    const text = isJs ? jsCodeOnly(file.text, classifyJs(file.text)) : file.text;

    const wholeObject = /(?:data|body|values|payload)\s*:\s*(?:req|request)\.body\b|\.(?:update|insert|upsert|create|createMany|updateMany)\s*\(\s*(?:req|request)\.body\b|\.\.\.(?:req|request)\.body\b|Object\.assign\s*\([^,)]+,\s*(?:req|request)\.body\b|\.(?:update|insert|create)\s*\([^)]*(?:request\.json\s*\(\)|request\.form|request\.get_json\s*\(\))/;
    const wholeMatch = wholeObject.exec(text);
    if (wholeMatch) {
      stats.trustedFields += 1;
      const loc = lineInfo(file.text, wholeMatch.index);
      findings.push(
        findingBase({
          id: `auth-body-trust-${shortHash(`${file.path}:spread:${wholeMatch.index}`)}`,
          category: 'auth',
          severity: 'high',
          title: 'A route saves the whole request body, including protected fields',
          what: `\`${file.path}:${loc.line}\` passes the client-supplied request body straight into a database write. Any field the caller adds — like \`role\`, \`credits\`, \`price\`, or \`userId\` — is saved too.`,
          why: 'The request body comes from the visitor and can contain any field they want, not just the ones your UI shows. Mass assignment lets a normal user make themselves an admin, give themselves credits, change a price, or move a record to another account.',
          fix: 'Pick the allowed fields explicitly from the body and take ownership, price, role, and balance values from the server session or database instead. Never pass `req.body` or spread it into an insert or update.',
          fixCode: `const session = await requireUser();\nconst body = await req.json();\n\n// Allowlist only what the user is allowed to edit\nconst data = {\n  title: String(body.title ?? "").trim(),\n  updatedAt: new Date(),\n};\n\nawait prisma.note.update({\n  where: { id, userId: session.user.id }, // ownership from session\n  data,\n});`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 240) },
          confidence: 'high',
          blastRadius: 'Any signed-in user (or a stranger if the route has no login) can set fields they were never meant to control, such as their own role, credits, price, or another user’s record ownership.',
          playbook: [
            'List the fields the client is actually allowed to change in this handler.',
            'Build the database payload from that allowlist and take role, price, credits, and owner ids from the session or existing row.',
            'Send a request with an extra `role` or `credits` field and confirm it is ignored.',
          ],
        }),
      );
      continue;
    }

    const destructure = (/\b(?:const|let|var)\s*\{([^}]{1,400})\}\s*=\s*(?:await\s+)?(?:req|request)\.(?:body\b|json\s*\(\s*\)|json\b)/g);
    let match;
    while ((match = destructure.exec(text)) !== null) {
      const names = match[1]
        .split(',')
        .map((part) => part.trim().split(/[:=]/)[0].trim())
        .filter(Boolean);
      const sensitive = names.filter((name) => SENSITIVE_FIELDS.has(name.toLowerCase()));
      if (sensitive.length === 0) continue;
      stats.trustedFields += 1;
      const loc = lineInfo(file.text, match.index);
      findings.push(
        findingBase({
          id: `auth-body-trust-${shortHash(`${file.path}:destructure:${match.index}`)}`,
          category: 'auth',
          severity: 'high',
          title: `A route trusts client-supplied ${sensitive.map((name) => `\`${name}\``).join(', ')}`,
          what: `\`${file.path}:${loc.line}\` reads ${sensitive.map((name) => `\`${name}\``).join(', ')} directly from the request body. Those values came from the browser, so the caller can set them to anything.`,
          why: 'Fields like role, price, credits, and owner ids decide what a user is allowed to see or do. If the handler takes them from the body instead of the session or database, anyone can promote themselves, pay a lower price, mint credits, or attach data to someone else’s account.',
          fix: 'Take identity and permissions from the verified session, and load prices, credits, and existing ownership from the database. If the client sends one of these fields, ignore it or reject the request.',
          fixCode: `const session = await requireUser();\nconst { title } = await req.json(); // only editable fields\n\n// Role and owner come from the session, not the body\nawait prisma.note.update({\n  where: { id: noteId, userId: session.user.id },\n  data: { title },\n});\n\n// Price comes from the database product row, never from req.body.price.`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 240) },
          confidence: 'medium',
          blastRadius: 'A caller can choose their own role, price, credits, or ownership target, which can unlock paid features, admin access, or other users’ data.',
          playbook: [
            `Find every use of ${sensitive.join(', ')} in this handler and check where its value should really come from.`,
            'Replace request-body values with session identity and database lookups; drop protected fields from the accepted payload.',
            'Send a request with a forged value and confirm the saved row still has the server-chosen value.',
          ],
        }),
      );
      break;
    }

    const direct = new RegExp(`(?:req|request)\\.body\\.(${SENSITIVE_NAME_PATTERN})\\b`, 'i').exec(text);
    if (direct && findings.every((finding) => finding.evidence?.file !== file.path)) {
      stats.trustedFields += 1;
      const loc = lineInfo(file.text, direct.index);
      findings.push(
        findingBase({
          id: `auth-body-trust-${shortHash(`${file.path}:direct:${direct.index}`)}`,
          category: 'auth',
          severity: 'high',
          title: `A route uses client-supplied \`${direct[1]}\` from the request body`,
          what: `\`${file.path}:${loc.line}\` reads \`${direct[1]}\` from the request body and uses it in server logic.`,
          why: 'The browser controls every field in the request body. When a handler uses a role, price, credit, or owner field from there, a caller can simply change it to escalate access, pay less, or touch another account’s data.',
          fix: `Stop reading \`${direct[1]}\` from the request. Take it from the verified session or look it up in the database by id, then ignore any client-sent copy.`,
          fixCode: `// Do not do this:\n// const ${direct[1]} = req.body.${direct[1]};\n\n// Derive it on the server instead:\nconst session = await requireUser();\nconst trustedValue = await loadFromDatabase(session.user.id);`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 240) },
          confidence: 'medium',
          blastRadius: 'Any caller can change the value in the request and make the server act on their chosen role, price, credits, or ownership target.',
          playbook: [
            `Trace where \`${direct[1]}\` is used and confirm it controls access, money, or ownership.`,
            'Take the value from the session or database instead of the request body.',
            'Retry the request with a forged value and confirm the server ignores it.',
          ],
        }),
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Webhook idempotency (replay protection)
// ---------------------------------------------------------------------------

const SIGNATURE_PATTERN = /\b(?:constructEvent(?:Async)?|verifySignature|verifyWebhook|verifyWebhooks?|webhooks?\.verify|Webhook\.verify|verifyRequest|verifyHmac|verifyGithub|verifySlack|verifyKey|timingSafeEqual|createHmac|checkSignature|validateSignature|verifySvix|verifyPaddle|verifyLemon|verifyClerk)\b|new\s+Webhook\s*\(|from\s+['"]svix['"]/;
const IDEMPOTENCY_PATTERN = /\b(?:idempotenc\w*|processed_?events?|webhook_?events?|stripe_?events?|handled_?events?|seen_?events?|event_?ids?|stripe_?event_?id|alreadyProcessed|already_processed|dedup\w*|onConflict|skipDuplicates)\b|\.upsert\s*\(|ON\s+CONFLICT|INSERT\s+IGNORE|(?:findUnique|findFirst)\s*\([^)]*(?:event_?id|eventId|stripe_?event_?id|webhook_?event)|where\s*:\s*\{\s*(?:event_?id|eventId|stripe_?event_?id)\s*:/i;

function isWebhookFile(filePath, text) {
  const path = normalizePath(filePath);
  if (/(^|\/)(?:webhooks?|hooks)(\/|\.|-|$)|webhook[-_.]?(?:stripe|github|clerk|svix|paddle|lemonsqueezy|shopify|twilio)/i.test(path)) {
    return true;
  }
  if (!/\.(?:[cm]?[jt]sx?|py)$/i.test(path)) return false;
  const isPython = /\.py$/i.test(path);
  const code = isPython
    ? text.replace(/#[^\n]*/g, (comment) => ' '.repeat(comment.length))
    : jsCodeOnly(text, classifyJs(text));
  if (!SIGNATURE_PATTERN.test(code)) return false;
  // Require an actual POST handler or route, not just the word POST in prose or a snippet.
  if (isPython) {
    return /@(?:app|router|bp)\.(?:post|route)\b/.test(code) || /\bdef\s+\w+\s*\(/.test(code);
  }
  return /\bexport\s+(?:async\s+)?function\s+(?:POST|post)\b|\bexport\s+const\s+POST\b|\.(?:post|all)\s*\(/.test(code)
    || /(?:^|\/)pages\/api\//i.test(path);
}

function scanWebhookIdempotency(files, findings, stats) {
  for (const file of files) {
    if (!file || file.isTest || file.kind !== 'code') continue;
    if (!/\.(?:[cm]?[jt]sx?|py)$/i.test(file.path)) continue;
    if (!isWebhookFile(file.path, file.text)) continue;
    const code = /\.py$/i.test(file.path)
      ? file.text.replace(/#[^\n]*/g, (comment) => ' '.repeat(comment.length))
      : stripJsComments(file.text);
    if (!SIGNATURE_PATTERN.test(code)) continue;
    stats.signedWebhooksChecked += 1;
    if (IDEMPOTENCY_PATTERN.test(code)) continue;
    stats.missingIdempotency += 1;
    const loc = lineInfo(file.text, 0);
    findings.push(
      findingBase({
        id: `forms-webhook-idempotency-${shortHash(file.path)}`,
        category: 'forms',
        severity: 'medium',
        title: 'Your webhook verifies signatures but does not guard against duplicate deliveries',
        what: `\`${file.path}\` checks the provider signature, but we found no check that this event was already processed — no stored event id, unique constraint, or upsert.`,
        why: 'Stripe and most webhook providers deliver at least once: retries, timeouts, and dashboard resends replay the same event. If the handler runs twice, a customer can get two sets of credits, two emails, or a duplicate subscription change.',
        fix: 'Record each event id in a table with a unique constraint before doing the work, and return early when inserting the id conflicts. Alternatively use an idempotent upsert keyed by the event id.',
        fixCode: `// Record the event id first; a unique constraint makes replays harmless\ntry {\n  await prisma.webhookEvent.create({ data: { id: event.id, type: event.type } });\n} catch (error) {\n  if (error.code === "P2002") return Response.json({ received: true, duplicate: true });\n  throw error;\n}\n\n// ...now apply the event exactly once`,
        fixLanguage: 'ts',
        evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 200) || 'Webhook handler has signature verification but no duplicate-event check' },
        confidence: 'medium',
        blastRadius: 'Retried or replayed provider events run the handler again, so customers can receive duplicate credits, emails, orders, or access changes for the same event.',
        playbook: [
          'Identify the provider’s unique event id on the verified payload.',
          'Store it under a unique constraint before applying side effects, or make the update an idempotent upsert.',
          'Resend the same event from the provider dashboard and confirm only one side effect happens.',
        ],
      }),
    );
  }
}

// ---------------------------------------------------------------------------
// Webhook event-id unique constraints
// ---------------------------------------------------------------------------

const EVENT_ID_HINT = /\b(?:stripe_?event_?id|webhook_?event_?id|provider_?event_?id|external_?event_?id|event_?id|eventId|webhookEventId|stripeEventId|providerEventId|externalEventId)\b/i;
const PRISMA_EVENT_FIELD = /^(?:event_?id|stripe_?event_?id|webhook_?event_?id|provider_?event_?id|external_?event_?id)$/i;
const SQL_EVENT_COLUMN = String.raw`\b(?:stripe_?event_?id|webhook_?event_?id|provider_?event_?id|external_?event_?id|event_?id)\b`;

function schemaFilesFor(files) {
  return files.filter((file) => {
    const path = normalizePath(file.path);
    if (/schema\.prisma$/i.test(path)) return true;
    if (/\.sql$/i.test(path)) return true;
    return /\.(?:[cm]?[jt]sx?)$/i.test(path) && /(?:^|\/)(?:db|database|schema|drizzle|models?)(?:\/|\.)/i.test(path);
  });
}

function prismaModelCoversEvent(model, body) {
  if (!/(?:webhook|event|processed|stripe_?event)/i.test(model) && !EVENT_ID_HINT.test(body)) return false;
  const lines = body.split(/\r?\n/);
  let hasSpecificEventField = false;
  for (const line of lines) {
    if (/^\s*@@/.test(line)) continue;
    const field = line.match(/^\s*([A-Za-z_]\w*)\s+[^\s@]/);
    if (!field) continue;
    if (!PRISMA_EVENT_FIELD.test(field[1])) continue;
    hasSpecificEventField = true;
    if (/(?:@unique\b|@id\b)/.test(line)) return true;
  }
  for (const line of lines) {
    if (/^\s*@@(?:unique|id)\s*\(/.test(line) && EVENT_ID_HINT.test(line)) return true;
  }
  // A model with no dedicated event-id column can only store the provider event id
  // in its primary key; any other shape must mark the event-id field itself.
  return !hasSpecificEventField && lines.some((line) => /^\s*id\s+\S+[^\n]*@id\b/.test(line));
}

function sqlStatementCoversEventUnique(statement) {
  const sql = statement.text ?? '';
  if (!new RegExp(SQL_EVENT_COLUMN, 'i').test(sql)) return false;
  // Column-level: event_id text UNIQUE / PRIMARY KEY
  if (new RegExp(`${SQL_EVENT_COLUMN}[^,;)]{0,80}\\b(?:UNIQUE|PRIMARY\\s+KEY)\\b`, 'i').test(sql)) return true;
  // Table or constraint-level: UNIQUE (event_id), PRIMARY KEY (event_id)
  if (new RegExp(`\\b(?:UNIQUE|PRIMARY\\s+KEY)\\b\\s*\\([^)]*${SQL_EVENT_COLUMN}`, 'i').test(sql)) return true;
  // CREATE UNIQUE INDEX ... ON webhook_events (event_id)
  if (/CREATE\s+UNIQUE\s+INDEX\b/i.test(sql) && new RegExp(`\\([^)]*${SQL_EVENT_COLUMN}`, 'i').test(sql)) return true;
  return false;
}

function schemaCoversEventUnique(files) {
  for (const file of files) {
    const path = normalizePath(file.path);
    const text = file.text ?? '';
    if (/schema\.prisma$/i.test(path)) {
      for (const match of text.matchAll(/\bmodel\s+(\w+)\s*\{([\s\S]*?)\r?\n\}/g)) {
        if (prismaModelCoversEvent(match[1], match[2])) return true;
      }
      continue;
    }
    if (/\.sql$/i.test(path)) {
      for (const statement of splitSqlStatements(text)) {
        if (sqlStatementCoversEventUnique(statement)) return true;
      }
      continue;
    }
    // Drizzle / other schema builders.
    const field = '(?:eventId|event_id|stripeEventId|stripe_event_id|webhookEventId|webhook_event_id|providerEventId|provider_event_id|externalEventId|external_event_id)';
    if (new RegExp(`${field}[^\\n;]{0,140}\\.(?:unique|primaryKey)\\s*\\(\\s*\\)`, 'i').test(text)) return true;
    if (/\b(?:uniqueIndex|unique)\s*\([^)]*\)[\s\S]{0,200}\.on\s*\([^)]*(?:eventId|event_id|stripeEventId|stripe_event_id|webhookEventId|webhook_event_id|providerEventId|provider_event_id|externalEventId|external_event_id)/i.test(text)) return true;
    if (/\bprimaryKey\s*\(\s*\{[^}]*columns\s*:\s*\[[^\]]*(?:eventId|event_id|stripeEventId|stripe_event_id|webhookEventId|webhook_event_id|providerEventId|provider_event_id|externalEventId|external_event_id)/i.test(text)) return true;
  }
  return false;
}

function scanWebhookUniqueConstraints(files, findings, stats) {
  const schemas = schemaFilesFor(files);
  if (schemas.length === 0) return;
  stats.webhookSchemasChecked = schemas.length;
  const covered = schemaCoversEventUnique(schemas);
  for (const file of files) {
    if (!file || file.isTest || file.kind !== 'code') continue;
    if (!/\.(?:[cm]?[jt]sx?|py)$/i.test(file.path)) continue;
    if (!isWebhookFile(file.path, file.text)) continue;
    const code = /\.py$/i.test(file.path)
      ? file.text.replace(/#[^\n]*/g, (comment) => ' '.repeat(comment.length))
      : stripJsComments(file.text);
    if (!SIGNATURE_PATTERN.test(code)) continue;
    if (!IDEMPOTENCY_PATTERN.test(code)) continue;
    stats.webhooksWithDedupeChecked = (stats.webhooksWithDedupeChecked ?? 0) + 1;
    if (covered) continue;
    const id = `forms-webhook-event-unique-${shortHash(file.path)}`;
    if (findings.some((finding) => finding.id === id)) continue;
    stats.missingEventUnique += 1;
    const firstLine = file.text.split(/\r?\n/).find((line) => line.trim())?.trim() ?? '';
    findings.push(
      findingBase({
        id,
        category: 'forms',
        severity: 'medium',
        title: 'Your webhook dedupe has no unique constraint on the event id',
        what: `\`${file.path}\` tries to ignore duplicate webhook events, but none of your schema files define a unique constraint or unique index on an event id column (Prisma \`@unique\` / \`@@unique\`, SQL \`UNIQUE\`, or Drizzle \`.unique()\`).`,
        why: 'A lookup-then-insert check races: two retries arriving at the same moment both see “not processed yet” and both run the handler. Without a database unique constraint (or an atomic upsert keyed by the event id), duplicate credits, emails, or plan changes can still happen.',
        fix: 'Add a unique constraint on the event id column in your schema and catch the duplicate-key error before doing any work. With Prisma, check for `P2002`; with SQL, use `INSERT … ON CONFLICT DO NOTHING` and inspect the row count.',
        fixCode: `// prisma/schema.prisma\nmodel WebhookEvent {\n  id        String   @id // provider event id\n  type      String\n  createdAt DateTime @default(now())\n\n  @@unique([id])\n}\n\n// Handler: insert the event id first; a conflict means it already ran\ntry {\n  await prisma.webhookEvent.create({ data: { id: event.id, type: event.type } });\n} catch (error) {\n  if (error.code === "P2002") return Response.json({ received: true, duplicate: true });\n  throw error;\n}`,
        fixLanguage: 'ts',
        evidence: { file: file.path, line: 1, snippet: firstLine.slice(0, 200) || 'Webhook handler dedupes events without a schema unique constraint' },
        confidence: 'medium',
        blastRadius: 'Two simultaneous retries of the same provider event can both pass the duplicate check and apply the side effect twice — double credits, emails, orders, or access changes.',
        playbook: [
          `Find the table or model where ${file.path} records processed event ids.`,
          'Add a unique constraint on the provider event id column and make the handler insert/look up atomically, returning early on a duplicate-key error.',
          'Add it in a migration and retry the same event twice concurrently; confirm one request is treated as a duplicate.',
        ],
      }),
    );
  }
}

/**
 * Repo checks for data access rules: permissive RLS and storage policies,
 * request-body trust (mass assignment), and webhook idempotency.
 */
export function scanAccessControls(files) {
  const usable = files.filter((file) => !file.isTest);
  const findings = [];
  const stats = {
    policiesChecked: 0,
    permissivePolicies: 0,
    storagePoliciesFlagged: 0,
    publicBuckets: 0,
    routeFilesChecked: 0,
    trustedFields: 0,
    signedWebhooksChecked: 0,
    missingIdempotency: 0,
    webhookSchemasChecked: 0,
    webhooksWithDedupeChecked: 0,
    missingEventUnique: 0,
  };

  const sqlFiles = usable.filter((file) => file.kind === 'sql' || /\.sql$/i.test(file.path));
  if (sqlFiles.length > 0) scanSqlPolicies(sqlFiles, findings, stats);
  scanTrustedBodyFields(usable, findings, stats);
  scanWebhookIdempotency(usable, findings, stats);
  scanWebhookUniqueConstraints(usable, findings, stats);

  return { findings, stats };
}
