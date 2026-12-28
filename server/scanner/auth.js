import {
  analyzeSqlFiles,
  findTablesWithoutRls,
  isSupabaseRepo,
} from './database.js';
import {
  extractExpressRoutes,
  extractNextAppRouteHandlers,
  extractNextPagesApiHandler,
  extractPythonRoutes,
} from './code-utils.js';
import { JS_CODE, classifyJs, findingBase, findMatching, hashValue, isEnvReferenceAt, lineInfo, maskSecret, normalizePath, snippetAround, stripJsComments } from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

// Positive signals that a handler actually checks who is calling. These are heuristic:
// the report labels static auth checks as such, and middleware is taken into account.
const AUTH_GUARD_PATTERNS = [
  /\b(?:getServerSession|getSession|getToken|getAuth|getAuthUser|getCurrentUser|getLoggedInUser|getAuthedUser|getUserFromRequest|requireUser|requireSession|requireAuth|requireAdmin|requireApiKey|withAuth|withApiKey|withAdmin|authenticate|ensureAuth|ensureUser|checkAuth|isAuthenticated|verifyAuth|verifyToken|verifyIdToken|verifyJwt|verifyBearer|verifySession|validateSession|validateToken|currentUser|getKindeServerSession|getServerAuthSession|cron_secret|CRON_SECRET|sessionUser|current_user|get_current_user|get_jwt_identity|login_required|jwt_required|HTTPBearer|oauth2_scheme|verify_token|require_auth|Depends\s*\()\b/i,
  /\bauth\s*\(/,
  /\b(?:req|request|ctx)\.user\b/,
  /\b(?:req|request)\.session\b/,
  /supabase\s*\.\s*auth\s*\.\s*get(?:User|Session)\s*\(/i,
  /headers(?:\(\))?\s*\.\s*get\s*\(\s*['"`]authorization['"`]\s*\)/i,
  /\b(?:req|request)\.headers\.authorization\b/,
  /\b(?:getUser|getSession)\s*\(/,
];

const DB_OP_PATTERNS = [
  /\b(?:prisma|db|database|sql|knex|drizzle|sequelize|mongoose|supabase|firebase|firestore|pool|client|conn|connection|tx|trx)\b[\s\S]{0,80}?\.\s*(?:findMany|findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|findOne|findById|findAll|find|find_many|find_one|find_all|find_or_none|find_or_create|fetch_all|fetch_one|fetchmany|fetchone|fetchrow|fetchval|fetch|get_or_none|get_or_create|create|createMany|update|updateMany|upsert|delete|deleteMany|aggregate|groupBy|count|query|execute|executemany|raw|select|insert|from|returning|get|set|add|remove|collection|doc|all|first|one|one_or_none|scalars|scalar|values|values_list|filter)\b/,
  /\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[\s\S]{0,160}\b(?:FROM|INTO|SET)\b/,
  /\b(?:getDocs|getDoc|setDoc|addDoc|getFirestore|getDatabase)\s*\(/,
  /\b[A-Z][A-Za-z0-9_]+\.(?:find|findOne|findById|findAll|findUnique|create|update|destroy|deleteOne|deleteMany|updateMany|aggregate|count)\s*\(/,
  /\.query\.(?:filter|filter_by|get|all|first|one|one_or_none|count|delete|update|order_by|join)\b/,
  /\bawait\s+fetch\s*\(/,
];

const PUBLIC_ROUTE = /(^|\/)(?:auth|login|logout|signin|sign-in|signup|sign-up|register|callback|oauth|webhooks?|hooks|health|healthz|ping|status|public|share|preview|revalidate|sitemap|robots|rss|feed|search|unsubscribe|contact|newsletter|subscribe|waitlist|feedback|support)(\/|$)/i;
const PRIVATE_ROUTE = /(^|\/)(?:admin|admins|users?|accounts?|billing|orders?|payments?|customers?|invoices?|subscriptions?|settings|profile|me|private|internal|members?|workspaces?|teams?|projects?|secrets?|api-keys?|apikeys|tokens?|reports?|analytics|dashboard)(\/|$)/i;
const USER_DATA_ROUTE = /(^|\/)(?:notes?|todos?|tasks?|bookmarks?|messages?|favorites?|files?|documents?|contacts?|leads?|bookings?|reservations?|transactions?|credits?|entries|expenses?|habits?|workouts?|cart|checkout|posts?|comments?|chats?|conversations?|feeds?|threads?|uploads?|images?|assistant|generate|completions?)(\/|$)/i;

const SENSITIVE_SERVICE_PATTERNS = [
  /\b(?:stripe|openai|anthropic|replicate|cohere|groq|mistral|resend|sendgrid|mailgun|postmark|twilio|algolia|pinecone|elevenlabs)\s*\.\s*[\w$.]*\b(?:create|send|charge|refund|payment|checkout|session|subscription|complete|chat|message|messages|embed|generate|speech|upsert|index|delete|update|retrieve|list)/i,
  /\b(?:generateText|streamText|generateObject|streamObject|embed|embedMany|chatCompletion|createCompletion|createChatCompletion|invokeModel|sendEmail|sendMail)\s*\(/,
  /\bnew\s+(?:OpenAI|Anthropic|Stripe|Resend|SendGrid)\s*\(/,
  /\b(?:checkout\.sessions\.create|paymentIntents\.create|subscriptions\.create|billingPortal\.sessions\.create)\b/,
];

const STATE_CHANGING_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE', 'ALL', 'ANY'];

function hasSensitiveServiceOp(code) {
  return SENSITIVE_SERVICE_PATTERNS.some((pattern) => pattern.test(code));
}

function maskCodeForFile(filePath, code) {
  if (/\.py$/i.test(filePath)) return code.replace(/#[^\n]*/g, (comment) => ' '.repeat(comment.length));
  if (/\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(filePath)) return stripJsComments(code);
  return code;
}

function hasAuthGuard(code) {
  return AUTH_GUARD_PATTERNS.some((pattern) => pattern.test(code));
}

function hasDbOp(code) {
  return DB_OP_PATTERNS.some((pattern) => pattern.test(code));
}

function shouldCheckRoute(routePath, method) {
  if (!routePath || PUBLIC_ROUTE.test(routePath)) return false;
  if (PRIVATE_ROUTE.test(routePath)) return true;
  // Personal-data CRUD routes: a list endpoint that returns every user's notes, todos, or
  // leads without checking the caller is worth a look even on GET. Findings are labelled
  // medium confidence so a deliberately public feed is easy to dismiss.
  if (USER_DATA_ROUTE.test(routePath)) return true;
  // State-changing handlers and payment/AI routes are worth checking anywhere they are
  // not explicitly public. The handler must also touch data or a paid service to flag.
  if (STATE_CHANGING_METHODS.includes(method)) return true;
  return /\b(?:ai|chat|generate|completion|payment|payments|checkout|stripe|billing|order|orders|subscription|subscriptions|credits|upload|uploads)\b/i.test(routePath);
}

function nextAppRoutePath(filePath) {
  const match = normalizePath(filePath).match(/(?:^|\/)(?:src\/)?app\/(.+)\/route\.[cm]?[jt]sx?$/i);
  return match ? `/${match[1].replace(/\/+/g, '/')}` : null;
}

function nextPagesRoutePath(filePath) {
  const match = normalizePath(filePath).match(/(?:^|\/)(?:src\/)?pages\/(.+)\.(?:[cm]?[jt]sx?)$/i);
  if (!match) return null;
  let route = `/${match[1].replace(/\/index$/i, '')}`;
  route = route.replace(/\/+/g, '/');
  return route === '/index' ? '/' : route;
}

function isNextAppRoutePath(filePath) {
  return /(?:^|\/)(?:src\/)?app\/.+\/route\.[cm]?[jt]sx?$/i.test(normalizePath(filePath));
}

function isNextPagesApiPath(filePath) {
  return /(?:^|\/)(?:src\/)?pages\/api\/.+\.[cm]?[jt]sx?$/i.test(normalizePath(filePath));
}

function displaysRoute(routePath) {
  return String(routePath).replace(/\[([^\]]+)\]/g, ':$1');
}

function fixCodeFor(framework) {
  if (framework === 'express') {
    return `// Require a signed-in user before the handler runs\napp.get("/api/orders", requireAuth, async (req, res) => {\n  // req.user is set by requireAuth; scope every query to that user\n  const orders = await prisma.order.findMany({ where: { userId: req.user.id } });\n  res.json(orders);\n});`;
  }
  if (framework === 'python') {
    return `from fastapi import Depends, HTTPException\n\n@app.get("/api/orders")\nasync def list_orders(current_user = Depends(get_current_user)):\n    if current_user is None:\n        raise HTTPException(status_code=401, detail="Not signed in")\n    # Scope the query to current_user.id.\n    return await db.orders.find_many(where={"user_id": current_user.id})`;
  }
  return `import { getServerSession } from "next-auth";\nimport { authOptions } from "@/lib/auth";\n\nexport async function GET() {\n  const session = await getServerSession(authOptions);\n  if (!session?.user) {\n    return Response.json({ error: "Unauthorized" }, { status: 401 });\n  }\n\n  // ...your existing database code, scoped to session.user.id\n}`;
}

function makeRouteFinding({ file, method, routePath, start, snippet, framework, confidence = 'medium' }) {
  const loc = lineInfo(file.text, start);
  const shown = displaysRoute(routePath);
  const handlerWord = framework === 'next' ? `${method} handler` : `${method} route`;
  return findingBase({
    id: `auth-route-${shortHash(`${file.path}:${method}:${routePath}:${start}`)}`,
    category: 'auth',
    severity: 'high',
    title: `${method} ${shown} does not check who is asking`,
    what: `The ${handlerWord} in \`${file.path}\` ${framework === 'next' ? 'reads or writes database data' : 'touches data or an upstream service'}, but nothing in the handler checks for a signed-in user, session, or API key.`,
    why: `If this ships as written, anyone who guesses \`${shown}\` can call it directly. They can read or change other people’s data without logging in.`,
    fix: 'Verify the caller’s session at the top of the handler and return 401 before touching the database. Then make sure the signed-in user actually owns the row they are asking for — an auth check alone does not stop one user reading another user’s record.',
    fixCode: fixCodeFor(framework),
    fixLanguage: framework === 'python' ? 'python' : 'ts',
    evidence: { file: file.path, line: loc.line, snippet: (snippet ?? loc.text).trim().slice(0, 240) },
    confidence,
  });
}

// ---------------------------------------------------------------------------
// Middleware / global guards
// ---------------------------------------------------------------------------

function nextMiddlewareGuardsApi(usable) {
  const middleware = usable.find((file) => /(?:^|\/)(?:src\/)?(?:middleware|proxy)\.[cm]?[jt]sx?$/i.test(normalizePath(file.path)));
  if (!middleware) return null;
  const text = middleware.text;
  const usesAuth = /\b(?:getToken|withAuth|clerkMiddleware|getSession|verifyToken|verifyJwt|jwtVerify|requireAuth|verifyRequest|auth\s*\()/i.test(text) ||
    /(?:headers\(\)\.get\(['"]authorization|req\.cookies|request\.cookies)/i.test(text) && /(?:401|403|redirect|unauthorized)/i.test(text);
  if (!usesAuth) return null;
  const matcher = text.match(/matcher\s*:\s*(\[[\s\S]*?\]|['"`][^'"`]+['"`])/);
  if (!matcher) return middleware.path; // no matcher = runs on every route
  const value = matcher[1];
  if (/\(\?!/i.test(value) && /api/i.test(value)) {
    // Negative lookahead excludes API routes, e.g. /((?!api|_next).*)
    const lookaheadExcludesApi = /\(\?![^)]*\bapi\b/i.test(value);
    if (lookaheadExcludesApi) return null;
  }
  if (/['"`]\/api\b|\/api\/|\bapi\/:|\/\(\?:\.\*\)|matcher\s*:\s*\[\s*['"`]\/\(\.\*\)/.test(value)) return middleware.path;
  if (/\(\?![^)]*(?:_next|favicon|static)[^)]*\)/.test(value) && !/\(\?![^)]*\bapi\b/.test(value)) return middleware.path;
  return null;
}

function hasGlobalExpressAuth(usable) {
  const codeFiles = usable.filter((file) => file.kind === 'code' && !isNextAppRoutePath(file.path) && !isNextPagesApiPath(file.path));
  for (const file of codeFiles) {
    const text = file.text;
    if (!/\b(?:app|router|server|fastify)\s*\.\s*use\s*\(/.test(text)) continue;
    const directMiddleware = /\.\s*use\s*\(\s*(?:['"`][^'"`]*['"`]\s*,\s*)?(?:requireAuth|requireUser|requireApiKey|requireAdmin|authenticate|authenticateToken|isAuthenticated|verifyToken|verifyJwt|verifyAuth|authMiddleware|ensureAuth|protect)\b/.test(text);
    const inlineJwt = /\.\s*use\s*\(\s*(?:async\s*)?\(?\s*(?:req|request)[\s\S]{0,160}(?:jwt\.verify|verifyToken|verifyIdToken|getSession|getUser|authorization)[\s\S]{0,160}next\s*\(/.test(text);
    if (directMiddleware || inlineJwt) return file.path;
  }
  return null;
}

function pythonFileHasGlobalAuth(text) {
  if (/(?:APIRouter|FastAPI)\s*\([^)]*dependencies\s*=\s*\[[^\]]*Depends\s*\(/i.test(text)) return true;
  if (/@(?:app|bp|router)\.before_request[\s\S]{0,500}(?:current_user|jwt|token|auth|session)/i.test(text)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Route scanners
// ---------------------------------------------------------------------------

const OWNER_SCOPE_PATTERN = /\b(?:userId|user_id|ownerId|owner_id|tenantId|tenant_id|workspaceId|workspace_id|orgId|org_id|organizationId|organization_id|accountId|account_id|teamId|team_id|memberId|member_id|customerId|customer_id|session\.user\.id|session\.userId|currentUser\.id|currentUser\.userId|req\.user\.id|request\.user\.id|auth\(\)\.userId|auth\.uid\(\)|parentId|parent_id)\b/;

const ID_REQUEST_INPUT = [
  /\b(?:req|request|ctx|context)\.(?:params|query|body)\s*(?:\.\s*(?:id|[A-Za-z_$]*[iI]d)\b|\[\s*['"](?:id|[^'"]*[iI]d)['"]\s*\])/,
  /\bparams\s*\.\s*(?:id|[A-Za-z_$]*[iI]d)\b/,
  /\bsearchParams\s*\.\s*get\s*\(\s*['"](?:id|[^'"]*[iI]d)['"]\s*\)/,
  /\b(?:const|let)\s*\{[^}]{0,160}\b(?:id|[A-Za-z_$]*[iI]d)\b[^}]{0,160}\}\s*=\s*(?:await\s+)?(?:params|props\.params|searchParams|req\.params|request\.params)\b/,
  /\brequest\.args\.get\s*\(\s*['"](?:id|[^'"]*id)['"]/i,
];

const ID_RECORD_LOOKUP = [
  /\.(?:findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|findOne|findById|findByPk|update|updateMany|delete|deleteMany|destroy|upsert)\s*\(\s*\{[\s\S]{0,180}?\bwhere\s*:\s*\{[^}]{0,160}\b(?:id|_id|[A-Za-z_$]*[iI]d)\b/,
  /\.(?:findById|findByPk|findByIdAndUpdate|findByIdAndDelete|findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOne|updateOne|deleteOne)\s*\(\s*(?:req\.params\.\w+|params\.\w+|\w*[iI]d\b)/,
  /\.(?:update|delete|destroy)\s*\(\s*(?:req\.params\.\w+|params\.\w+|\w+\.id\b|\bid\b)\s*[,)]/,
  /\.(?:find|findOne|get|delete|update|remove)\s*\(\s*\{[^}]{0,80}\b(?:id|_id)\s*:\s*(?:req\.params\.\w+|params\.\w+|\w*[iI]d\b)/,
  /\.filter\s*\(\s*(?:[A-Za-z_]\w*\.)?id\s*==\s*(?:request\.args|request\.view_args|req\.params)/,
];

const CRON_ROUTE = /(?:^|\/)(?:cron|crons|jobs?|tasks?|scheduled|schedule|workers?|queues?)(?:\/|$)/i;
const CRON_FILE = /(?:^|\/)(?:cron|crons|jobs?|scheduled|workers?)(?:[/._-]|$)/i;

function cronTargetLabel(routePath, filePath) {
  if (routePath && CRON_ROUTE.test(routePath)) return displaysRoute(routePath);
  if (CRON_FILE.test(normalizePath(filePath))) return displaysRoute(routePath || normalizePath(filePath));
  return null;
}

function hasCronAuth(code) {
  const hasSecret = /\b(?:CRON_SECRET|cron_secret|CRON_KEY|cronKey|CRON_AUTH|CRON_TOKEN|JOB_SECRET|SCHEDULER_SECRET)\b/.test(code)
    || /process\.env\.[A-Z0-9_]*(?:CRON|JOB|SCHEDULE)[A-Z0-9_]*/.test(code);
  const checksCaller = /(?:authorization|bearer|req\.headers|request\.headers|headers\s*\(\)|verifyCron|requireCron|checkCron|cronAuth|timingSafeEqual|safeCompare)/i.test(code);
  return hasSecret && checksCaller;
}

function hasIdLookup(code) {
  return ID_REQUEST_INPUT.some((pattern) => pattern.test(code))
    && ID_RECORD_LOOKUP.some((pattern) => pattern.test(code))
    && !OWNER_SCOPE_PATTERN.test(code);
}

function makeCronFinding({ file, routePath, method, start, snippet, framework }) {
  const loc = lineInfo(file.text, start);
  const shown = displaysRoute(routePath);
  return findingBase({
    id: `auth-cron-${shortHash(`${file.path}:${method}:${routePath}:${start}`)}`,
    category: 'auth',
    severity: 'high',
    title: `Cron endpoint ${shown} does not verify the scheduler secret`,
    what: `\`${file.path}\` exposes ${method} \`${shown}\`, which looks like a scheduled job route, but we found no check of \`CRON_SECRET\` or an \`Authorization: Bearer …\` header before it runs.`,
    why: 'Cron and job endpoints usually run cleanup, billing, email, or sync work with no user session. If anyone can call the URL, they can trigger it as often as they like — sending mail blasts, re-running charges, deleting records, or burning API credits.',
    fix: 'Require the scheduler’s secret on every cron/job route before any work runs. Compare an `Authorization: Bearer <secret>` header (or `CRON_SECRET`) in constant time and return 401 when it is missing or wrong.',
    fixCode: `// app/api/cron/cleanup/route.ts\nexport async function GET(req: Request) {\n  const auth = req.headers.get("authorization");\n  if (auth !== \`Bearer \${process.env.CRON_SECRET}\`) {\n    return new Response("Unauthorized", { status: 401 });\n  }\n  // ...run the job now\n}`,
    fixLanguage: framework === 'python' ? 'python' : 'ts',
    evidence: { file: file.path, line: loc.line, snippet: (snippet ?? loc.text).trim().slice(0, 240) },
    confidence: 'medium',
    blastRadius: 'Anyone who discovers the URL can trigger privileged background jobs at will, causing spam, duplicate billing, data loss, or surprise provider bills.',
    playbook: [
      `Find the ${shown} route in ${file.path} and read what it does without a caller check.`,
      'Require CRON_SECRET (or an Authorization: Bearer secret) before the job runs, and fail closed if the secret is unset.',
      'Call the route from curl with no header and confirm it returns 401.',
    ],
  });
}

function makeIdorFinding({ file, routePath, method, start, snippet, framework }) {
  const loc = lineInfo(file.text, start);
  const shown = displaysRoute(routePath);
  return findingBase({
    id: `auth-idor-${shortHash(`${file.path}:${method}:${routePath}:${start}`)}`,
    category: 'auth',
    severity: 'high',
    title: `${method} ${shown} looks up a record by id without checking who owns it`,
    what: `\`${file.path}\` checks that the caller is signed in, then loads or changes a row using an \`id\` taken from the request — without also filtering by the signed-in user, tenant, or owner.`,
    why: 'An auth check only proves someone is logged in. If the handler uses the id from the URL or body by itself, any signed-in customer can change that id to another customer’s record and read or modify it — classic IDOR / broken object-level authorization.',
    fix: 'Scope the query by the session owner as well as the id: `where: { id, userId: session.user.id }` (or `tenantId` / `organizationId`). Check that the loaded row belongs to the caller before returning or changing it, and return 404 when it does not.',
    fixCode: `const session = await requireUser();\nconst { id } = await params;\n\nconst note = await prisma.note.findFirst({\n  where: { id, userId: session.user.id }, // ownership comes from the session\n});\nif (!note) return Response.json({ error: "Not found" }, { status: 404 });`,
    fixLanguage: framework === 'python' ? 'python' : 'ts',
    evidence: { file: file.path, line: loc.line, snippet: (snippet ?? loc.text).trim().slice(0, 240) },
    confidence: 'medium',
    blastRadius: 'Any signed-in user can read or change other users’ and other tenants’ records by changing the id in the request.',
    playbook: [
      `List every query in ${shown} that uses the request id at ${file.path}:${loc.line}.`,
      'Add the session user, tenant, or owner column to the same where clause, and return 404 for a mismatched row.',
      'Sign in as two test users and request the first user’s id from the second account; confirm it is rejected.',
    ],
  });
}

function evaluateRouteHandler({
  file, routePath, method, code, start, snippet, framework, findings, stats, suppressAuth, middlewareGuard,
}) {
  const clean = maskCodeForFile(file.path, code);
  const guarded = hasAuthGuard(clean);
  const sensitive = hasDbOp(clean) || hasSensitiveServiceOp(clean);

  const cronLabel = cronTargetLabel(routePath, file.path);
  if (cronLabel) {
    stats.cronRoutesChecked += 1;
    if (!hasCronAuth(clean)) {
      stats.cronRoutesFlagged += 1;
      findings.push(makeCronFinding({ file, routePath: cronLabel, method, start, snippet, framework }));
    }
  }

  if (!suppressAuth && shouldCheckRoute(routePath, method) && !guarded && sensitive) {
    stats.routesFlagged += 1;
    findings.push(
      makeRouteFinding({
        file,
        method,
        routePath,
        start,
        snippet,
        framework,
      }),
    );
  }

  // IDOR / ownership checks run even when middleware or a global guard suppressed the
  // missing-auth scan: proving a caller is signed in does not prove they own this row.
  if (guarded || middlewareGuard) {
    stats.idorChecked += 1;
    if (hasIdLookup(clean)) {
      stats.idorFlagged += 1;
      findings.push(makeIdorFinding({ file, routePath, method, start, snippet, framework }));
    }
  }
}

function scanNextAppRoutes(file, findings, stats, options = {}) {
  const routePath = nextAppRoutePath(file.path);
  if (!routePath) return;
  const handlers = extractNextAppRouteHandlers(file.text).filter((handler) =>
    ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(handler.method),
  );
  for (const handler of handlers) {
    stats.routesChecked += 1;
    evaluateRouteHandler({
      file,
      routePath,
      method: handler.method,
      code: handler.code,
      start: handler.start,
      snippet: handler.headerLine,
      framework: 'next',
      findings,
      stats,
      suppressAuth: options.suppressAuth,
      middlewareGuard: options.middlewareGuard,
    });
  }
}

function scanNextPagesRoutes(file, findings, stats, options = {}) {
  const routePath = nextPagesRoutePath(file.path);
  if (!routePath) return;
  const handler = extractNextPagesApiHandler(file.text);
  if (!handler) return;
  stats.routesChecked += 1;
  // Pages API handlers can answer any method. Treat them as state-changing so DB or paid
  // operations are checked even on non-private paths.
  const methodForAuth = 'POST';
  const method = 'ANY';
  const clean = maskCodeForFile(file.path, handler.code);
  const guarded = hasAuthGuard(clean);
  const sensitive = hasDbOp(clean) || hasSensitiveServiceOp(clean);
  const cronLabel = cronTargetLabel(routePath, file.path);
  if (cronLabel) {
    stats.cronRoutesChecked += 1;
    if (!hasCronAuth(clean)) {
      stats.cronRoutesFlagged += 1;
      findings.push(makeCronFinding({ file, routePath: cronLabel, method, start: handler.start, snippet: handler.headerLine, framework: 'next' }));
    }
  }
  if (!options.suppressAuth && shouldCheckRoute(routePath, methodForAuth) && !guarded && sensitive) {
    stats.routesFlagged += 1;
    findings.push(
      makeRouteFinding({
        file,
        method,
        routePath,
        start: handler.start,
        snippet: handler.headerLine,
        framework: 'next',
      }),
    );
  }
  if (guarded || options.middlewareGuard) {
    stats.idorChecked += 1;
    if (hasIdLookup(clean)) {
      stats.idorFlagged += 1;
      findings.push(makeIdorFinding({ file, routePath, method, start: handler.start, snippet: handler.headerLine, framework: 'next' }));
    }
  }
}

function scanExpressRoutes(file, findings, stats, options = {}) {
  const routes = extractExpressRoutes(file.text);
  for (const route of routes) {
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'ALL'].includes(route.method)) continue;
    stats.routesChecked += 1;
    evaluateRouteHandler({
      file,
      routePath: route.path,
      method: route.method,
      code: route.code,
      start: route.start,
      snippet: route.code.split('\n')[0],
      framework: 'express',
      findings,
      stats,
      suppressAuth: options.suppressAuth,
      middlewareGuard: options.middlewareGuard,
    });
  }
}

function scanPythonRoutes(file, findings, stats, options = {}) {
  const routes = extractPythonRoutes(file.text).filter((route) => ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(route.method));
  for (const route of routes) {
    stats.routesChecked += 1;
    evaluateRouteHandler({
      file,
      routePath: route.path,
      method: route.method,
      code: route.code,
      start: route.start,
      snippet: route.code.split('\n')[0].trim(),
      framework: 'python',
      findings,
      stats,
      suppressAuth: options.suppressAuth,
      middlewareGuard: options.middlewareGuard,
    });
  }
}

// ---------------------------------------------------------------------------
// Supabase auth configuration
// ---------------------------------------------------------------------------

const PUBLIC_PREFIX_PATTERN = /^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_|NUXT_PUBLIC_)/;

function scanServiceRoleExposure(files, findings) {
  for (const file of files) {
    if (file.isTest) continue;
    if (!/\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(file.path) && file.kind !== 'env') continue;
    const isJs = /\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(file.path);
    const kinds = isJs ? classifyJs(file.text) : null;
    const publicServiceRole = /\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_|NUXT_PUBLIC_)[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*/g;
    let match;
    while ((match = publicServiceRole.exec(file.text)) !== null) {
      // An .env assignment with the actual secret is handled by the leaked-keys scan.
      const line = lineInfo(file.text, match.index);
      if (file.kind === 'env' && (/^\s*#/.test(line.text) || /=\s*\S+/.test(line.text))) continue;
      if (isJs) {
        // Only an actual env read in code counts, not prose or UI copy mentioning the name.
        if (kinds[match.index] !== JS_CODE || !isEnvReferenceAt(file.text, match.index, kinds)) continue;
      } else if (file.kind === 'env' && !/=\s*$/.test(line.text)) {
        continue;
      }
      const loc = lineInfo(file.text, match.index);
      findings.push(
        findingBase({
          id: `auth-service-role-public-${shortHash(`${file.path}:${match.index}`)}`,
          category: 'auth',
          severity: 'critical',
          title: 'Your Supabase service-role key is marked as public',
          what: `\`${file.path}:${loc.line}\` references \`${match[0]}\`. Any env var with a public prefix is baked into the JavaScript sent to every visitor.`,
          why: 'The Supabase service-role key ignores Row Level Security. If it reaches the browser, anyone can read, change, or delete every row in your database — even if your policies are perfect.',
          fix: 'Remove the public prefix. Rename it to `SUPABASE_SERVICE_ROLE_KEY`, keep it server-only, and never import the admin client into a Client Component or public file.',
          fixCode: `# .env.local — server only, no NEXT_PUBLIC_ prefix\nSUPABASE_SERVICE_ROLE_KEY=your_service_role_key\n\n// lib/supabase-admin.ts — import this only from server code\nimport { createClient } from "@supabase/supabase-js";\nexport const supabaseAdmin = createClient(\n  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n  process.env.SUPABASE_SERVICE_ROLE_KEY!,\n);`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
          confidence: 'high',
        }),
      );
    }

    if (!/\.(?:[cm]?[jt]sx?)$/i.test(file.path)) continue;
    const isClientModule = /^\s*['"]use client['"]/.test(file.text) || /(^|\/)(?:public|static)\//i.test(normalizePath(file.path));
    if (!isClientModule) continue;
    const clientServiceRole = /\b(?:process\.env\.)?([A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*)\b/g;
    let m;
    let count = 0;
    while ((m = clientServiceRole.exec(file.text)) !== null && count < 2) {
      if (PUBLIC_PREFIX_PATTERN.test(m[1]) === false && !/SUPABASE_SERVICE_ROLE|SERVICE_ROLE_KEY/.test(m[1])) continue;
      const between = file.text.slice(Math.max(0, m.index - 300), m.index + 300);
      if (!/(?:createClient|createServerClient|supabase)/i.test(between)) continue;
      const loc = lineInfo(file.text, m.index);
      findings.push(
        findingBase({
          id: `auth-service-role-client-${shortHash(`${file.path}:${m.index}`)}`,
          category: 'auth',
          severity: 'critical',
          title: 'Your client-side code uses the Supabase service-role key',
          what: `\`${file.path}:${loc.line}\` creates a Supabase client next to \`${m[1]}\` inside client-side code. Client components run in the browser, so that key is either bundled for everyone or the admin client will not work there at all.`,
          why: 'The service-role key bypasses Row Level Security. If it reaches the browser, anyone can read, change, or delete every row in your database.',
          fix: 'Move the service-role client into a server-only file (no `"use client"` at the top) and use it only from route handlers or server actions. Client components should use the normal anon key and rely on RLS policies.',
          fixCode: `// app/api/admin/route.ts — server only, never a Client Component\nimport { createClient } from "@supabase/supabase-js";\n\nconst admin = createClient(\n  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n  process.env.SUPABASE_SERVICE_ROLE_KEY!, // no NEXT_PUBLIC_ prefix\n);`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
          confidence: 'high',
        }),
      );
      count += 1;
    }
  }
}

function scanSupabaseRls(files, findings, stats) {
  if (!isSupabaseRepo(files)) return;
  stats.supabase = true;
  const sqlFiles = files.filter((file) => !file.isTest && (file.kind === 'sql' || /\.sql$/i.test(file.path)));
  if (sqlFiles.length === 0) return;
  const sql = analyzeSqlFiles(sqlFiles);
  const missing = findTablesWithoutRls(sql);
  stats.rlsTablesChecked = [...sql.tables.values()].filter((table) => table.schema === 'public').length;
  for (const table of missing.slice(0, 10)) {
    const loc = lineInfo(
      files.find((file) => file.path === table.file)?.text ?? '',
      Math.max(0, (files.find((file) => file.path === table.file)?.text ?? '').split('\n').slice(0, table.line - 1).join('\n').length),
    );
    findings.push(
      findingBase({
        id: `auth-rls-${shortHash(table.name)}`,
        category: 'auth',
        severity: 'high',
        title: `Public table “${table.name}” has no Row Level Security in your migrations`,
        what: `Your SQL creates \`public.${table.name}\`, but none of the migrations enable or force Row Level Security on it. Your repo uses Supabase, where public tables are reachable through the API with an anon key unless RLS is on.`,
        why: 'Supabase ships a public anon key to every visitor. If RLS was not switched on by hand in the dashboard, anyone can read, insert, update, or delete rows in this table through the Supabase API.',
        fix: `Enable RLS on \`public.${table.name}\` in a migration, then add a policy for every operation your app needs. If the table is meant to be public, add an explicit read policy so writes stay locked down.`,
        fixCode: `ALTER TABLE public."${table.name}" ENABLE ROW LEVEL SECURITY;\n\n-- Example: each signed-in user can only touch their own rows\nCREATE POLICY "Users manage their own ${table.name}"\n  ON public."${table.name}"\n  FOR ALL\n  USING (auth.uid() = user_id)\n  WITH CHECK (auth.uid() = user_id);`,
        fixLanguage: 'sql',
        evidence: { file: table.file, line: table.line, snippet: loc.text.trim().slice(0, 220) || `CREATE TABLE public.${table.name} (...)` },
        confidence: 'medium',
      }),
    );
  }
}

// ---------------------------------------------------------------------------
// Server Actions, RSC loaders, and secret fallbacks
// ---------------------------------------------------------------------------

const SERVER_ACTION_EXT = /\.(?:[cm]?[jt]sx?)$/i;

function extractFunctionBlocks(text) {
  const blocks = [];
  const seen = new Set();
  const add = (match, name, exported) => {
    const brace = match.index + match[0].length - 1;
    const close = findMatching(text, brace, '{', '}');
    if (close === -1) return;
    if (seen.has(match.index)) return;
    seen.add(match.index);
    blocks.push({
      name: name || 'anonymous',
      start: match.index,
      end: close + 1,
      code: text.slice(match.index, close + 1),
      exported,
      defaultExport: /export\s+default/.test(match[0]),
    });
  };
  const fnRe = /(export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)?\s*\([^)]*\)\s*(?::[^={;]+)?\{/g;
  let match;
  while ((match = fnRe.exec(text)) !== null) add(match, match[2], Boolean(match[1]));
  const arrowRe = /(export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{/g;
  while ((match = arrowRe.exec(text)) !== null) add(match, match[2], Boolean(match[1]));
  return blocks.sort((a, b) => a.start - b.start);
}

function extractDefaultComponentBlock(text) {
  const patterns = [
    /export\s+default\s+(?:async\s+)?function\s*[A-Za-z_$\w]*\s*\([^)]*\)\s*(?::[^={;]+)?\{/,
    /export\s+default\s+(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{/,
  ];
  for (const pattern of patterns) {
    const match = pattern.exec(text);
    if (!match) continue;
    const brace = match.index + match[0].length - 1;
    const close = findMatching(text, brace, '{', '}');
    if (close === -1) continue;
    return { start: match.index, code: text.slice(match.index, close + 1) };
  }
  return null;
}

function scanServerActions(files, findings, stats) {
  for (const file of files) {
    const path = normalizePath(file.path);
    if (!SERVER_ACTION_EXT.test(path)) continue;
    const clean = stripJsComments(file.text);
    if (/^\s*['"]use client['"]/.test(clean)) continue;
    const fileLevel = /^\s*['"]use server['"]\s*;?/.test(clean);
    if (!fileLevel && !clean.includes('"use server') && !clean.includes("'use server") && !clean.includes('`use server`')) continue;

    const actions = [];
    for (const block of extractFunctionBlocks(clean)) {
      const inlineDirective = /['"]use server['"]/.test(block.code);
      if (!((fileLevel && block.exported) || inlineDirective)) continue;
      actions.push(block);
    }
    for (const action of actions) {
      stats.serverActionsChecked += 1;
      if (hasAuthGuard(action.code)) continue;
      if (!hasDbOp(action.code) && !hasSensitiveServiceOp(action.code)) continue;
      const id = `auth-server-action-${shortHash(`${file.path}:${action.name}:${action.start}`)}`;
      if (findings.some((finding) => finding.id === id)) continue;
      stats.serverActionsFlagged += 1;
      const loc = lineInfo(file.text, action.start);
      const headerLine = loc.text.trim();
      findings.push(
        findingBase({
          id,
          category: 'auth',
          severity: 'high',
          title: `Server Action “${action.name}” does not check who is calling`,
          what: `\`${file.path}\` defines a server action (\`"use server"\`) that reads or writes data or calls a paid service, but we found no session, token, or role check inside it.`,
          why: `A Server Action is a public POST endpoint. Anyone who knows the page or inspects the client bundle can invoke \`${action.name}\` directly. If the action trusts a client-side value like \`isPro\` or a hidden button, the caller simply sends their own request and it runs for them.`,
          fix: `Call your auth helper inside \`${action.name}\` (for example \`const session = await auth()\` or \`getServerSession\`), return 401/redirect when there is no user, and check ownership or role on the server before reading or writing. Never rely on a client-side \`isPro\` / \`isAdmin\` flag to guard the action.`,
          fixCode: `"use server";\nimport { auth } from "@/lib/auth";\nimport { prisma } from "@/lib/prisma";\n\nexport async function ${action.name}${action.name === 'anonymous' ? 'Action' : ''}(input: FormData) {\n  const session = await auth();\n  if (!session?.user) throw new Error("Unauthorized");\n\n  const note = await prisma.note.create({\n    data: { body: String(input.get("body") ?? ""), userId: session.user.id },\n  });\n  return note;\n}`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: headerLine.slice(0, 240) },
          confidence: 'medium',
          blastRadius: 'Any visitor can call the action directly, creating, changing, or deleting data (or spending your AI/payment budget) as if they were a signed-in user.',
          playbook: [
            `Find the server action \`${action.name}\` at ${file.path}:${loc.line}.`,
            'Move the auth check inside the action, before any database read/write or paid API call, and reject unauthenticated callers.',
            'Invoke the action while signed out (or as a second user) and confirm it returns 401/403 instead of data.',
          ],
        }),
      );
    }
  }
}

function isRscPagePath(path) {
  return /(?:^|\/)(?:src\/)?app\/(?:.+\/)?(?:page|layout|template)\.[cm]?[jt]sx?$/i.test(path);
}

function scanRscLoaders(files, findings, stats) {
  for (const file of files) {
    const path = normalizePath(file.path);
    if (!isRscPagePath(path)) continue;
    if (file.kind !== 'code') continue;
    const clean = stripJsComments(file.text);
    if (/^\s*['"]use client['"]/.test(clean)) continue;
    const block = extractDefaultComponentBlock(clean);
    if (!block) continue;
    stats.rscChecked += 1;
    if (hasAuthGuard(block.code)) continue;
    if (!hasDbOp(block.code) && !hasSensitiveServiceOp(block.code)) continue;
    const id = `auth-rsc-${shortHash(`${file.path}:${block.start}`)}`;
    if (findings.some((finding) => finding.id === id)) continue;
    stats.rscFlagged += 1;
    const loc = lineInfo(file.text, block.start);
    findings.push(
      findingBase({
        id,
        category: 'auth',
        severity: 'high',
        title: `Server page “${path}” loads data without checking who is asking`,
        what: `\`${file.path}\` is a React Server Component page that queries data or calls an upstream service while rendering, but we found no session or role check before that call.`,
        why: 'Server Components run on the server, but anyone can request the page URL directly. If the page loads private rows by an id in the URL without checking the session or ownership, a visitor can read another account’s data just by opening the link.',
        fix: 'Call your auth helper at the top of the page, redirect or return 401 when there is no user, and scope every query to that user or tenant. Do not rely on client-side `isPro` / `isAdmin` checks or hidden routes.',
        fixCode: `import { auth } from "@/lib/auth";\nimport { redirect } from "next/navigation";\n\nexport default async function Page({ params }: { params: Promise<{ id: string }> }) {\n  const session = await auth();\n  if (!session?.user) redirect("/login");\n  const { id } = await params;\n  const note = await prisma.note.findFirst({ where: { id, userId: session.user.id } });\n  if (!note) redirect("/404");\n  return <NoteView note={note} />;\n}`,
        fixLanguage: 'tsx',
        evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 240) },
        confidence: 'medium',
        blastRadius: 'Anyone who requests this page can see private data belonging to other users or tenants, even without an API call.',
        playbook: [
          `Locate the data query in ${file.path}:${loc.line}.`,
          'Add a server-side session check before the query and scope it to the signed-in user or tenant.',
          'Open this page signed out and as a different user; confirm it redirects or returns 404.',
        ],
      }),
    );
  }
}

const SECRET_ENV_NAME = /(?:SECRET|PRIVATE_?KEY|API_?KEY|ACCESS_?KEY|AUTH_?TOKEN|PASSWORD|PASSWD|JWT|SESSION|COOKIE|SIGNING|ENCRYPTION|WEBHOOK|CRON|SERVICE_ROLE|DSN)/i;
const PUBLIC_ENV_PREFIX = /^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|VUE_APP_|GATSBY_|EXPO_PUBLIC_)/;
const SECRET_ENV_ACCESS = String.raw`(?:process\.env(?:\.([A-Z][A-Z0-9_]*)|\[\s*['"]([A-Z][A-Z0-9_]*)['"]\s*\])|import\.meta\.env\.([A-Z][A-Z0-9_]*)|Deno\.env\.get\(\s*['"]([A-Z][A-Z0-9_]*)['"]\s*\)|\benv\.([A-Z][A-Z0-9_]*))`;

function scanSecretFallbacks(files, findings, stats) {
  const fallbackRe = new RegExp(`${SECRET_ENV_ACCESS}\\s*(?:\\|\\||\\?\\?)\\s*(['"\`])([^'"\`\\r\\n]{4,160})\\1`, 'g');
  const pyFallbackRe = /(?:os\.(?:environ\.get|getenv)|env\.get)\(\s*['"]([A-Z][A-Z0-9_]*)['"]\s*,\s*['"]([^'"\r\n]{4,160})['"]\s*\)/g;

  for (const file of files) {
    const path = normalizePath(file.path);
    if (!/\.(?:[cm]?[jt]sx?|py|go|rb|php)$/i.test(path)) continue;
    const clean = maskCodeForFile(file.path, file.text);
    const isJs = /\.(?:[cm]?[jt]sx?)$/i.test(path);
    const kinds = isJs ? classifyJs(file.text) : null;
    const hits = [];
    let match;
    fallbackRe.lastIndex = 0;
    while ((match = fallbackRe.exec(clean)) !== null) {
      if (kinds && kinds[match.index] !== JS_CODE) continue;
      const envName = match.slice(1, 6).find(Boolean);
      const literal = match[7];
      if (!envName || literal.includes('${')) continue;
      hits.push({ index: match.index, envName, literal });
    }
    pyFallbackRe.lastIndex = 0;
    while ((match = pyFallbackRe.exec(clean)) !== null) {
      hits.push({ index: match.index, envName: match[1], literal: match[2] });
    }
    for (const hit of hits) {
      if (!SECRET_ENV_NAME.test(hit.envName) || PUBLIC_ENV_PREFIX.test(hit.envName)) continue;
      const loc = lineInfo(file.text, hit.index);
      const id = `keys-secret-fallback-${shortHash(`${file.path}:${loc.line}:${hit.envName}`)}`;
      if (findings.some((finding) => finding.id === id)) continue;
      stats.secretFallbacks += 1;
      const critical = /(?:JWT|SESSION|COOKIE|ENCRYPTION|PASSWORD|PRIVATE_?KEY|SIGNING|SERVICE_ROLE)/i.test(hit.envName);
      const friendly = hit.envName.toLowerCase().replace(/_/g, ' ');
      const masked = maskSecret(hit.literal);
      const maskedLine = loc.text.replace(hit.literal, masked).trim().slice(0, 240);
      const py = /\.py$/i.test(path);
      findings.push(
        findingBase({
          id,
          category: 'keys',
          severity: critical ? 'critical' : 'high',
          title: `Your code falls back to a hardcoded ${friendly} when ${hit.envName} is missing`,
          what: `\`${file.path}:${loc.line}\` reads \`${hit.envName}\` but falls back to a literal string committed in your repo if the variable is unset.`,
          why: `If production is missing \`${hit.envName}\`, tokens, cookies, or signatures are created with a value anyone with the repo can read. That lets an attacker forge sessions or bypass the signature without ever touching your server. It can also silently mask a deployment misconfiguration.`,
          fix: `Do not provide a literal fallback. Fail closed when \`${hit.envName}\` is unset, set the variable in your hosting provider, and rotate any tokens or cookies signed with the old fallback value.`,
          fixCode: py
            ? `import os\n\n${hit.envName.toLowerCase()} = os.environ.get("${hit.envName}")\nif not ${hit.envName.toLowerCase()}:\n    raise RuntimeError("${hit.envName} is not set")`
            : `const secret = process.env.${hit.envName};\nif (!secret) {\n  throw new Error("${hit.envName} is not set");\n}\n\n// Use \`secret\` for signing/verifying; never provide a literal fallback.`,
          fixLanguage: py ? 'python' : 'ts',
          evidence: { file: file.path, line: loc.line, snippet: maskedLine },
          confidence: 'high',
          blastRadius: 'Anyone who can read the repo or a build artifact knows the fallback secret, so they can forge sessions, cookies, or signed tokens for any user whenever the env var is missing.',
          playbook: [
            `Find where \`${hit.envName}\` is read at ${file.path}:${loc.line} and remove the literal fallback.`,
            'Fail closed if the env var is missing, and set the real value in every deployed environment.',
            'Rotate the secret and invalidate sessions or tokens signed with the fallback value.',
          ],
        }),
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

export function scanRepoAuth(files) {
  const usable = files.filter((file) => !file.isTest);
  const findings = [];
  const stats = {
    routesChecked: 0,
    routesFlagged: 0,
    filesChecked: 0,
    supabase: false,
    rlsTablesChecked: 0,
    middlewareGuard: null,
    expressGlobalGuard: null,
    notes: [],
    idorChecked: 0,
    idorFlagged: 0,
    cronRoutesChecked: 0,
    cronRoutesFlagged: 0,
    serverActionsChecked: 0,
    serverActionsFlagged: 0,
    rscChecked: 0,
    rscFlagged: 0,
    secretFallbacks: 0,
  };

  scanServiceRoleExposure(usable, findings);

  const nextMiddleware = nextMiddlewareGuardsApi(usable);
  const expressGlobal = hasGlobalExpressAuth(usable);
  stats.middlewareGuard = nextMiddleware;
  stats.expressGlobalGuard = expressGlobal;
  if (nextMiddleware) stats.notes.push('Next.js middleware appears to guard API routes, so missing-auth checks were skipped for routes it covers (ownership/IDOR checks still ran).');
  if (expressGlobal) stats.notes.push('Express auth middleware was detected, so missing-auth checks were skipped for individual routes (ownership/IDOR checks still ran).');

  const codeFiles = usable.filter((file) => file.kind === 'code' || file.kind === 'html');
  const expressSuppressed = Boolean(expressGlobal);
  let pythonGlobalNoted = false;

  for (const file of codeFiles) {
    const path = normalizePath(file.path);
    if (isNextAppRoutePath(path)) {
      stats.filesChecked += 1;
      scanNextAppRoutes(file, findings, stats, { suppressAuth: Boolean(nextMiddleware), middlewareGuard: Boolean(nextMiddleware) });
      continue;
    }
    if (isNextPagesApiPath(path)) {
      stats.filesChecked += 1;
      scanNextPagesRoutes(file, findings, stats, { suppressAuth: Boolean(nextMiddleware), middlewareGuard: Boolean(nextMiddleware) });
      continue;
    }
    if (!/\.(?:[cm]?[jt]sx?)$/i.test(path)) {
      if (/\.py$/i.test(path)) {
        stats.filesChecked += 1;
        const pyGlobal = pythonFileHasGlobalAuth(file.text);
        if (pyGlobal && !pythonGlobalNoted) {
          pythonGlobalNoted = true;
          stats.notes.push('A Python web framework global auth dependency was detected, so missing-auth checks were skipped for routes it covers (ownership/IDOR checks still ran).');
        }
        scanPythonRoutes(file, findings, stats, { suppressAuth: pyGlobal, middlewareGuard: pyGlobal });
      }
      continue;
    }
    stats.filesChecked += 1;
    scanExpressRoutes(file, findings, stats, { suppressAuth: expressSuppressed, middlewareGuard: expressSuppressed });
  }

  scanServerActions(usable, findings, stats);
  scanRscLoaders(usable, findings, stats);
  scanSecretFallbacks(usable, findings, stats);
  scanSupabaseRls(usable, findings, stats);

  const seen = new Set();
  const unique = findings.filter((finding) => {
    if (seen.has(finding.id)) return false;
    seen.add(finding.id);
    return true;
  });

  return { findings: unique, stats };
}
