import {
  JS_CODE,
  classifyJs,
  clampText,
  findingBase,
  findMatching,
  hashValue,
  jsCodeOnly,
  jsCommentMask,
  lineInfo,
  normalizePath,
  snippetAround,
  splitTopLevel,
} from './utils.js';
import {
  extractExpressRoutes,
  extractNextAppRouteHandlers,
  extractNextPagesApiHandler,
  extractPythonRoutes,
} from './code-utils.js';

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

function isNextAppRoutePath(filePath) {
  return /(^|\/)app\/api\/.+\/route\.[cm]?[jt]sx?$/i.test(filePath);
}

function isNextPagesApiPath(filePath) {
  return /(^|\/)pages\/api\/.+\.[cm]?[jt]sx?$/i.test(filePath);
}

function isWebhookPath(filePath) {
  return /(^|\/)(?:webhooks?|hooks)(\/|\.|-|$)|webhook[-_.]?stripe|stripe[-_.]?webhook/i.test(filePath);
}

const VERIFY_PATTERN = /\b(?:constructEvent(?:Async)?|verifySignature|verifyWebhook|verifyWebhooks?|webhooks?\.verify|Webhook\.verify|verifyRequest|verifyHmac|verifyGithub|verifySlack|verifyKey|timingSafeEqual|createHmac|checkSignature|validateSignature|verifySvix|verifyPaddle|verifyLemon|verifyClerk)\b|new\s+Webhook\s*\(|from\s+['"]svix['"]|from\s+['"]@clerk\/nextjs\/webhooks['"]|from\s+['"]@polar\/sdk\/webhooks['"]/;
const RAW_BODY_PATTERN = /(?:bodyParser\s*:\s*\{\s*api\s*:\s*\{\s*bodyParser\s*:\s*false)|export\s+const\s+config\s*=\s*\{\s*api\s*:\s*\{\s*bodyParser\s*:\s*false|(?:buffer|getRawBody|raw-body|rawBody|req\.body\s*as\s*string|express\.raw|bodyParser\.raw|\braw\s*\(\s*\{|addContentTypeParser|req\.rawBody)/;

function extractStatementEnd(text, start) {
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  let i = start;
  const limit = Math.min(text.length, start + 2400);
  while (i < limit) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === '/' && next === '/') {
      const end = text.indexOf('\n', i + 2);
      if (end === -1) return limit;
      i = end;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = text.indexOf('*/', i + 2);
      if (end === -1) return limit;
      i = end + 2;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      i += 1;
      while (i < limit) {
        if (text[i] === '\\') {
          i += 2;
          continue;
        }
        if (text[i] === quote) break;
        i += 1;
      }
      i += 1;
      continue;
    }
    if (ch === '(') paren += 1;
    else if (ch === ')') paren -= 1;
    else if (ch === '{') brace += 1;
    else if (ch === '}') brace -= 1;
    else if (ch === '[') bracket += 1;
    else if (ch === ']') bracket -= 1;
    if (ch === ';' && paren === 0 && brace === 0 && bracket === 0) return i + 1;
    if (ch === '\n' && paren === 0 && brace === 0 && bracket === 0) {
      const rest = text.slice(i + 1, i + 110);
      if (/^\s*(?:if\b|const\b|let\b|var\b|return\b|set[A-Z]|toast\.|throw\b|await\b|console\.|\}|\/\/|$)/.test(rest) || rest.trim() === '') {
        return i + 1;
      }
    }
    i += 1;
  }
  return limit;
}

function failureHandledInBlock(block) {
  return /\b(?:return|throw)\b|set(?:Error|ErrorMessage|ErrorText|Fail|Failed|Failure|Status)\b|toast\.error|alert\s*\(|Response\.json|NextResponse\.json|status\s*\(\s*[45]\d\d|setFeedback\([^)]*error|setMessage\([^)]*error|reject\s*\(/i.test(block);
}

/** Look after a Supabase/Resend call for a real failure path based on `error`. */
export function errorIsHandled(region, errorVar = 'error') {
  const v = escapeRegex(errorVar);
  const condRegex = new RegExp(`if\\s*\\(\\s*(!?)\\s*${v}\\b[^)]*\\)`, 'g');
  let match;
  while ((match = condRegex.exec(region)) !== null) {
    let i = condRegex.lastIndex;
    while (i < region.length && /\s/.test(region[i])) i += 1;
    let branch;
    let afterBranch;
    if (region[i] === '{') {
      const close = findMatching(region, i, '{', '}');
      if (close === -1) continue;
      branch = region.slice(i, close + 1);
      afterBranch = region.slice(close + 1);
    } else {
      const end = region.indexOf('\n', i);
      branch = region.slice(i, end === -1 ? region.length : end);
      afterBranch = end === -1 ? '' : region.slice(end + 1);
    }
    const negated = match[1] === '!';
    if (negated) {
      // `if (!error) { success } else { failure }` — inspect the else branch.
      const elseMatch = afterBranch.match(/^\s*else\s*/);
      if (!elseMatch) continue;
      let j = elseMatch[0].length;
      const elseStart = afterBranch.slice(j);
      if (elseStart[0] === '{') {
        const close = findMatching(elseStart, 0, '{', '}');
        if (close !== -1 && failureHandledInBlock(elseStart.slice(0, close + 1))) return true;
      } else {
        const end = elseStart.indexOf('\n');
        if (failureHandledInBlock(elseStart.slice(0, end === -1 ? elseStart.length : end))) return true;
      }
    } else if (failureHandledInBlock(branch)) {
      return true;
    }
  }
  if (new RegExp(`\\bthrow\\s+${v}\\b`).test(region)) return true;
  if (new RegExp(`${v}\\s*&&\\s*[^;\\n]*(?:throw|return|setError|setErrorMessage|toast\\.error|alert\\s*\\()`).test(region)) return true;
  if (new RegExp(`${v}\\s*\\?\\s*[^;\\n]*(?:throw|setError|toast\\.error|return)`).test(region)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Webhooks
// ---------------------------------------------------------------------------

function suggestStripeCode() {
  return `// App Router: app/api/webhooks/stripe/route.ts\nexport async function POST(req: Request) {\n  const raw = await req.text(); // raw body, NOT req.json()\n  const signature = req.headers.get("stripe-signature");\n  if (!signature) return new Response("Missing signature", { status: 400 });\n\n  let event;\n  try {\n    event = stripe.webhooks.constructEvent(\n      raw,\n      signature,\n      process.env.STRIPE_WEBHOOK_SECRET!,\n    );\n  } catch {\n    return new Response("Invalid signature", { status: 400 });\n  }\n\n  // Only now trust the event and update the database.\n  return Response.json({ received: true });\n}`;
}

function inspectNextAppWebhook(file) {
  const findings = [];
  const handlers = extractNextAppRouteHandlers(file.text).filter((h) => h.method === 'POST');
  if (handlers.length === 0) return { findings, inspected: 0 };
  let inspected = 0;
  for (const handler of handlers) {
    inspected += 1;
    const code = handler.code;
    const verifyMatch = VERIFY_PATTERN.exec(code);
    const loc = lineInfo(file.text, handler.start);
    if (!verifyMatch) {
      findings.push(
        findingBase({
          id: `forms-webhook-unsigned-${shortHash(`${file.path}:${handler.start}`)}`,
          category: 'forms',
          severity: 'critical',
          title: 'Your webhook accepts requests from anyone',
          what: `The POST handler in \`${file.path}\` never checks a signature or shared secret before trusting the request. We found no verification call in the handler.`,
          why: 'Webhook URLs are easy to guess. Without verification, anyone can send a fake “payment succeeded” or “subscription active” event and trigger whatever this handler does — granting access, marking an order paid, or sending email.',
          fix: 'Read the raw request body, verify the provider’s signature with your signing secret before parsing or acting on the event, and reject bad signatures with a 400.',
          fixCode: suggestStripeCode(),
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
          confidence: 'high',
        }),
      );
      continue;
    }
    const verifyIndex = verifyMatch.index;
    const codeToVerify = code.slice(0, verifyIndex);
    const jsonBeforeVerify = codeToVerify.match(/\b(?:req|request)\s*\.\s*json\s*\(\s*\)/);
    if (jsonBeforeVerify) {
      const jsonLoc = lineInfo(file.text, handler.start + jsonBeforeVerify.index);
      findings.push(
        findingBase({
          id: `forms-webhook-json-first-${shortHash(`${file.path}:${handler.start}`)}`,
          category: 'forms',
          severity: 'high',
          title: 'Your webhook parses JSON before checking the signature',
          what: `In \`${file.path}\`, the handler calls \`req.json()\` before signature verification. Once the body is read as JSON, the exact bytes the provider signed are gone.`,
          why: 'Signature checks need the raw body. This code either rejects every real webhook (so payments or signups never update) or checks a re-serialized body that may not match what the provider signed.',
          fix: 'Read `await req.text()` first, verify the signature against that raw string, and only parse JSON after verification succeeds.',
          fixCode: suggestStripeCode(),
          fixLanguage: 'ts',
          evidence: { file: file.path, line: jsonLoc.line, snippet: jsonLoc.text.trim().slice(0, 220) },
          confidence: 'high',
        }),
      );
    }
  }
  return { findings, inspected };
}

function inspectNextPagesWebhook(file) {
  const findings = [];
  const handler = extractNextPagesApiHandler(file.text);
  if (!handler) return { findings, inspected: 0 };
  const code = handler.code;
  const verifyMatch = VERIFY_PATTERN.exec(code);
  const loc = lineInfo(file.text, handler.start);
  if (!verifyMatch) {
    findings.push(
      findingBase({
        id: `forms-webhook-unsigned-${shortHash(`${file.path}:${handler.start}`)}`,
        category: 'forms',
        severity: 'critical',
        title: 'Your webhook accepts requests from anyone',
        what: `The API handler in \`${file.path}\` never checks a signature or shared secret before trusting the request.`,
        why: 'Webhook URLs are easy to guess. Without verification, anyone can send a fake “payment succeeded” event and trigger whatever this handler does.',
        fix: 'Disable Next.js body parsing for this route, read the raw body, and verify the provider signature before acting on the event.',
        fixCode: `// pages/api/webhooks/stripe.ts\nexport const config = { api: { bodyParser: false } };\n\nexport default async function handler(req, res) {\n  const raw = await buffer(req); // raw bytes\n  const signature = req.headers["stripe-signature"];\n  let event;\n  try {\n    event = stripe.webhooks.constructEvent(raw, signature, process.env.STRIPE_WEBHOOK_SECRET!);\n  } catch {\n    return res.status(400).send("Invalid signature");\n  }\n  // Only now trust the event.\n  res.json({ received: true });\n}`,
        fixLanguage: 'ts',
        evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
        confidence: 'high',
      }),
    );
    return { findings, inspected: 1 };
  }
  if (!RAW_BODY_PATTERN.test(code) && !RAW_BODY_PATTERN.test(file.text)) {
    const verifyLoc = lineInfo(file.text, handler.start + verifyMatch.index);
    findings.push(
      findingBase({
        id: `forms-webhook-body-parsed-${shortHash(`${file.path}:${handler.start}`)}`,
        category: 'forms',
        severity: 'high',
        title: 'Your webhook signature check gets the wrong body',
        what: `\`${file.path}\` verifies a webhook signature, but it never disables Next.js body parsing or reads the raw body. Next.js hands the handler a parsed object, not the bytes the provider signed.`,
        why: 'Signature verification will fail every time, so real events are rejected. That is a silent failure: the provider thinks delivery failed, while your app never updates.',
        fix: 'Add `export const config = { api: { bodyParser: false } }`, read the raw body (for example with `await buffer(req)` or `getRawBody`), and verify against that.',
        fixCode: `export const config = { api: { bodyParser: false } };\n\nconst raw = await buffer(req);\nconst event = stripe.webhooks.constructEvent(raw, sig, process.env.STRIPE_WEBHOOK_SECRET!);`,
        fixLanguage: 'ts',
        evidence: { file: file.path, line: verifyLoc.line, snippet: verifyLoc.text.trim().slice(0, 220) },
        confidence: 'high',
      }),
    );
  }
  return { findings, inspected: 1 };
}

// ---------------------------------------------------------------------------
// Client fetch -> success without response.ok
// ---------------------------------------------------------------------------

const SUCCESS_PATTERN = /\bset(?:[A-Z]\w*)?(?:Sent|Submitted|Success|Done|Complete|Finished|Thank\w*|Subscribed|Saved)\w*\s*\(\s*true\b|\bset(?:Status|State|Message|Feedback|Result|Sent|Submitted|Success|Step)\s*\([^)]{0,100}(?:['"`](?:success|sent|submitted|thanks|thank you|you'?re in|done|all set|received)|type\s*:\s*['"`]success)|\btoast\.success\s*\(|\balert\s*\(\s*['"`](?:thanks|thank you|success|sent|submitted|you'?re in|done|message sent|we'?ll be in touch)/i;

function trimAfterWindow(text, start, maxLength = 1500) {
  const window = text.slice(start, start + maxLength);
  const boundary = window.search(/\n[ \t]*(?:export\s+(?:default|async\s+function|function|const\s+[A-Z])|function\s+[A-Z]\w*\s*\(|const\s+[A-Z]\w*\s*=\s*(?:async\s*)?\(|@media|<\/script>)/);
  return boundary > 80 ? window.slice(0, boundary) : window;
}

function inspectFetchCalls(file) {
  const findings = [];
  const text = file.text;
  const formRelated =
    /(?:onSubmit|handleSubmit|submitForm|type\s*=\s*["']submit|formAction|newsletter|contact|waitlist|signup|sign-up|subscribe|lead|inquiry|booking|checkout|onboarding|feedback|survey)/i.test(text) ||
    /(?:^|\/)[^/]*(?:form|contact|waitlist|newsletter|signup|subscribe|lead|inquiry|booking|checkout)[^/]*$/i.test(file.path);
  if (!formRelated) return findings;

  const fetchRegex = /\bfetch\s*\(/g;
  let match;
  while ((match = fetchRegex.exec(text)) !== null) {
    const openParen = match.index + match[0].length - 1;
    const closeParen = findMatching(text, openParen, '(', ')');
    if (closeParen === -1) continue;
    const callText = text.slice(match.index, closeParen + 1);
    const hasPost = /method\s*:\s*['"`](?:POST|PUT|PATCH)['"`]/i.test(callText) || /\bbody\s*:/.test(callText);
    if (!hasPost) continue;
    // Skip fetch helpers in API client wrappers unless they look like a form handler.
    if (!/(?:onSubmit|handleSubmit|submitForm|type\s*=\s*["']submit|function\s+handle\w*|const\s+handle\w*\s*=)/i.test(text)) continue;

    const prefix = text.slice(Math.max(0, match.index - 120), match.index);
    const varName = prefix.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*[^=]+)?\s*=\s*(?:await\s+)?$/)?.[1] ?? null;
    const after = trimAfterWindow(text, closeParen + 1, 1500);
    const inspectText = `${callText}\n${after}`;
    const varCheck = varName
      ? new RegExp(`\\b${escapeRegex(varName)}\\s*(?:\\?\\.|\\.)\\s*(?:ok|status|statusCode)\\b`).test(inspectText)
      : false;
    const genericCheck = /(?:\.ok\b|\.status\b|status\s*[<>=]=?\s*[2345])/.test(inspectText);
    if (varCheck || genericCheck) continue;

    const successMatch = after.match(SUCCESS_PATTERN);
    if (!successMatch) continue;
    const loc = lineInfo(text, match.index);
    const successLoc = lineInfo(text, closeParen + 1 + successMatch.index);
    const resVar = varName ?? 'res';
    const fixCode = `const ${resVar} = await fetch("/api/your-endpoint", {\n  method: "POST",\n  headers: { "Content-Type": "application/json" },\n  body: JSON.stringify(data),\n});\n\nif (!${resVar}.ok) {\n  // Don't say it worked. Surface the failure instead.\n  setError("Something went wrong. Please try again.");\n  return;\n}\n\nsetSent(true);`;

    findings.push(
      findingBase({
        id: `forms-ok-${shortHash(`${file.path}:${match.index}`)}`,
        category: 'forms',
        severity: 'high',
        title: 'Your form says “sent” even when the request fails',
        what: `In \`${file.path}:${loc.line}\`, the form sends a POST request and then shows a success state (around line ${successLoc.line}) without ever checking \`response.ok\`. A 400, 401, 422, or 500 all look like success to this code.`,
        why: 'A failed save, an expired token, or a rejected validation still tells the visitor “you’re in.” They never hear from you, and you never see the lead. This is the most common silent launch bug in solo projects.',
        fix: 'Check `response.ok` before showing success, and show an error state when the request fails. If you only read the JSON and assume it worked, the failure path is invisible.',
        fixCode,
        fixLanguage: 'tsx',
        evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
        confidence: 'high',
      }),
    );
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Supabase / Resend unchecked `error`
// ---------------------------------------------------------------------------

function inspectUncheckedErrors(file) {
  const findings = [];
  const text = file.text;
  const kinds = /\.(?:[cm]?[jt]sx?)$/i.test(file.path) ? classifyJs(text) : null;
  const regex = /(?:const|let|var)\s*\{\s*([^{}\n]*\berror\b[^{}\n]*)\}\s*=\s*await\s+/g;
  let match;
  while ((match = regex.exec(text)) !== null) {
    if (kinds && kinds[match.index] !== JS_CODE) continue;
    const destructure = match[1];
    const stmtStart = match.index;
    const stmtEnd = extractStatementEnd(text, stmtStart);
    const statement = text.slice(stmtStart, stmtEnd);
    const isSupabase = /\.from\s*\(/.test(statement) && /\.(?:insert|update|upsert|delete)\s*\(/.test(statement);
    const isResend = /\bresend[\s\S]{0,80}\.(?:emails\.)?send\s*\(/.test(statement) || /\.emails\.send\s*\(/.test(statement);
    if (!isSupabase && !isResend) continue;
    if (isResend && !/resend/i.test(text.slice(Math.max(0, stmtStart - 600), stmtEnd + 400))) continue;
    const errorVar = destructure.match(/\berror\s*:\s*([A-Za-z_$][\w$]*)/)?.[1] ?? 'error';
    if (!new RegExp(`\\b${escapeRegex(errorVar)}\\b`).test(destructure)) continue;
    const region = trimAfterWindow(text, stmtEnd, 1400);
    if (errorIsHandled(region, errorVar)) continue;

    const loc = lineInfo(text, stmtStart);
    const isEmail = isResend;
    const fixCode = isEmail
      ? `const { data, error } = await resend.emails.send({ to, from, subject, html });\nif (error) {\n  console.error("Email failed:", error);\n  return Response.json({ error: "Email failed" }, { status: 502 });\n}`
      : `const { data, error } = await supabase.from("waitlist").insert({ email });\nif (error) {\n  console.error("Save failed:", error);\n  return Response.json({ error: "Could not save" }, { status: 500 });\n}`;
    findings.push(
      findingBase({
        id: `forms-unchecked-${isEmail ? 'resend' : 'supabase'}-${shortHash(`${file.path}:${stmtStart}`)}`,
        category: 'forms',
        severity: 'high',
        title: isEmail ? 'Your email can fail to send without anyone noticing' : 'Form entries can vanish when Supabase rejects them',
        what: isEmail
          ? `In \`${file.path}:${loc.line}\`, the code awaits \`resend.emails.send(...)\` and receives an \`error\`, but never turns that error into a failure. Resend returns failures in the response instead of throwing.`
          : `In \`${file.path}:${loc.line}\`, the code awaits a Supabase write and receives an \`error\`, but never turns that error into a failure. Supabase returns errors in the response instead of throwing, so the success path still runs.`,
        why: isEmail
          ? 'If Resend rejects the send (bad key, unverified domain, rate limit), the form still tells the visitor it worked. Password resets, receipts, and signup emails silently disappear.'
          : 'If the write fails (missing table, an RLS policy, a bad key, a constraint), the form still tells the visitor they’re on the list. You never get their details, and they think they signed up.',
        fix: isEmail
          ? 'Check `error` immediately after `resend.emails.send` and return an error before showing success.'
          : 'Check `error` immediately after the Supabase write and return a 500 (or show an error state) before showing success. Logging it is not enough if the user is still told it worked.',
        fixCode,
        fixLanguage: 'ts',
        evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
        confidence: 'high',
      }),
    );
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Empty catch blocks
// ---------------------------------------------------------------------------

function inspectEmptyCatch(file) {
  const text = file.text;
  const relevant = /(?:fetch\s*\(|onSubmit|handleSubmit|submit|supabase|resend|webhook|\/api\/|NextResponse|NextRequest)/i.test(text);
  if (!relevant) return [];
  const findings = [];
  const kinds = /\.(?:[cm]?[jt]sx?)$/i.test(file.path) ? classifyJs(text) : null;
  const tryBlocks = [];
  const tryRe = /\btry\s*\{/g;
  let tryMatch;
  while ((tryMatch = tryRe.exec(text)) !== null) {
    if (kinds && kinds[tryMatch.index] !== JS_CODE) continue;
    const open = tryMatch.index + tryMatch[0].length - 1;
    const close = findMatching(text, open, '{', '}');
    if (close !== -1) tryBlocks.push({ open, close });
  }
  const regex = /catch\s*(?:\([^)]*\))?\s*\{\s*(?:(?:\/\/[^\n]*|\/\*[\s\S]*?\*\/)\s*)*\}/g;
  let match;
  while ((match = regex.exec(text)) !== null) {
    if (findings.length >= 2) break;
    if (kinds && kinds[match.index] !== JS_CODE) continue;
    let tryBlock = null;
    for (let i = tryBlocks.length - 1; i >= 0; i -= 1) {
      const candidate = tryBlocks[i];
      if (candidate.close >= match.index) continue;
      const between = text.slice(candidate.close + 1, match.index).replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '').trim();
      if (!between) {
        tryBlock = candidate;
        break;
      }
    }
    if (!tryBlock) continue;
    const rawBody = text.slice(tryBlock.open + 1, tryBlock.close);
    const body = kinds
      ? jsCodeOnly(rawBody, kinds.slice(tryBlock.open + 1, tryBlock.close))
      : jsCommentMask(rawBody);
    const isForm = /(?:fetch\s*\(|axios|supabase|resend|\.emails\.send\s*\(|submitForm|submit\w*\s*\(|\/api\/|NextResponse|NextRequest|webhook)/i.test(body);
    if (!isForm) continue;
    const loc = lineInfo(text, match.index);
    findings.push(
      findingBase({
        id: `forms-empty-catch-${shortHash(`${file.path}:${match.index}`)}`,
        category: 'forms',
        severity: 'medium',
        title: 'A failed request is swallowed by an empty catch block',
        what: `In \`${file.path}:${loc.line}\`, an error is caught and then ignored. The \`catch\` block has no code in it.`,
        why: 'When the request fails, nothing is logged, nothing is shown, and the page looks like it worked. You will never know a launch-day submission vanished.',
        fix: 'Log the error on the server and return or show a real error state. Never leave a `catch` block empty around a form or webhook request.',
        fixCode: `try {\n  await submitForm(values);\n} catch (error) {\n  console.error("Submit failed:", error);\n  setError("Something went wrong. Please try again.");\n}`,
        fixLanguage: 'ts',
        evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
        confidence: 'high',
      }),
    );
  }
  return findings;
}

// ---------------------------------------------------------------------------
// JSX / HTML forms
// ---------------------------------------------------------------------------

function findTagEnd(text, start) {
  let quote = null;
  let braceDepth = 0;
  for (let i = start + 5; i < Math.min(text.length, start + 5000); i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '{') braceDepth += 1;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === '>' && braceDepth === 0) return i;
  }
  return -1;
}

function inspectForms(file) {
  const findings = [];
  const text = file.text;
  const kinds = /\.(?:[cm]?[jt]sx?)$/i.test(file.path) ? classifyJs(text) : null;
  const regex = /<form\b/gi;
  let match;
  let formCount = 0;
  while ((match = regex.exec(text)) !== null) {
    if (kinds && kinds[match.index] !== JS_CODE) continue;
    const tagEnd = findTagEnd(text, match.index);
    if (tagEnd === -1) continue;
    const loc = lineInfo(text, match.index);
    const rawLine = loc.text.trim();
    if (/^(?:\/\/|\*|\/\*|<!--)/.test(rawLine)) continue;
    formCount += 1;
    const tag = text.slice(match.index, tagEnd + 1);
    if (formCount > 25) break;

    const hasAction = /\saction\s*=/.test(tag);
    const hasHandler = /\son(?:Submit|submit)\s*=|\s@submit\b|\sv-on:submit\b|\sx-on:submit\b|\son:submit\b/.test(tag);
    const hasSpread = /\{\s*\.\.\./.test(tag);
    const hasMethod = /\smethod\s*=/.exec(tag);
    const bodyStart = tagEnd + 1;
    const closeMatch = /<\/form\s*>/i.exec(text.slice(bodyStart, Math.min(text.length, bodyStart + 6000)));
    const body = text.slice(bodyStart, closeMatch ? bodyStart + closeMatch.index : Math.min(text.length, bodyStart + 1200));

    if (!hasAction && !hasHandler && !hasSpread) {
      findings.push(
        findingBase({
          id: `forms-dead-${shortHash(`${file.path}:${match.index}`)}`,
          category: 'forms',
          severity: 'high',
          title: 'This form has nowhere to send its data',
          what: `The \`<form>\` at \`${file.path}:${loc.line}\` has no \`action\` and no \`onSubmit\` handler. Pressing its button just reloads the page with the field values in the URL (or does nothing).`,
          why: 'Every visitor who tries to sign up, subscribe, or send a message will think it worked after the page reloads. Nothing ever reaches your backend or inbox.',
          fix: 'Connect the form to an API route with an `onSubmit` handler (and call `event.preventDefault()`), or give it a real `action` that accepts the POST. Then check `response.ok` before showing success.',
          fixCode: `<form onSubmit={handleSubmit}>\n  <input name="email" type="email" required />\n  <button type="submit">Join</button>\n</form>\n\nasync function handleSubmit(event) {\n  event.preventDefault();\n  const res = await fetch("/api/waitlist", {\n    method: "POST",\n    headers: { "Content-Type": "application/json" },\n    body: JSON.stringify({ email: new FormData(event.currentTarget).get("email") }),\n  });\n  if (!res.ok) return setError("Something went wrong. Please try again.");\n  setSent(true);\n}`,
          fixLanguage: 'tsx',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
          confidence: 'high',
        }),
      );
      continue;
    }

    const methodValue = hasMethod ? tag.slice(hasMethod.index + hasMethod[0].length).trim().match(/^["']?([a-zA-Z]+)/)?.[1]?.toLowerCase() : null;
    const isGet = !methodValue || methodValue === 'get';
    const sensitiveField = /<input\b[^>]*type\s*=\s*["']?(?:email|password|tel)["']?|<input\b[^>]*name\s*=\s*["']?(?:email|password|phone|message|body|name)["']?|<textarea\b/i.test(body);
    if (hasAction && !hasHandler && isGet && sensitiveField) {
      findings.push(
        findingBase({
          id: `forms-get-${shortHash(`${file.path}:${match.index}`)}`,
          category: 'forms',
          severity: 'medium',
          title: 'This form sends its fields in the URL',
          what: `The form at \`${file.path}:${loc.line}\` has an \`action\` but uses GET (no \`method="post"\`). Browsers put every field into the URL query string.`,
          why: 'Email addresses, messages, and anything else typed in end up in browser history, server logs, and analytics. If the form targets an API expecting a POST, it may also fail or show a blank page after submitting.',
          fix: 'Add `method="post"` to the form (or handle submission with `onSubmit` and `fetch` using POST). Never send personal data in a GET form.',
          fixCode: `<form action="/api/contact" method="post">\n  <input name="email" type="email" required />\n  <textarea name="message" required></textarea>\n  <button type="submit">Send</button>\n</form>`,
          fixLanguage: 'html',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
          confidence: 'medium',
        }),
      );
    }
  }
  return { findings, formCount };
}

// ---------------------------------------------------------------------------
// Express & Python webhook routes
// ---------------------------------------------------------------------------

function inspectExpressWebhooks(file) {
  const findings = [];
  const routes = extractExpressRoutes(file.text).filter((route) => isWebhookPath(route.path) && ['POST', 'PUT', 'PATCH', 'ALL'].includes(route.method));
  let inspected = 0;
  for (const route of routes) {
    inspected += 1;
    const verifyMatch = VERIFY_PATTERN.exec(route.code);
    const loc = lineInfo(file.text, route.start);
    if (!verifyMatch) {
      findings.push(
        findingBase({
          id: `forms-webhook-unsigned-${shortHash(`${file.path}:${route.start}`)}`,
          category: 'forms',
          severity: 'critical',
          title: `Your ${route.method} ${route.path} webhook accepts requests from anyone`,
          what: `The route in \`${file.path}:${loc.line}\` never checks a signature or shared secret before trusting the webhook request.`,
          why: 'Webhook URLs are easy to guess. Without verification, anyone can POST a fake event and trigger whatever this handler does — marking orders paid, granting access, or sending email.',
          fix: 'Read the raw body, verify the provider signature with your signing secret before doing any work, and reject bad signatures with a 400 or 401.',
          fixCode: `// Signature verification needs the raw body, not the parsed JSON.\napp.post("/api/webhooks/stripe", express.raw({ type: "application/json" }), (req, res) => {\n  let event;\n  try {\n    event = stripe.webhooks.constructEvent(\n      req.body, // Buffer, exactly as sent\n      req.headers["stripe-signature"],\n      process.env.STRIPE_WEBHOOK_SECRET,\n    );\n  } catch {\n    return res.status(400).send("Invalid signature");\n  }\n  // Only now trust the event.\n  res.json({ received: true });\n});`,
          fixLanguage: 'js',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
          confidence: 'high',
        }),
      );
      continue;
    }
    const rawInRoute = RAW_BODY_PATTERN.test(route.code) || /verify\s*:\s*(?:async\s*)?\(?\s*req/.test(route.code);
    const rawInFile = RAW_BODY_PATTERN.test(file.text) && /(?:app|router)\.use\s*\(\s*['"`][^'"`]*webhook/i.test(file.text);
    if (!rawInRoute && !rawInFile) {
      const verifyLoc = lineInfo(file.text, route.start + verifyMatch.index);
      findings.push(
        findingBase({
          id: `forms-webhook-raw-${shortHash(`${file.path}:${route.start}`)}`,
          category: 'forms',
          severity: 'high',
          title: 'Your webhook checks a signature against an already-parsed body',
          what: `The route in \`${file.path}:${verifyLoc.line}\` verifies a webhook signature, but no raw-body middleware is attached to this route. If \`express.json()\` ran first, the bytes the provider signed have been replaced by a parsed object.`,
          why: 'Signature checks fail when they receive the wrong bytes. Every real webhook can be rejected while the provider retries and eventually gives up — a silent failure.',
          fix: 'Mount `express.raw({ type: "application/json" })` on this route (before `express.json`), or capture the raw body in the `verify` hook, and verify against that exact buffer.',
          fixCode: `app.post("/api/webhooks/stripe", express.raw({ type: "application/json" }), (req, res) => {\n  const event = stripe.webhooks.constructEvent(\n    req.body,\n    req.headers["stripe-signature"],\n    process.env.STRIPE_WEBHOOK_SECRET,\n  );\n  res.json({ received: true });\n});`,
          fixLanguage: 'js',
          evidence: { file: file.path, line: verifyLoc.line, snippet: verifyLoc.text.trim().slice(0, 220) },
          confidence: 'medium',
        }),
      );
    }
  }
  return { findings, inspected };
}

function inspectPythonWebhooks(file) {
  const findings = [];
  const routes = extractPythonRoutes(file.text).filter((route) => isWebhookPath(route.path) && ['POST', 'PUT', 'PATCH'].includes(route.method));
  let inspected = 0;
  const verify = /\b(?:verify_signature|verify_webhook|construct_event|Webhook|compare_digest|hmac\.new|verify_signature_from_request|verify_signature_from_header)\b/i;
  for (const route of routes) {
    inspected += 1;
    if (verify.test(route.code)) continue;
    const loc = lineInfo(file.text, route.start);
    findings.push(
      findingBase({
        id: `forms-webhook-unsigned-${shortHash(`${file.path}:${route.start}`)}`,
        category: 'forms',
        severity: 'critical',
        title: 'Your webhook accepts requests from anyone',
        what: `The \`${route.method} ${route.path}\` route in \`${file.path}:${loc.line}\` never checks a signature or shared secret before trusting the request.`,
        why: 'Webhook URLs are easy to guess. Without verification, anyone can send a fake event and trigger whatever this handler does.',
        fix: 'Read the raw request body and verify the provider signature before parsing JSON or doing any work. Reject bad signatures with a 400.',
        fixCode: `raw = await request.body\nsignature = request.headers.get("stripe-signature")\ntry:\n    event = stripe.Webhook.construct_event(raw, signature, os.environ["STRIPE_WEBHOOK_SECRET"])\nexcept ValueError:\n    raise HTTPException(status_code=400, detail="Invalid signature")`,
        fixLanguage: 'python',
        evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
        confidence: 'high',
      }),
    );
  }
  return { findings, inspected };
}

// ---------------------------------------------------------------------------
// API route table -> form / fetch targets, and leftover localhost URLs
// ---------------------------------------------------------------------------

/** Replace JS comments with spaces while keeping strings, template literals, and offsets intact. */
function maskJsComments(source) {
  return jsCommentMask(source);
}

function parseRouteSegment(part) {
  const clean = String(part ?? '').trim();
  if (!clean) return null;
  if (/^\[\[\.\.\..+\]\]$/.test(clean)) return { type: 'catchall', optional: true };
  if (/^\[\.\.\..+\]$/.test(clean)) return { type: 'catchall' };
  if (/^\[.+\]$/.test(clean)) return { type: 'dynamic' };
  if (/^<path:.+>$/.test(clean)) return { type: 'catchall' };
  if (/^<.+>$/.test(clean)) return { type: 'dynamic' };
  if (/^:[A-Za-z_]\w*\??$/.test(clean)) return { type: 'dynamic', optional: clean.endsWith('?') };
  if (clean === '*' || clean === '(.*)' || /^\{.*\}$/.test(clean)) return { type: 'catchall' };
  return { type: 'static', value: clean };
}

function normalizeRoutePath(pathValue) {
  let routePath = String(pathValue ?? '').split(/[?#]/)[0].trim();
  if (!routePath) return '';
  if (!routePath.startsWith('/')) routePath = `/${routePath}`;
  routePath = routePath.replace(/\/{2,}/g, '/');
  if (routePath.length > 1) routePath = routePath.replace(/\/+$/, '');
  return routePath;
}

function routeSegmentsFromPath(pathValue) {
  const routePath = normalizeRoutePath(pathValue);
  if (!routePath) return [];
  return routePath.split('/').filter(Boolean).map(parseRouteSegment).filter(Boolean);
}

function nextAppRouteSegments(filePath) {
  const normalized = normalizePath(filePath);
  const match = normalized.match(/(?:^|\/)(?:src\/)?app\/(.+)\/route\.[cm]?[jt]sx?$/i);
  if (!match) return null;
  const parts = match[1]
    .split('/')
    .filter(Boolean)
    .filter((part) => !/^\(.*\)$/.test(part) && !part.startsWith('@') && !part.startsWith('_'));
  const segments = parts.map(parseRouteSegment).filter(Boolean);
  if (!segments.length || segments[0].type !== 'static' || segments[0].value !== 'api') return null;
  return segments;
}

function nextPagesRouteSegments(filePath) {
  const normalized = normalizePath(filePath);
  if (/\.d\.[cm]?ts$/i.test(normalized)) return null;
  const match = normalized.match(/(?:^|\/)(?:src\/)?pages\/(api(?:\/.*)?)\.(?:[cm]?[jt]sx?)$/i);
  if (!match) return null;
  let parts = match[1].split('/').filter(Boolean);
  if (parts.length > 1 && parts[parts.length - 1].toLowerCase() === 'index') parts = parts.slice(0, -1);
  const segments = parts.map((part) => parseRouteSegment(part.replace(/^\d+-/, ''))).filter(Boolean);
  if (!segments.length || segments[0].type !== 'static' || segments[0].value !== 'api') return null;
  return segments;
}

function collectMountPrefixes(files) {
  const prefixes = new Set();
  const add = (value) => {
    const normalized = normalizeRoutePath(value);
    if (normalized && normalized !== '/') prefixes.add(normalized);
  };
  for (const file of files) {
    const text = file.text ?? '';
    const path = normalizePath(file.path);
    if (!/\.(?:[cm]?[jt]sx?|py)$/i.test(path)) continue;
    for (const match of text.matchAll(/\b(?:app|router|server|api)\.use\s*\(\s*['"`](\/[^'"`]*)['"`]/g)) add(match[1]);
    for (const match of text.matchAll(/\burl_prefix\s*=\s*['"](\/[^'"]*)['"]/g)) add(match[1]);
    for (const match of text.matchAll(/\binclude_router\s*\([^)]*?prefix\s*=\s*['"](\/[^'"]*)['"]/g)) add(match[1]);
  }
  return prefixes;
}

function hasApiRewrite(files) {
  for (const file of files) {
    const path = normalizePath(file.path);
    if (!/(?:^|\/)(?:next\.config\.[^/]+|vercel\.json|netlify\.toml|firebase\.json|_redirects)$/i.test(path)) continue;
    const text = file.text ?? '';
    if (/["'`]\/api\/(?::path\*|:slug\*|\(\.\*\)|\[\.\.\.[^\]]+\])["'`]|^\s*\/api\/\*\s+\S+/m.test(text)) return true;
  }
  return false;
}

/** Build a route table from Next App Router, Next Pages API, Express/Fastify, and FastAPI/Flask files. */
export function collectApiRoutes(files) {
  const usable = (files ?? []).filter((file) => file && typeof file.text === 'string' && !file.isTest);
  const routes = [];
  const seen = new Set();
  const addRoute = (segments, source) => {
    if (!segments || segments.length === 0) return;
    const key = segments.map((segment) => (segment.type === 'static' ? segment.value : `:${segment.type}${segment.optional ? '?' : ''}`)).join('/');
    if (seen.has(key)) return;
    seen.add(key);
    routes.push({ segments, source });
  };
  const mountPrefixes = collectMountPrefixes(usable);
  const addMounted = (base, source) => {
    if (!base.length) return;
    if (base[0].type === 'static' && base[0].value === 'api') addRoute(base, source);
    for (const prefix of mountPrefixes) addRoute([...routeSegmentsFromPath(prefix), ...base], source);
  };
  for (const file of usable) {
    const path = normalizePath(file.path);
    const appSegments = nextAppRouteSegments(path);
    if (appSegments) {
      addRoute(appSegments, path);
      continue;
    }
    const pagesSegments = nextPagesRouteSegments(path);
    if (pagesSegments) {
      addRoute(pagesSegments, path);
      continue;
    }
    if (/\.(?:[cm]?[jt]sx?)$/i.test(path)) {
      for (const route of extractExpressRoutes(file.text)) addMounted(routeSegmentsFromPath(route.path), path);
    }
    if (/\.py$/i.test(path)) {
      for (const route of extractPythonRoutes(file.text)) addMounted(routeSegmentsFromPath(route.path), path);
    }
  }
  if (hasApiRewrite(usable)) addRoute([{ type: 'static', value: 'api' }, { type: 'catchall' }], 'rewrite config');
  return routes;
}

const TARGET_SENTINEL = '\u0000';

function analyzeTargetLiteral(content, { template = false, concat = false } = {}) {
  let inner = String(content ?? '').trim();
  if (!inner) return null;
  if (/^(?:https?:)?\/\//i.test(inner)) return null;
  inner = inner.split(/[?#]/)[0];
  if (!inner.startsWith('/')) return null;
  let display = inner;
  const withPlaceholders = template ? inner.replace(/\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}/g, TARGET_SENTINEL) : inner;
  if (withPlaceholders.includes('${')) return null;
  const parts = withPlaceholders.split('/').filter((part) => part !== '');
  if (concat) {
    if (withPlaceholders.endsWith('/')) {
      parts.push(TARGET_SENTINEL);
      display = `${inner}…`;
    } else {
      return null;
    }
  }
  if (parts.length === 0) return null;
  const segments = parts.map((part) => (part.includes(TARGET_SENTINEL) ? { type: 'dynamic' } : { type: 'static', value: part }));
  if (segments[0].type !== 'static' || segments[0].value !== 'api') return null;
  return { segments, display: display.replace(/\s+/g, ' ').slice(0, 120) };
}

function parseFetchTargetExpression(expression) {
  const expr = String(expression ?? '').trim();
  if (!expr) return null;
  const quote = expr[0];
  if (!['"', "'", '`'].includes(quote)) return null;
  let i = 1;
  let content = '';
  while (i < expr.length) {
    const ch = expr[i];
    if (ch === '\\') {
      content += expr[i + 1] ?? '';
      i += 2;
      continue;
    }
    if (ch === quote) break;
    content += ch;
    i += 1;
  }
  if (i >= expr.length) return null;
  const rest = expr.slice(i + 1).trimStart();
  const concat = rest.startsWith('+');
  if (rest && !concat && !/^\.(?:then|catch)\b/.test(rest)) return null;
  return analyzeTargetLiteral(content, { template: quote === '`', concat });
}

function routeMatchesTarget(targetSegments, routeSegments) {
  function match(ti, ri) {
    if (ri >= routeSegments.length) return ti >= targetSegments.length;
    const r = routeSegments[ri];
    if (r.type === 'catchall') {
      if (r.optional && match(ti, ri + 1)) return true;
      return true;
    }
    if (ti >= targetSegments.length) {
      if (r.type === 'dynamic' && r.optional) return match(ti, ri + 1);
      return false;
    }
    const t = targetSegments[ti];
    if (r.type === 'static') {
      if (t.type === 'static' && t.value !== r.value) return false;
      return match(ti + 1, ri + 1);
    }
    // Route dynamic segment accepts any single target segment.
    if (r.optional && match(ti, ri + 1)) return true;
    return match(ti + 1, ri + 1);
  }
  return match(0, 0);
}

function extractFormActionTargets(file) {
  const path = normalizePath(file.path);
  if (!/\.(?:tsx|jsx|ts|js|mjs|cjs|vue|svelte|html?)$/i.test(path)) return [];
  const text = file.text ?? '';
  if (!/<form\b/i.test(text)) return [];
  const isHtml = /\.html?$/i.test(path);
  const source = isHtml ? text : maskJsComments(text);
  const kinds = isHtml ? null : classifyJs(text);
  const results = [];
  const regex = /<form\b/gi;
  let match;
  while ((match = regex.exec(source)) !== null) {
    if (kinds && kinds[match.index] !== JS_CODE) continue;
    const tagEnd = findTagEnd(source, match.index);
    if (tagEnd === -1) continue;
    const tag = source.slice(match.index, tagEnd + 1);
    const actionMatch = tag.match(/\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|\{\s*(?:"([^"]*)"|'([^']*)'|`([^`]*)`)\s*\})/);
    if (!actionMatch) continue;
    const rawAction = actionMatch[1] ?? actionMatch[2] ?? actionMatch[3] ?? actionMatch[4] ?? actionMatch[5] ?? '';
    const target = analyzeTargetLiteral(rawAction, { template: actionMatch[5] !== undefined });
    if (!target) continue;
    const method = (tag.match(/\bmethod\s*=\s*["']?([A-Za-z]+)["']?/)?.[1] ?? 'GET').toUpperCase();
    const info = lineInfo(text, match.index);
    results.push({
      ...target,
      method,
      index: match.index,
      line: info.line,
      filePath: path,
      kind: 'form',
      snippet: clampText(info.text.trim(), 240),
    });
  }
  return results;
}

function extractFetchTargets(file) {
  const path = normalizePath(file.path);
  if (!/\.(?:[cm]?[jt]sx?)$/i.test(path)) return [];
  const original = file.text ?? '';
  if (!/\bfetch\s*\(/.test(original)) return [];
  const source = maskJsComments(original);
  const results = [];
  const regex = /\bfetch\s*\(/g;
  let match;
  while ((match = regex.exec(source)) !== null) {
    const openParen = match.index + match[0].length - 1;
    const closeParen = findMatching(source, openParen, '(', ')');
    if (closeParen === -1) continue;
    const args = splitTopLevel(source.slice(openParen + 1, closeParen), ',');
    const firstArg = (args[0] ?? '').trim();
    if (!firstArg) continue;
    const target = parseFetchTargetExpression(firstArg);
    if (!target) continue;
    const callText = source.slice(match.index, closeParen + 1);
    const method = (callText.match(/method\s*:\s*['"`]([A-Za-z]+)['"`]/)?.[1] ?? 'GET').toUpperCase();
    const info = lineInfo(original, match.index);
    results.push({
      ...target,
      method,
      index: match.index,
      line: info.line,
      filePath: path,
      kind: 'fetch',
      snippet: clampText(info.text.trim(), 240),
    });
  }
  return results;
}

function missingRouteSuggestion(target) {
  const parts = target.segments.map((segment, index) => (segment.type === 'static' ? segment.value : `[${index === target.segments.length - 1 ? 'id' : `param${index}`}]`));
  const routeFile = `app/${parts.join('/')}/route.ts`;
  const method = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(target.method) ? target.method : 'POST';
  const needsBody = ['POST', 'PUT', 'PATCH'].includes(method);
  const handler = needsBody
    ? `export async function ${method}(request: Request) {\n  const data = await request.json();\n  // Validate the fields, save or send them, and return an error status on failure.\n  return NextResponse.json({ ok: true });\n}`
    : `export async function ${method}() {\n  // Load what this endpoint should return.\n  return NextResponse.json({ ok: true });\n}`;
  return { routeFile, code: `// ${routeFile}\nimport { NextResponse } from "next/server";\n\n${handler}` };
}

function makeMissingRouteFinding(target, routeSuggestion) {
  const isForm = target.kind === 'form';
  const display = target.display;
  const subject = isForm
    ? `The <form> at \`${target.filePath}:${target.line}\``
    : `The fetch call at \`${target.filePath}:${target.line}\``;
  const action = isForm
    ? `submits with ${target.method} to \`${display}\``
    : `sends a ${target.method} request to \`${display}\``;
  return findingBase({
    id: `forms-missing-route-${shortHash(`${target.filePath}:${target.index}:${target.method}:${display}`)}`,
    category: 'forms',
    severity: 'high',
    title: `Nothing handles ${display} — this ${isForm ? 'form' : 'request'} will 404`,
    what: `${subject} ${action}, but we read every App Router, Pages API, Express, FastAPI, and Flask route in the repo and found none that matches \`${display}\`.`,
    why: isForm
      ? 'The browser gets a 404 (or a static host’s HTML fallback page) when the form is submitted. The visitor thinks they signed up or sent a message, but nothing reaches your backend or inbox.'
      : 'Every call to this URL gets a 404, so this part of the page cannot load data or save anything. If the caller shows a success message without checking `response.ok`, nobody notices until a customer complains.',
    fix: `Create the matching API route (for example \`${routeSuggestion.routeFile}\`) or point this ${isForm ? 'form' : 'fetch call'} at an existing \`/api/...\` route. Keep the URL relative so it always calls the same origin that served the page.`,
    fixCode: routeSuggestion.code,
    fixLanguage: 'ts',
    evidence: { file: target.filePath, line: target.line, snippet: target.snippet },
    confidence: 'high',
  });
}

const LOCAL_URL_PATTERN = /\bhttps?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d{2,5})?(?![\w.-])(?:\/[^\s'"`<>)}\]]*)?/gi;
const DEV_ONLY_FILE = /(?:^|\/)(?:scripts?|tools?|dev|\.storybook|\.github)\/|(?:^|\/)(?:next|vite|vitest|jest|webpack|rollup|esbuild|playwright|cypress|tailwind|postcss|eslint|prettier|stylelint|storybook|svelte|nuxt|astro|remix|babel|metro)\.config\.[^/]+$|(?:^|\/)(?:setupTests|jest\.setup|vitest\.setup)\.[^/]+$/i;

function classifyLocalUrl(context) {
  if (/(?:success_url|successUrl|cancel_url|cancelUrl|return_url|returnUrl|redirect_uri|redirectUri|redirectUrl|failure_url|after_?payment|stripe|checkout|paypal|billing)/i.test(context)) return 'redirect';
  if (/(?:allowedOrigins|allow_?origins?|allowOrigin|\borigin\s*:|cors|Access-Control-Allow-Origin|trustedOrigins|allowed-origins)/i.test(context)) return 'cors';
  if (/(?:api[_-]?base|base[_-]?url|backend|api[_-]?url|next_public_api|vite_api|server[_-]?url|endpoint|baseUrl|apiUrl|serverUrl|fetch\s*\(|axios|\.get\s*\(|\.post\s*\()/i.test(context)) return 'api';
  return 'generic';
}

function makeLocalhostFinding({ url, kind, filePath, line, snippet, isFallback }) {
  const where = `\`${filePath}:${line}\``;
  let title;
  let what;
  let why;
  let fix;
  let fixCode;
  if (kind === 'redirect') {
    title = `A redirect URL still points to ${url}`;
    what = `In ${where}, a payment or redirect URL is still set to \`${url}\`. Once this code runs in production, customers are sent to an address on their own machine after paying or signing in.`;
    why = 'The customer lands on a browser error page instead of your thank-you page. Payment providers also reject or fall back on redirect URLs that are not on your live domain, so checkout can fail before it starts.';
    fix = 'Read the success, cancel, and return URLs from an environment variable set to your real HTTPS domain, and update the redirect URLs saved in your payment provider’s dashboard to match.';
    fixCode = `// Set this in your host's environment settings for production\n// NEXT_PUBLIC_SITE_URL=https://yourdomain.com\nconst siteUrl = process.env.NEXT_PUBLIC_SITE_URL;\nif (!siteUrl) throw new Error("NEXT_PUBLIC_SITE_URL is not set");\n\nconst session = await stripe.checkout.sessions.create({\n  // ...\n  success_url: \`\${siteUrl}/thank-you\`,\n  cancel_url: \`\${siteUrl}/pricing\`,\n});`;
  } else if (kind === 'cors') {
    title = `Your CORS settings still trust ${url}`;
    what = `In ${where}, an allowed origin is still \`${url}\`. Your real site is served from a different origin, so production browser requests either fail CORS or this dev origin is left in a production allowlist.`;
    why = 'Browsers only allow cross-origin requests from an exact origin on the allowlist. If localhost is the only entry, your live site cannot call the API, and a production API should not trust a localhost origin at all.';
    fix = 'Read allowed origins from an environment variable and list only your real HTTPS domains in production. Keep localhost in local env files only.';
    fixCode = `const allowed = (process.env.ALLOWED_ORIGINS ?? "").split(",").map((origin) => origin.trim()).filter(Boolean);\n// Production env: ALLOWED_ORIGINS=https://yourdomain.com,https://www.yourdomain.com\nif (origin && allowed.includes(origin)) {\n  res.setHeader("Access-Control-Allow-Origin", origin);\n  res.setHeader("Access-Control-Allow-Credentials", "true");\n  res.setHeader("Vary", "Origin");\n}`;
  } else if (kind === 'api') {
    title = `Your app still calls ${url}`;
    what = `In ${where}, the API base URL is still \`${url}\`. Code built for production will send requests to the visitor’s own computer instead of your backend.`;
    why = 'Every signup, login, form submission, or data load that uses this base URL calls localhost and fails on a visitor’s machine. The page often looks like it worked, so the failure is easy to miss until launch day.';
    fix = 'Move the API base URL into an environment variable (for example `NEXT_PUBLIC_API_URL`), set the production value in your host’s settings, and remove localhost from code that ships.';
    fixCode = `// Production host env: NEXT_PUBLIC_API_URL=https://api.yourdomain.com\nconst apiBase = process.env.NEXT_PUBLIC_API_URL;\nif (!apiBase) throw new Error("NEXT_PUBLIC_API_URL is not set");\n\nconst res = await fetch(\`\${apiBase}/api/contact\`, { method: "POST", body });`;
  } else {
    title = 'A localhost URL is hardcoded in your production code';
    what = `In ${where}, the code contains the local development URL \`${url}\`.`;
    why = 'Production visitors do not have your dev server running on their machine, so anything that uses this URL fails or points at the wrong place.';
    fix = 'Read the URL from an environment variable set to your real domain in production, or delete the leftover if nothing uses it.';
    fixCode = '// Production host env: NEXT_PUBLIC_SITE_URL=https://yourdomain.com\nconst siteUrl = process.env.NEXT_PUBLIC_SITE_URL;';
  }
  return findingBase({
    id: `forms-localhost-${shortHash(url.toLowerCase())}`,
    category: 'forms',
    severity: 'high',
    title,
    what,
    why,
    fix,
    fixCode,
    fixLanguage: 'ts',
    evidence: { file: filePath, line, snippet, additionalLocations: [] },
    confidence: isFallback ? 'medium' : 'high',
  });
}

function inspectLocalhostLeftovers(files) {
  const findings = [];
  const seen = new Map();
  let filesScanned = 0;
  for (const file of files) {
    const path = normalizePath(file.path);
    if (file.kind !== 'code' || file.isTest || DEV_ONLY_FILE.test(path)) continue;
    if (!/\.(?:[cm]?[jt]sx?|py|rb|go|php|java|kt)$/i.test(path)) continue;
    const text = file.text ?? '';
    if (!/https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)/i.test(text)) continue;
    filesScanned += 1;
    const isJs = /\.(?:[cm]?[jt]sx?)$/i.test(path);
    const source = isJs ? maskJsComments(text) : text;
    LOCAL_URL_PATTERN.lastIndex = 0;
    let match;
    while ((match = LOCAL_URL_PATTERN.exec(source)) !== null) {
      const rawUrl = match[0].replace(/[.,;:]+$/, '');
      const info = lineInfo(text, match.index);
      const line = info.text;
      if (/^\s*(?:\/\/|\/\*|\*|#)/.test(line)) continue;
      const before = text.slice(info.lineStart, match.index);
      // A startup banner or debug log that prints a localhost address does not
      // make production requests to it.
      if (/\bconsole\.(?:log|info|warn|error|debug)\s*\([^)]*$/.test(before)) continue;
      const context = `${before} ${line}`;
      // Localhost is fine when the branch only runs in development.
      if (/(?:NODE_ENV\s*(?:===?|!==?)\s*['"](?:development|test)['"]|import\.meta\.env\.(?:DEV|MODE)|__DEV__|\bisDev\b|development only|dev only|for local development)/i.test(context)) continue;
      const kind = classifyLocalUrl(context);
      const isFallback = /(?:\|\||\?\?)\s*["'`]?$/.test(before.trimEnd());
      const dedupeKey = rawUrl.toLowerCase();
      if (seen.has(dedupeKey)) {
        const existing = seen.get(dedupeKey);
        const extra = existing?.evidence?.additionalLocations;
        const loc = `${path}:${info.line}`;
        const firstLoc = existing?.evidence ? `${existing.evidence.file}:${existing.evidence.line}` : '';
        if (extra && extra.length < 3 && loc !== firstLoc && !extra.includes(loc)) extra.push(loc);
        continue;
      }
      const finding = makeLocalhostFinding({
        url: rawUrl,
        kind,
        filePath: path,
        line: info.line,
        snippet: clampText(line.trim(), 240),
        isFallback,
      });
      findings.push(finding);
      seen.set(dedupeKey, finding);
      if (findings.length >= 8) break;
    }
    if (findings.length >= 8) break;
  }
  return { findings, filesScanned };
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

export function scanFormsAndWebhooks(files) {
  const usable = files.filter((file) => !file.isTest);
  const findings = [];
  let forms = 0;
  let webhooks = 0;
  let handlersChecked = 0;

  for (const file of usable) {
    const path = normalizePath(file.path);
    const isModelFile = /\.(?:tsx|jsx|vue|svelte|html?)$/i.test(path) || /\.(?:[cm]?[jt]sx?)$/i.test(path);
    if (!isModelFile) continue;

    if (file.kind === 'code' || file.kind === 'html') {
      // Webhooks first.
      const webhookLike = isWebhookPath(path) || /(?:constructEvent|webhooks?\.verify|Webhook\.verify|from\s+['"]svix['"])/i.test(file.text);
      if (isNextAppRoutePath(path)) {
        if (webhookLike) {
          const result = inspectNextAppWebhook(file);
          findings.push(...result.findings);
          webhooks += result.inspected;
        }
      } else if (isNextPagesApiPath(path)) {
        if (webhookLike) {
          const result = inspectNextPagesWebhook(file);
          findings.push(...result.findings);
          webhooks += result.inspected;
        }
      } else {
        const express = inspectExpressWebhooks(file);
        findings.push(...express.findings);
        webhooks += express.inspected;
        const python = inspectPythonWebhooks(file);
        findings.push(...python.findings);
        webhooks += python.inspected;
      }

      // Forms + handlers.
      if (!/\.(?:[cm]?[jt]sx?)$/i.test(path) || /\.(?:tsx|jsx)$/i.test(path) || /\.(?:[cm]?js)$/i.test(path)) {
        const formResult = inspectForms(file);
        forms += formResult.formCount;
        findings.push(...formResult.findings);
      }
      if (/\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(path)) {
        handlersChecked += 1;
        findings.push(...inspectFetchCalls(file));
        findings.push(...inspectUncheckedErrors(file));
        findings.push(...inspectEmptyCatch(file));
      }
    }
  }

  // Route table vs. the /api/... URLs that forms and fetch calls target.
  const routes = collectApiRoutes(files);
  const missingRouteFindings = [];
  const targetsSeen = new Set();
  for (const file of usable) {
    if (file.kind !== 'code' && file.kind !== 'html') continue;
    const targets = [...extractFormActionTargets(file), ...extractFetchTargets(file)];
    for (const target of targets) {
      const key = `${target.filePath}:${target.method}:${target.segments.map((s) => (s.type === 'static' ? s.value : ':')).join('/')}`;
      if (targetsSeen.has(key)) continue;
      targetsSeen.add(key);
      if (routes.some((route) => routeMatchesTarget(target.segments, route.segments))) continue;
      const suggestion = missingRouteSuggestion(target);
      missingRouteFindings.push(makeMissingRouteFinding(target, suggestion));
    }
  }
  findings.push(...missingRouteFindings);

  const localhost = inspectLocalhostLeftovers(usable);
  findings.push(...localhost.findings);

  // De-duplicate by id, then sort critical first.
  const seen = new Set();
  const unique = findings.filter((finding) => {
    if (seen.has(finding.id)) return false;
    seen.add(finding.id);
    return true;
  });

  return {
    findings: unique,
    stats: {
      forms,
      webhooks,
      filesChecked: handlersChecked,
      apiRoutesFound: routes.length,
      missingRoutes: missingRouteFindings.length,
      localhostLeftovers: localhost.findings.length,
    },
  };
}
