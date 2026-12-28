import { JS_CODE, classifyJs, clampText, findingBase, hashValue, isEnvReferenceAt, lineInfo, maskSecret, normalizePath, snippetAround } from './utils.js';

// ---------------------------------------------------------------------------
// Provider-specific patterns. These are deliberately strict: a false alarm
// erodes trust faster than a missed finding helps.
// ---------------------------------------------------------------------------

const PROVIDER_RULES = [
  {
    id: 'private-key',
    label: 'a private key',
    severity: 'critical',
    kind: 'private-key',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
    why: 'A private key is the master credential for a server, certificate, or signing identity. Once it has been pushed, anyone who can read the repo or bundle can impersonate whatever it protects.',
    fix: 'Revoke or rotate this key pair now. Delete the key from the repo, purge it from history if the repo is public, and store the replacement in your host’s secret manager.',
    fixLanguage: 'bash',
    fixCode: '# 1. Rotate the key with your provider or regenerate the pair\n# 2. Keep the new key outside the repo, injected at runtime\n# e.g. an SSH deploy key or signing key stored in your host’s secret manager\n# 3. Never commit the replacement',
  },
  {
    id: 'db-url',
    label: 'a database URL with a password',
    severity: 'critical',
    kind: 'database',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql):\/\/[^\s'"`<>]+:[^\s'"`<>@]+@[^\s'"`<>]+/gi,
    why: 'That URL includes the database password. Anyone who finds it can connect straight to your data and skip your app, your login screen, and every permission check inside it.',
    fix: 'Rotate the database password right now. Move the connection string into a server-only environment variable and, if your database host supports it, restrict network access to your app.',
    fixLanguage: 'bash',
    fixCode: '# .env.local — server only (never commit this file)\nDATABASE_URL="postgres://app_user:new_password@db.host/provider?sslmode=require"',
  },
  {
    id: 'stripe-live',
    label: 'a Stripe live secret key',
    severity: 'critical',
    kind: 'api-key',
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z_]{24,}\b/g,
    dynamicLabel(value, context) {
      if (/clerk/i.test(context)) return 'a Clerk live secret key';
      if (/^rk_live_/.test(value)) return 'a Stripe live restricted key';
      if (/^sk_live_51/.test(value) || /stripe/i.test(context)) return 'a Stripe live secret key';
      return 'a live secret key (sk_live_… or rk_live_…)';
    },
    why: 'With a live secret key, someone can move money, issue refunds, read customer details, or change your account settings. For Stripe keys, that means real charges on your real account.',
    fix: 'Revoke this key in your provider dashboard now and create a replacement. Store the new key in a server-only environment variable and only call the provider from a server route or edge function. Deleting the line is not enough once the key has been public.',
    fixLanguage: 'ts',
    fixCode: '// .env.local — server only, never NEXT_PUBLIC_ or VITE_\n// STRIPE_SECRET_KEY=sk_live_the_new_key\n\n// app/api/checkout/route.ts\nimport Stripe from "stripe";\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!); // stays on the server',
  },
  {
    id: 'anthropic-key',
    label: 'an Anthropic API key',
    severity: 'high',
    kind: 'api-key',
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{40,}\b/g,
    why: 'Anyone who finds this key can send requests on your Anthropic account and run up your bill until you notice.',
    fix: 'Revoke the key in the Anthropic Console, create a new one, and keep it in a server-only environment variable. Proxy model calls through your own backend instead of calling Anthropic from the browser.',
  },
  {
    id: 'openai-key',
    label: 'an OpenAI API key',
    severity: 'high',
    kind: 'api-key',
    regex: /\b(?:sk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{30,}|sk-[A-Za-z0-9]{40,})\b/g,
    why: 'Anyone who finds this key can make requests on your OpenAI account. They can burn through your credits, hit rate limits, and rack up a bill in your name.',
    fix: 'Revoke the key at platform.openai.com/api-keys, create a new one, and store it in a server-only environment variable. Call OpenAI from a server route or edge function—not from the browser.',
  },
  {
    id: 'github-token',
    label: 'a GitHub access token',
    severity: 'high',
    kind: 'token',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/g,
    why: 'This token can read—and possibly push to—repositories it was granted access to. If it belongs to a bot or CI account, the blast radius may include every repo that account can see.',
    fix: 'Revoke the token in GitHub → Settings → Developer settings, then issue a new one with the smallest scope you need. Store it as a secret in your CI or host, never in source.',
  },
  {
    id: 'aws-access-key',
    label: 'an AWS access key ID',
    severity: 'high',
    kind: 'token',
    regex: /\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g,
    why: 'An AWS access key ID can be paired with a secret key to control cloud resources and spend money. If the matching secret is anywhere nearby, assume the account is reachable.',
    fix: 'Deactivate the access key in AWS IAM immediately and create a replacement. Prefer short-lived IAM roles for your app, and never commit `AWS_SECRET_ACCESS_KEY` alongside it.',
  },
  {
    id: 'google-api-key',
    label: 'a Google API key',
    severity: 'high',
    kind: 'api-key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    why: 'This key can call Google APIs billed to your project. Unless it is tightly restricted, someone can use your quota or run up charges.',
    fix: 'Regenerate the key in Google Cloud Console and add application + API restrictions to the new one. Keep unrestricted server keys out of browser code.',
  },
  {
    id: 'google-oauth-secret',
    label: 'a Google OAuth client secret',
    severity: 'high',
    kind: 'api-key',
    regex: /\bGOCSPX-[A-Za-z0-9_-]{20,}\b/g,
    why: 'A leaked OAuth client secret can let someone impersonate your app during sign-in and trick users into consenting to the wrong flow.',
    fix: 'Reset the client secret in Google Cloud Console, update your server environment variable, and keep the new secret on the server only.',
  },
  {
    id: 'slack-token',
    label: 'a Slack token',
    severity: 'high',
    kind: 'token',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    why: 'A Slack token can read messages, post as your app, or change workspace settings depending on its scopes.',
    fix: 'Revoke the token in your Slack app settings, reinstall the app if needed, and move the replacement token into a server-side secret store.',
  },
  {
    id: 'slack-webhook',
    label: 'a Slack webhook URL',
    severity: 'medium',
    kind: 'webhook-secret',
    regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{16,}/g,
    why: 'Anyone with this URL can post messages into your Slack workspace. That is a phishing and spam vector, and it tells strangers your workspace exists.',
    fix: 'Delete the incoming webhook in Slack and create a new one. Call the new URL from a server route so the URL is never shipped to browsers.',
  },
  {
    id: 'twilio-key',
    label: 'a Twilio API key',
    severity: 'high',
    kind: 'api-key',
    regex: /\bSK[0-9a-f]{32}\b/g,
    requiresContext: /twilio/i,
    why: 'A Twilio key can send texts and calls billed to your account, which can be abused for smishing and huge overage charges.',
    fix: 'Delete the key in Twilio Console and create a new one. Keep it in a server-only environment variable and rotate any auth token that was stored beside it.',
  },
  {
    id: 'sendgrid-key',
    label: 'a SendGrid API key',
    severity: 'high',
    kind: 'api-key',
    regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    why: 'Someone with this key can send email from your domain. That can damage your sender reputation and get your transactional email blocked right after launch.',
    fix: 'Delete the key in SendGrid and create a restricted replacement with only “Mail Send” permission. Store it server-side only.',
  },
  {
    id: 'resend-key',
    label: 'a Resend API key',
    severity: 'high',
    kind: 'api-key',
    regex: /\bre_[A-Za-z0-9]{24,}\b/g,
    requiresContext: /resend|email/i,
    why: 'Anyone with this key can send email from your verified domain, burn your sending quota, and harm your deliverability.',
    fix: 'Revoke the key in Resend, create a new one with sending-only access, and keep it in a server-only environment variable.',
  },
  {
    id: 'supabase-secret-key',
    label: 'a Supabase service-role key',
    severity: 'critical',
    kind: 'database',
    regex: /\bsb_secret_[A-Za-z0-9_-]{20,}\b/g,
    why: 'The Supabase service-role key bypasses Row Level Security. Anyone holding it can read, change, or delete every row in your database.',
    fix: 'Rotate the key in Supabase → Project Settings → API now. Use the service-role key only inside server code, never in a browser bundle or a NEXT_PUBLIC_ variable.',
    fixLanguage: 'ts',
    fixCode: '// Server-only client. Never import this into a Client Component.\nimport { createClient } from "@supabase/supabase-js";\n\nconst admin = createClient(\n  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n  process.env.SUPABASE_SERVICE_ROLE_KEY!, // no NEXT_PUBLIC_ prefix\n);',
  },
  {
    id: 'stripe-webhook-secret',
    label: 'a Stripe webhook signing secret',
    severity: 'high',
    kind: 'webhook-secret',
    regex: /\bwhsec_[A-Za-z0-9]{24,}\b/g,
    why: 'Anyone with this secret can sign fake webhook events. If your handler trusts them, they can mark unpaid orders as paid or trigger other privileged actions.',
    fix: 'Roll the webhook signing secret in Stripe → Developers → Webhooks, then update the server env var. Verify every event with the raw request body before doing any work.',
  },
  {
    id: 'huggingface-token',
    label: 'a Hugging Face token',
    severity: 'high',
    kind: 'token',
    regex: /\bhf_[A-Za-z0-9]{30,}\b/g,
    why: 'This token can use your Hugging Face quota and access private models or datasets tied to your account.',
    fix: 'Revoke the token in Hugging Face settings, create a fine-grained replacement, and store it server-side.',
  },
  {
    id: 'groq-key',
    label: 'a Groq API key',
    severity: 'high',
    kind: 'api-key',
    regex: /\bgsk_[A-Za-z0-9]{40,}\b/g,
    why: 'Anyone with this key can make inference calls billed to your Groq account.',
    fix: 'Revoke the key in Groq Cloud, create a new one, and keep it in a server-only environment variable.',
  },
  {
    id: 'telegram-bot-token',
    label: 'a Telegram bot token',
    severity: 'high',
    kind: 'token',
    regex: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g,
    why: 'This token controls your Telegram bot: someone could read its messages, send messages as it, or delete its webhook.',
    fix: 'Revoke the token with @BotFather (/revoke), update your server env var, and set a new webhook secret.',
  },
  {
    id: 'notion-token',
    label: 'a Notion integration token',
    severity: 'high',
    kind: 'token',
    regex: /\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b/g,
    why: 'This token can read and edit every Notion page your integration has been shared with.',
    fix: 'Delete the integration token in Notion, create a new one, and store it in a server-side secret manager.',
  },
  {
    id: 'airtable-token',
    label: 'an Airtable personal access token',
    severity: 'high',
    kind: 'token',
    regex: /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b/g,
    why: 'This token can read and write every Airtable base it has scopes for, including customer data.',
    fix: 'Revoke the token in Airtable, create a scoped replacement, and keep it server-side.',
  },
  {
    id: 'npm-token',
    label: 'an npm access token',
    severity: 'high',
    kind: 'token',
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
    why: 'An npm token can publish packages under your account. If you maintain a package others install, that is a supply-chain risk, not just a billing one.',
    fix: 'Revoke the token at npmjs.com → Access Tokens, create a granular replacement, and store it in CI secrets.',
  },
  {
    id: 'url-credentials',
    label: 'a URL with an embedded password',
    severity: 'high',
    kind: 'token',
    regex: /\bhttps?:\/\/[^:\s/@'"`]+:[^@\s/'"`]+@[^\s'"`<>]+/gi,
    why: 'The password is part of the URL, so it leaks anywhere the URL is logged, copied, or committed. Logs and error trackers love to record full URLs.',
    fix: 'Change that password, then pass the credential in an Authorization header or environment variable instead of embedding it in the URL.',
  },
];

const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function shannonEntropy(value) {
  const counts = new Map();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PUBLIC_ENV_PREFIX = /^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|VUE_APP_|GATSBY_|EXPO_PUBLIC_)/;
const PLACEHOLDER_WORDS = /(your[_-]?|example|sample|placeholder|change[_-]?me|replace[_-]?me|insert[_-]?|dummy|fake|mock|redacted|not[_-]?a[_-]?real|todo|xxxx|new[_-]?(?:password|passwd|secret|token|key)|\.\.\.|…)/i;

function hasPublicPrefixOnLine(line) {
  const match = line.match(/\b([A-Z][A-Z0-9_]{5,})\s*[:=]/);
  return Boolean(match && PUBLIC_ENV_PREFIX.test(match[1]));
}

export function looksLikePlaceholder(value, key = '') {
  const v = String(value ?? '').trim();
  if (!v) return true;
  if (/^(sk_test_|rk_test_|pk_test_|pk_live_)/.test(v)) return true;
  if (/^eyJ/.test(v)) return true; // JWTs are judged by their payload, not by generic rules
  if (PLACEHOLDER_WORDS.test(v)) return true;
  if (/^[<\[{($%]/.test(v)) return true;
  if (/^(?:process\.env|import\.meta\.env|os\.environ|env\.|secrets\.|config\.|\$\{?)/.test(v)) return true;
  if (/^(?:true|false|null|undefined|none|nan)$/i.test(v)) return true;
  if (/^(?:\/|\.\/|\.\.\/)/.test(v)) return true;
  if (/^https?:\/\//i.test(v)) return !/https?:\/\/[^:@/\s]+:[^@/\s]+@/i.test(v);
  if (/^[A-Z0-9_]+$/.test(v) && v.length < 24) return true;
  if (/^(.)\1+$/.test(v)) return true;
  if (/(?:secret|password|token|apikey|api_key)/i.test(key) && /(?:placeholder|example|sample|dummy|fake|your|todo)/i.test(v)) return true;
  return false;
}

// Names that are meant to be public even behind a public env prefix.
const PUBLIC_SAFE_ENV_NAME = /(?:^|_)(?:ANON_KEY|PUBLISHABLE(?:_KEY)?|PUBLIC_KEY|PK(?:_LIVE|_TEST)?|CLIENT_ID|(?:APP|SITE|PROJECT|TENANT|ORGANIZATION|ORG|USER|ACCOUNT)_ID|(?:APP|SITE|PRODUCT|COMPANY|PROJECT|BRAND|TENANT)_NAME|(?:SITE|APP|PAGE|META)_(?:TITLE|DESCRIPTION)|URL|URI|ENDPOINT|HOST|DOMAIN|HOSTNAME|ORIGIN|EMAIL|PHONE|ADDRESS|ENV|ENVIRONMENT|VERSION|DEBUG|REGION|LOCALE|LANGUAGE|CURRENCY|TIMEZONE|THEME|PORT|PATH|CDN_URL|ASSET_PREFIX|AUTH_DOMAIN|STORAGE_BUCKET|MESSAGING_SENDER_ID|MEASUREMENT_ID|FIREBASE_API_KEY|FIREBASE_APP_ID|MAPS_(?:API_)?KEY|RECAPTCHA_SITE_KEY|MAPBOX_(?:ACCESS_)?TOKEN|POSTHOG_(?:PROJECT_)?(?:API_)?KEY|SENTRY_DSN)$/;

// A remainder that says "this value is a credential, not public config".
const SECRET_ENV_NAME = /(?:^|_)(?:SECRET|SECRETS|PRIVATE|SERVICE_ROLE|SERVICE_KEY|API_KEY|APIKEY|ACCESS_KEY|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|ID_TOKEN|BEARER_TOKEN|TOKEN|PASSWORD|PASSWD|PWD|SIGNING_KEY|WEBHOOK_SECRET|ENCRYPTION_KEY|CLIENT_SECRET|CREDENTIALS?|DATABASE_URL|DB_URL|REDIS_URL|MONGO(?:DB)?_URL|CONNECTION_STRING|DSN|MASTER_KEY|ADMIN_KEY|ADMIN_SECRET|LICENSE_KEY|OAUTH_SECRET)(?:_|$)/;

const PUBLIC_NAME_REGEX = /\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|VUE_APP_|GATSBY_|EXPO_PUBLIC_)[A-Z0-9_]{3,})\b/g;

/**
 * True when an env var name carries a public build prefix (NEXT_PUBLIC_, VITE_, ...)
 * and the rest of the name says it holds a secret. Legitimately public values
 * (Supabase anon key, publishable keys, URLs, site names, Firebase web config)
 * are excluded.
 */
export function isPublicPrefixSecretName(name) {
  const upper = String(name ?? '').trim().replace(/^["']|["']$/g, '').toUpperCase();
  const prefix = upper.match(PUBLIC_ENV_PREFIX);
  if (!prefix) return false;
  const rest = upper.slice(prefix[0].length);
  if (!rest || rest.length < 3) return false;
  // A database/connection URL can carry a password even though its name ends in URL.
  if (/(?:^|_)(?:DATABASE_URL|DB_URL|REDIS_URL|MONGO(?:DB)?_URL|CONNECTION_STRING)$/.test(rest)) return true;
  if (PUBLIC_SAFE_ENV_NAME.test(rest)) return false;
  return SECRET_ENV_NAME.test(rest);
}

const ENV_TEMPLATE_PARTS = /^(?:example|sample|template|dist|distrib|defaults?|schema|mock|fake)$/;

function isCommittedEnvFile(file) {
  if (!file || file.live) return false;
  const rawPath = String(file.path ?? '');
  if (!rawPath || /^[a-z][a-z0-9+.-]*:\/\//i.test(rawPath)) return false; // live URLs passed by the live scanner
  const normalized = normalizePath(rawPath);
  const base = (normalized.split('/').pop() ?? '').toLowerCase();
  if (!/^\.env(?:\.|$)/.test(base)) return false;
  const suffix = base.slice(4).replace(/^\./, '');
  if (!suffix) return true;
  return !suffix.split('.').some((part) => ENV_TEMPLATE_PARTS.test(part));
}

/** Parse KEY=value lines from an env file, preserving enough to check placeholders. */
export function parseEnvVariables(text) {
  const vars = [];
  const lines = String(text ?? '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!match) continue;
    let value = match[2].trim();
    if (/^(['"])[\s\S]*\1$/.test(value)) value = value.slice(1, -1);
    vars.push({ key: match[1], value, line: i + 1 });
  }
  return vars;
}

function globToRegExp(glob) {
  let out = '';
  for (let i = 0; i < glob.length; i += 1) {
    const ch = glob[i];
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        i += 1;
        if (glob[i + 1] === '/') {
          i += 1;
          out += '(?:.*/)?';
        } else {
          out += '.*';
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else {
      out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${out}$`);
}

/**
 * Does any .gitignore in the repo ignore this env file name (for example `.env`)?
 * Handles comments, blank lines, negation, leading slashes, and simple globs.
 */
export function gitignoreCoversEnv(files, fileName = '.env') {
  const name = String(fileName ?? '').replace(/^.*\//, '');
  let covered = false;
  for (const file of files ?? []) {
    if (!file || !file.text) continue;
    const normalized = normalizePath(file.path ?? '');
    if ((normalized.split('/').pop() ?? '') !== '.gitignore') continue;
    for (const rawLine of String(file.text).split(/\r?\n/)) {
      let line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      let negated = false;
      if (line.startsWith('!')) {
        negated = true;
        line = line.slice(1).trim();
      }
      if (!line || line.endsWith('/')) continue;
      line = line.replace(/\\/g, '/').replace(/^\/+/, '');
      const hasSlash = line.includes('/');
      if (hasSlash && !line.startsWith('**/')) continue; // path-specific rule cannot match a bare file name at the root
      if (globToRegExp(line).test(name)) covered = !negated;
    }
  }
  return covered;
}

function publicNameEvidence(text, index, name) {
  const info = lineInfo(text, index);
  const envAssign = info.text.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
  if (envAssign && envAssign[1].toUpperCase() === name.toUpperCase()) {
    return { line: info.line, snippet: envAssign[2].trim() ? `${envAssign[1]}=••••••••` : `${envAssign[1]}=` };
  }
  const sliceFrom = Math.max(info.lineStart, index - 120);
  const sliceTo = Math.min(info.lineEnd, index + name.length + 120);
  let raw = text.slice(sliceFrom, sliceTo).replace(/\s+/g, ' ').trim();
  // Never print a long value sitting next to the name on the same line.
  raw = raw.replace(/(["'`])([^"'`\r\n]{12,220})\1/g, (_, quote, value) => `${quote}${maskSecret(value)}${quote}`);
  return { line: info.line, snippet: clampText(raw, 300) };
}

function inspectPublicEnvNames(file, ctx) {
  if (file.live || file.inline) return;
  const kind = file.kind ?? 'other';
  if (kind === 'doc' || kind === 'json' || kind === 'prisma' || kind === 'sql') return;
  const text = file.text ?? '';
  if (!/(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|VUE_APP_|GATSBY_|EXPO_PUBLIC_)/.test(text)) return;
  if (text.split('\n').slice(0, 40).some((line) => line.length > 4000)) return;
  const isJs = /\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(normalizePath(file.path));
  const kinds = isJs ? classifyJs(text) : null;
  const rawPath = normalizePath(file.path);
  const isEnvFile = kind === 'env' || /(^|\/)\.env(?:\.|$)/i.test(rawPath);
  PUBLIC_NAME_REGEX.lastIndex = 0;
  let match;
  while ((match = PUBLIC_NAME_REGEX.exec(text)) !== null) {
    const name = match[1];
    if (!isPublicPrefixSecretName(name)) continue;
    const info = lineInfo(text, match.index);
    if (/^(?:\/\/|\/\*|\*|#|<!--)/.test(info.text.trim())) continue;
    if (isEnvFile) {
      // Only an assignment in an env file defines the variable; prose/comments do not.
      if (!new RegExp(`^\\s*(?:export\\s+)?${name}\\s*=`).test(info.text)) continue;
    } else if (isJs) {
      if (kinds[match.index] !== JS_CODE || !isEnvReferenceAt(text, match.index, kinds)) continue;
    } else if (!isEnvReferenceAt(text, match.index, null)) {
      continue;
    }
    const dedupeKey = `public-name:${name}`;
    const loc = `${file.path}:${info.line}`;
    if (ctx.seen.has(dedupeKey)) {
      const existing = ctx.seen.get(dedupeKey);
      const extra = existing?.evidence?.additionalLocations;
      const firstLoc = existing?.evidence ? `${existing.evidence.file}:${existing.evidence.line}` : '';
      if (extra && extra.length < 3 && loc !== firstLoc && !extra.includes(loc)) extra.push(loc);
      continue;
    }
    const prefix = name.match(PUBLIC_ENV_PREFIX)?.[0] ?? '';
    const serverName = name.slice(prefix.length);
    const { line, snippet } = publicNameEvidence(text, match.index, name);
    const finding = findingBase({
      id: `keys-public-env-name-${hashValue(name)}`,
      category: 'keys',
      severity: 'critical',
      title: `Your public env var ${name} is named like a secret`,
      what: `\`${name}\` appears at \`${file.path}:${line}\`. Any variable with a public prefix is inlined into the JavaScript bundle when your app is built, so its value is readable by every visitor — even if no value is stored in this repo.`,
      why: 'The name says this value is a credential (a key, token, password, or service-role secret). If it is set in production, it ships to the browser; anyone can copy it from View Source and use it on your account.',
      fix: `Remove the public prefix and use a server-only name such as \`${serverName}\`. Read it only in server routes or server actions. If \`${name}\` was ever set to a real secret and deployed, rotate that secret now.`,
      fixCode: `# .env.local — server only, never shipped to the browser\n${serverName}=your_new_secret_from_provider\n\n// app/api/example/route.ts — read it on the server only\nconst key = process.env.${serverName};`,
      fixLanguage: 'bash',
      evidence: { file: file.path, line, snippet, additionalLocations: [] },
      confidence: 'high',
    });
    ctx.findings.push(finding);
    ctx.seen.set(dedupeKey, finding);
  }
}

function inspectCommittedEnvFile(file, ctx) {
  if (file.isTest || !isCommittedEnvFile(file)) return;
  const normalized = normalizePath(file.path);
  const base = normalized.split('/').pop() ?? '.env';
  const dedupeKey = `committed-env:${normalized.toLowerCase()}`;
  if (ctx.seen.has(dedupeKey)) return;
  const vars = parseEnvVariables(file.text ?? '');
  const secretVars = vars.filter((v) => isSecretKeyName(v.key) && v.value && !looksLikePlaceholder(v.value, v.key));
  const secretNames = [...new Set(secretVars.map((v) => v.key))];
  const covered = gitignoreCoversEnv(ctx.files ?? [file], base);
  const listed = secretNames.slice(0, 4).join(', ');
  const more = secretNames.length > 4 ? ', …' : '';
  const variableCount = vars.length;
  const variableWord = variableCount === 1 ? 'variable' : 'variables';
  const snippet = secretNames.length > 0
    ? `${base} · ${variableCount} ${variableWord} defined (${listed}${more}) · values hidden`
    : `${base} · ${variableCount} ${variableWord} defined · values hidden`;
  const severity = secretNames.length > 0 ? 'critical' : 'high';
  const hasSecrets = secretNames.length > 0;
  const what = `We found a committed \`${base}\` file at \`${normalized}\`${hasSecrets ? ` with ${secretNames.length === 1 ? 'a secret-looking variable' : `${secretNames.length} secret-looking variables`} (${listed}${more})` : ` (${variableCount} ${variableWord})`}. Values are never copied into this report. ${covered ? `Your \`.gitignore\` lists \`.env\`, so the rule was probably added after the file was committed.` : `Your \`.gitignore\` does not cover \`${base}\`, so it can be committed again.`}`;
  const finding = findingBase({
    id: `keys-committed-env-${hashValue(normalized.toLowerCase())}`,
    category: 'keys',
    severity,
    title: `Your ${base} file is committed to the repository`,
    what,
    why: 'Environment files hold the keys to everything: database passwords, payment secrets, and email providers. Every clone, backup, CI log, and anyone who can read the repo can open it — and deleting the file later does not remove it from git history.',
    fix: `Treat every value in \`${base}\` as exposed: rotate each real secret with its provider first. Then stop tracking the file, add \`${base}\` (and \`.env\`) to \`.gitignore\`, commit a \`.env.example\` with empty placeholders, and purge the file from git history.`,
    fixCode: `# 1. Stop tracking the file (keep your local copy)\ngit rm --cached ${base}\nprintf '\\n.env\\n.env.*\\n!.env.example\\n' >> .gitignore\ngit commit -m "Stop tracking ${base}"\n\n# 2. If this repo is public or the file was ever pushed, rotate every secret in it.\n# 3. Purge it from history (for example with git-filter-repo):\ngit filter-repo --path ${base} --invert-paths`,
    fixLanguage: 'bash',
    evidence: { file: normalized, line: 1, snippet: clampText(snippet, 300), additionalLocations: [] },
    confidence: 'high',
  });
  ctx.findings.push(finding);
  ctx.seen.set(dedupeKey, finding);
}

export function isSecretKeyName(key) {
  const k = String(key ?? '').replace(/^["']|["']$/g, '');
  if (!k || /(?:placeholder|example|sample|dummy|fake|regex|pattern|hint|label|description|message|error|title|header|prefix|suffix|name$)/i.test(k)) {
    // Still allow env-style names like STRIPE_SECRET_KEY; only skip obvious metadata keys below.
    const upper = k.toUpperCase();
    const strongEnv = /(^|_)(SECRET|SECRETS|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|REFRESH_?TOKEN|CLIENT_?SECRET|SIGNING_?KEY|ENCRYPTION_?KEY|WEBHOOK_?SECRET|SERVICE_?ROLE_?KEY|CREDENTIALS?|DATABASE_URL|DB_URL|REDIS_URL|MONGO_?URL|DSN)(_|$)/.test(upper);
    if (!strongEnv) return false;
  }
  // env-style names (anything with underscores in the credential word)
  if (/(^|_)(SECRET|SECRETS|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|REFRESH_?TOKEN|CLIENT_?SECRET|SIGNING_?KEY|ENCRYPTION_?KEY|WEBHOOK_?SECRET|SERVICE_?ROLE_?KEY|CREDENTIALS?|DATABASE_URL|DB_URL|REDIS_URL|MONGO_?URL|DSN)(_|$)/i.test(k)) {
    return true;
  }
  // camelCase names
  const camel = /(?:Secret|ApiKey|APIKey|AccessKey|PrivateKey|AuthToken|AccessToken|RefreshToken|Password|Passwd|ClientSecret|SigningKey|EncryptionKey|WebhookSecret|ServiceRoleKey|Credentials?|ConnectionString|DatabaseUrl|DbUrl)$/i;
  if (camel.test(k)) return true;
  if (/(?:secret|password|passwd)/i.test(k) && !/(?:name|label|field|placeholder|hint|header|prefix|length|min|max|regex|pattern|policy|rules?|text|type|title)$/i.test(k)) {
    return true;
  }
  return false;
}

function contextAround(text, match, radius = 80) {
  return text.slice(Math.max(0, match.index - radius), Math.min(text.length, match.index + match[0].length + radius));
}

function strongMatchesForFile(file, text) {
  const matches = [];
  for (const rule of PROVIDER_RULES) {
    if (rule.regex.lastIndex !== 0) rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      if (match[0].length === 0) {
        rule.regex.lastIndex += 1;
        continue;
      }
      const value = match[0];
      if (rule.id === 'db-url') {
        const password = value.match(/:\/\/([^:@/]+):([^@/]+)@/)?.[2] ?? '';
        if (!password || /^(pass|password|passwd|secret|changeme|your[_-]?password|example|postgres|root|admin|user)$/i.test(password) || PLACEHOLDER_WORDS.test(password)) {
          continue;
        }
      }
      if (rule.id === 'url-credentials') {
        const password = value.match(/:\/\/([^:@/\s]+):([^@/\s]+)@/)?.[2] ?? '';
        if (!password || password.length < 4 || PLACEHOLDER_WORDS.test(password)) continue;
      }
      if (rule.id === 'private-key' && /test|example|sample|dummy|fixture/i.test(file.path) && /\.(md|txt|example|sample)$/i.test(file.path)) continue;
      if (rule.requiresContext) {
        const context = contextAround(text, match, 120);
        if (!rule.requiresContext.test(context)) continue;
      }
      if (looksLikePlaceholder(value, '') && rule.id !== 'private-key') continue;
      matches.push({ rule, value, start: match.index, end: match.index + value.length });
    }
  }

  // Supabase / generic service-role JWTs: decode the payload and only flag elevated roles.
  if (JWT_REGEX.lastIndex !== 0) JWT_REGEX.lastIndex = 0;
  let jwt;
  while ((jwt = JWT_REGEX.exec(text)) !== null) {
    try {
      const payloadPart = jwt[0].split('.')[1];
      const decoded = JSON.parse(Buffer.from(payloadPart.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
      if (['service_role', 'supabase_admin'].includes(decoded?.role)) {
        matches.push({
          rule: {
            id: 'supabase-jwt',
            label: 'a Supabase service-role key',
            severity: 'critical',
            kind: 'database',
            why: 'The Supabase service-role key bypasses Row Level Security. Anyone holding it can read, change, or delete every row in your database.',
            fix: 'Rotate the JWT secret in Supabase → Project Settings → API now, then generate a new anon key. Use the service-role key only in server code, never with a NEXT_PUBLIC_ prefix or in the browser.',
            fixLanguage: 'ts',
            fixCode: '// Server-only client. Never import this into a Client Component.\nimport { createClient } from "@supabase/supabase-js";\n\nconst admin = createClient(\n  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n  process.env.SUPABASE_SERVICE_ROLE_KEY!, // no NEXT_PUBLIC_ prefix\n);',
          },
          value: jwt[0],
          start: jwt.index,
          end: jwt.index + jwt[0].length,
        });
      }
    } catch {
      // Not a decodable JWT; ignore.
    }
  }

  matches.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start));
  const accepted = [];
  for (const candidate of matches) {
    const overlaps = accepted.some((existing) => candidate.start < existing.end && candidate.end > existing.start);
    if (!overlaps) accepted.push(candidate);
  }
  return accepted;
}

function redactEvidence(windowText, values) {
  let out = windowText;
  for (const value of values.filter(Boolean).sort((a, b) => b.length - a.length)) {
    if (!value) continue;
    out = out.split(value).join(maskSecret(value));
  }
  // Belt and braces: mask anything that still looks like a credential.
  out = out.replace(JWT_REGEX, (m) => maskSecret(m));
  for (const rule of PROVIDER_RULES) {
    if (rule.id === 'url-credentials') continue;
    out = out.replace(rule.regex, (m) => maskSecret(m));
  }
  return out;
}

function evidenceWindow(text, start, end, extraValues = []) {
  const info = lineInfo(text, start);
  let rawLine = info.text;
  let snippet;
  if (rawLine.length <= 420) {
    snippet = clampText(rawLine, 360);
  } else {
    const from = Math.max(info.lineStart, start - 150);
    const to = Math.min(info.lineEnd, end + 120);
    snippet = `${from > info.lineStart ? '…' : ''}${text.slice(from, to).replace(/\s+/g, ' ')}${to < info.lineEnd ? '…' : ''}`;
  }
  // Use a raw slice around the match (not the flattened display) so masking is exact.
  const sliceFrom = Math.max(info.lineStart, start - 160);
  const sliceTo = Math.min(info.lineEnd, end + 130);
  let redactSource = text.slice(sliceFrom, sliceTo).replace(/\s+/g, ' ');
  redactSource = `${sliceFrom > info.lineStart ? '…' : ''}${redactSource}${sliceTo < info.lineEnd ? '…' : ''}`;
  const masked = redactEvidence(redactSource, extraValues);
  return {
    line: info.line,
    snippet: masked.trim().slice(0, 380),
    rawLineCleaned: rawLine.trim().slice(0, 500),
  };
}

function exposureFor(file) {
  if (file.live) return { clientExposed: true, exposure: 'That file is served to every visitor, so anyone can read it with View Source or DevTools.' };
  const normalized = normalizePath(file.path);
  const inPublicDir = /(^|\/)(public|static)\//i.test(normalized) && /\.(?:[cm]?js|html?|json)$/i.test(normalized);
  const useClient = /^\s*['"]use client['"]/.test(file.text);
  if (inPublicDir || useClient) {
    return {
      clientExposed: true,
      exposure: 'This file is shipped to the browser, so the secret is public even if the repo itself is private.',
    };
  }
  return {
    clientExposed: false,
    exposure: 'It is committed to source control, so anyone with repo access, a copied clone, or a CI log can read it.',
  };
}

function articleLabel(label) {
  return label;
}

function titleFor(rule, label, clientExposed, live) {
  if (live) return `Your public JavaScript exposes ${label}`;
  if (clientExposed) return `Your browser code exposes ${label}`;
  const first = label.charAt(0).toUpperCase() + label.slice(1);
  return `${first} is hardcoded in your repo`;
}

function locationLabel(file) {
  if (file.live) return file.path;
  return file.path;
}

function scanFile(file, ctx) {
  const text = file.text ?? '';
  const { findings, seen } = ctx;
  const { clientExposed: baseClientExposed, exposure: baseExposure } = exposureFor(file);
  const strong = strongMatchesForFile(file, text);
  const strongValues = new Set(strong.map((entry) => entry.value));

  for (const entry of strong) {
    const { rule, value, start, end } = entry;
    const rawLine = lineInfo(text, start).text;
    const context = contextAround(text, { index: start, 0: value, length: value.length }, 90) + ' ' + rawLine;
    const label = rule.dynamicLabel ? rule.dynamicLabel(value, context) : articleLabel(rule.label);
    const lineHasPublicPrefix = /\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|VUE_APP_|GATSBY_|EXPO_PUBLIC_)[A-Z0-9_]*\s*[:=]/.test(rawLine);
    const clientExposed = baseClientExposed || lineHasPublicPrefix;
    const exposure = lineHasPublicPrefix && !baseClientExposed && !file.live
      ? 'It sits behind a public env prefix, which means your build tool bakes it into the JavaScript sent to every visitor.'
      : baseExposure;
    let severity = rule.severity;
    if (clientExposed && severity !== 'critical') severity = 'critical';
    if (rule.id === 'db-url' && !clientExposed) {
      const host = value.match(/@([^/:?#]+)/)?.[1]?.toLowerCase() ?? '';
      if (host === 'localhost' || host === '127.0.0.1' || host === '0.0.0.0') severity = 'low';
    }
    const dedupeKey = `${rule.id}:${hashValue(value)}`;
    if (seen.has(dedupeKey)) {
      const existing = seen.get(dedupeKey);
      if (existing && existing.evidence && existing.evidence.additionalLocations.length < 3) {
        existing.evidence.additionalLocations.push(`${locationLabel(file)}:${lineInfo(text, start).line}`);
      }
      continue;
    }

    const evidence = evidenceWindow(text, start, end, [value]);
    const loc = `${locationLabel(file)}${file.live ? '' : `:${evidence.line}`}`;
    const title = titleFor(rule, label, clientExposed, Boolean(file.live));
    const what = `We found ${label} in ${loc}. ${exposure}`;
    const finding = findingBase({
      id: `keys-${rule.id}-${hashValue(value)}`,
      category: 'keys',
      severity,
      title,
      what,
      why: rule.why,
      fix: rule.fix,
      fixCode: rule.fixCode,
      fixLanguage: rule.fixLanguage ?? 'bash',
      evidence: {
        file: locationLabel(file),
        line: evidence.line,
        snippet: evidence.snippet,
        additionalLocations: [],
        ...(file.live ? { url: file.path } : {}),
      },
      confidence: 'high',
    });
    findings.push(finding);
    seen.set(dedupeKey, finding);
  }

  if (file.isTest) return;
  inspectCommittedEnvFile(file, ctx);
  inspectPublicEnvNames(file, ctx);
  if (file.live && !file.inline) return; // provider patterns only in minified bundles; avoids generic noise
  if (file.kind === 'doc') {
    // Provider-shaped tokens are still worth flagging in docs if they look real, but generic
    // examples in markdown produce too many false alarms.
    return;
  }
  if (file.kind === 'json' && /^package(?:-lock)?\.json$/i.test(normalizePath(file.path).split('/').pop() ?? '')) return;
  // Skip huge minified lines for generic matching.
  if (!file.inline && text.split('\n').slice(0, 40).some((line) => line.length > 4000)) return;

  const candidates = [];
  const quoted = /(?:^|[^\w$])(?:export\s+)?(?:const\s+|let\s+|var\s+)?["'`]?([A-Za-z_][A-Za-z0-9_.-]{1,64})["'`]?\s*(?::|=)\s*["'`]([^"'`\r\n]{16,220})["'`]/gm;
  let m;
  while ((m = quoted.exec(text)) !== null) {
    if (!isSecretKeyName(m[1])) continue;
    candidates.push({ key: m[1], value: m[2], start: m.index + m[0].indexOf(m[2]), rawStart: m.index });
  }
  const envLine = /(?:^|\n)[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*([^\s"'`#][^\r\n#]{15,220})/g;
  while ((m = envLine.exec(text)) !== null) {
    const value = m[2].trim();
    if (!isSecretKeyName(m[1])) continue;
    candidates.push({ key: m[1], value, start: m.index + m[0].lastIndexOf(value), rawStart: m.index });
  }
  if (['conf', 'json', 'other', 'env'].includes(file.kind) || /\.(?:ya?ml|toml|properties|ini)$/i.test(file.path)) {
    const yamlLine = /(?:^|\n)[ \t-]*([A-Za-z_][A-Za-z0-9_.-]{2,64})[ \t]*:[ \t]+([A-Za-z0-9_\-./+=]{20,220})[ \t]*(?=\r?\n|$)/g;
    while ((m = yamlLine.exec(text)) !== null) {
      if (!isSecretKeyName(m[1])) continue;
      candidates.push({ key: m[1], value: m[2], start: m.index + m[0].indexOf(m[2]), rawStart: m.index });
    }
  }

  const acceptedRanges = [];
  for (const candidate of candidates) {
    const { key, value, start, end = start + value.length } = candidate;
    if (strongValues.has(value)) continue;
    if (value.length < 16 || value.length > 220) continue;
    if (/\s/.test(value)) continue;
    if (looksLikePlaceholder(value, key)) continue;
    if (/^eyJ/.test(value)) continue;
    if (strong.some((entry) => start >= entry.start && end <= entry.end)) continue;
    if (acceptedRanges.some((range) => start < range.end && end > range.start)) continue;
    if (looksLikePlaceholder(value, key)) continue;
    const entropy = shannonEntropy(value);
    if (entropy < 3.05) continue;
    if (value.length < 24 && !/\d/.test(value)) continue;
    const firstChar = value[0];
    if (/^[a-z]+$/.test(value.split(/[_\-.]/)[0] ?? '') && value.length < 28 && !/[A-Z0-9]/.test(value.slice(firstChar.length))) continue;

    const rawLine = lineInfo(text, start).text;
    const publicPrefix = PUBLIC_ENV_PREFIX.test(key) || hasPublicPrefixOnLine(rawLine) || (file.inline && file.live);
    const clientExposed = baseClientExposed || publicPrefix;
    const exposure = publicPrefix && !file.live
      ? 'Its variable name uses a public prefix (or sits in browser code), so your build tool bakes it into the JavaScript sent to every visitor.'
      : baseExposure;
    const label = 'an API key or secret';
    const severity = clientExposed || /^NEXT_PUBLIC_|^VITE_|^REACT_APP_/i.test(key) ? 'critical' : 'high';
    const dedupeKey = `generic:${hashValue(value)}`;
    if (seen.has(dedupeKey)) continue;

    const evidence = evidenceWindow(text, start, end, [value]);
    const loc = `${locationLabel(file)}:${evidence.line}`;
    const finding = findingBase({
      id: `keys-generic-${hashValue(value)}`,
      category: 'keys',
      severity,
      title: clientExposed
        ? `${file.live ? 'Your public JavaScript exposes' : 'Your browser code exposes'} a hardcoded secret (${key})`
        : `A hardcoded secret is committed in ${key}`,
      what: `We found a value assigned to ${key} in ${loc}. ${exposure}`,
      why: 'Hardcoded credentials are copied into every clone, backup, build log, and screenshot of the code. Once one leaks, anyone who finds it can use it until you rotate it.',
      fix: 'Revoke and rotate the value with your provider first. Then move the new value into a server-only environment variable (no NEXT_PUBLIC_ or VITE_ prefix) and read it from process.env on the server.',
      fixCode: '# .env.local — server only, never committed\nPROVIDER_API_KEY=new_value_from_provider\n\n// Server route only\nconst key = process.env.PROVIDER_API_KEY;',
      fixLanguage: 'bash',
      evidence: {
        file: locationLabel(file),
        line: evidence.line,
        snippet: evidence.snippet,
        additionalLocations: [],
        ...(file.live ? { url: file.path } : {}),
      },
      confidence: 'medium',
    });
    findings.push(finding);
    seen.set(dedupeKey, finding);
    acceptedRanges.push({ start, end });
  }
}

/**
 * Scan a set of files for leaked credentials.
 * @param {Array<{path:string,text:string,kind?:string,isTest?:boolean,live?:boolean,inline?:boolean}>} files
 * @returns {Array} findings
 */
export function scanSecretsForFiles(files) {
  const findings = [];
  const seen = new Map();
  const ctx = { findings, seen, files };
  for (const file of files) {
    if (!file || !file.text) continue;
    scanFile({ kind: 'other', isTest: false, ...file }, ctx);
  }
  return findings;
}

export const SECRET_RULE_COUNT = PROVIDER_RULES.length;
