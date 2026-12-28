import crypto from 'node:crypto';

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];

export const SEVERITY_RANK = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export const FIX_PROMPT_GUARDRAIL = 'Before editing, confirm you will not modify unrelated routes, auth middleware, database migrations, or existing tests.';

/** Supply-chain findings used to share the `keys-` prefix; keep their legacy IDs readable and unique. */
export function migrateFindingId(id) {
  const value = String(id ?? '');
  return value.replace(/^keys-(typosquat|unresolved|cve)-/, 'dep-$1-');
}

/** Append the exact editing guardrail once, even when normalizing an older report twice. */
export function withFixPromptGuardrail(prompt) {
  const text = String(prompt ?? '').trim();
  if (!text) return FIX_PROMPT_GUARDRAIL;
  const body = text.split(FIX_PROMPT_GUARDRAIL).join('').trimEnd();
  return body ? `${body}\n${FIX_PROMPT_GUARDRAIL}` : FIX_PROMPT_GUARDRAIL;
}

export function hashValue(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 16);
}

/**
 * Replace most of a secret with bullets, keeping just enough of the edge
 * to recognise which credential was found. Never returns the full value.
 */
export function maskSecret(secret) {
  const value = String(secret ?? '');
  if (value.length <= 6) return '•'.repeat(value.length || 4);
  if (value.startsWith('-----BEGIN')) {
    const label = value.match(/-----BEGIN ([A-Z ]+)-----/)?.[1] ?? 'PRIVATE KEY';
    return `-----BEGIN ${label}----- ••••••••`;
  }
  if (/^(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss):\/\//i.test(value)) {
    return value.replace(/:\/\/([^:@/]+):([^@/]+)@/, (_, user) => `://${user}:••••••••@`);
  }
  if (/^[a-z][a-z0-9+.-]*:\/\/[^:@/]+:[^@/]+@/i.test(value)) {
    return value.replace(/:\/\/([^:@/]+):([^@/]+)@/, (_, user) => `://${user}:••••••••@`);
  }
  const prefixLength = value.length > 18 ? Math.min(8, value.indexOf('_') > 0 ? value.indexOf('_') + 4 : 4) : 3;
  const suffixLength = value.length > 12 ? 4 : 0;
  const prefix = value.slice(0, Math.max(2, prefixLength));
  const suffix = suffixLength ? value.slice(-suffixLength) : '';
  return `${prefix}${'•'.repeat(10)}${suffix}`;
}

export function lineInfo(text, index) {
  const safeIndex = Math.max(0, Math.min(index, text.length));
  let line = 1;
  let lineStart = 0;
  for (let i = 0; i < safeIndex; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      lineStart = i + 1;
    }
  }
  let lineEnd = text.indexOf('\n', safeIndex);
  if (lineEnd === -1) lineEnd = text.length;
  return {
    line,
    column: safeIndex - lineStart + 1,
    lineStart,
    lineEnd,
    text: text.slice(lineStart, lineEnd).replace(/\r$/, ''),
  };
}

export function snippetAround(text, index, matchLength = 0, context = 1) {
  const info = lineInfo(text, index);
  const lines = text.split(/\r?\n/);
  const start = Math.max(0, info.line - 1 - context + 1);
  const end = Math.min(lines.length, info.line - 1 + context);
  let snippet = lines.slice(start, end).join('\n').trim();
  if (snippet.length > 360) {
    const from = Math.max(0, info.column - 120);
    snippet = `${from > 0 ? '…' : ''}${snippet.slice(from, from + 300)}${snippet.length > from + 300 ? '…' : ''}`;
  }
  return { line: info.line, endLine: Math.min(lines.length, info.line - 1 + Math.ceil(context)), snippet, rawLine: info.text };
}

export function clampText(text, max = 160) {
  const clean = String(text ?? '').replace(/\s+/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max - 1).trimEnd()}…` : clean;
}

export function normalizePath(path) {
  return String(path ?? '').replace(/\\/g, '/').replace(/^\.?\//, '');
}

export function isProbablyBinary(buffer) {
  if (!buffer || buffer.length === 0) return false;
  const sample = buffer.subarray(0, Math.min(buffer.length, 8000));
  let suspicious = 0;
  for (let i = 0; i < sample.length; i += 1) {
    const byte = sample[i];
    if (byte === 0) return true;
    if (byte < 7 || (byte > 14 && byte < 32 && byte !== 27)) suspicious += 1;
  }
  return suspicious / sample.length > 0.3;
}

/**
 * Find the matching closing bracket/paren/brace for an opening one.
 * Skips over strings, template literals, comments. Returns -1 if unbalanced.
 */
export function findMatching(source, openIndex, open = '{', close = '}') {
  if (source[openIndex] !== open) return -1;
  let depth = 0;
  let i = openIndex;
  const len = source.length;
  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '/' && next === '/') {
      i = source.indexOf('\n', i + 2);
      if (i === -1) return -1;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2);
      if (end === -1) return -1;
      i = end + 2;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      i += 1;
      while (i < len) {
        if (source[i] === '\\') {
          i += 2;
          continue;
        }
        if (source[i] === quote) break;
        i += 1;
      }
      i += 1;
      continue;
    }
    if (ch === open) depth += 1;
    else if (ch === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
    i += 1;
  }
  return -1;
}

/**
 * Split a comma-separated list at top level (ignores commas inside brackets,
 * parens, braces, and strings).
 */
export function splitTopLevel(text, delimiter = ',') {
  const parts = [];
  let current = '';
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === '/' && next === '/') {
      const end = text.indexOf('\n', i + 2);
      i = end === -1 ? text.length : end;
      current += '\n';
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end === -1 ? text.length : end + 1;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      let j = i + 1;
      while (j < text.length) {
        if (text[j] === '\\') {
          j += 2;
          continue;
        }
        if (text[j] === quote) break;
        j += 1;
      }
      current += text.slice(i, j + 1);
      i = j;
      continue;
    }
    if (ch === '(') paren += 1;
    else if (ch === ')') paren -= 1;
    else if (ch === '{') brace += 1;
    else if (ch === '}') brace -= 1;
    else if (ch === '[') bracket += 1;
    else if (ch === ']') bracket -= 1;
    if (ch === delimiter && paren === 0 && brace === 0 && bracket === 0) {
      parts.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current);
  return parts;
}

export function countLines(text) {
  return text.split(/\r?\n/);
}

// ---------------------------------------------------------------------------
// Lightweight JS/TS source classification (comments, strings, templates, regex)
// ---------------------------------------------------------------------------

export const JS_CODE = 0;
export const JS_COMMENT = 1;
export const JS_STRING = 2;
export const JS_TEMPLATE = 3;
export const JS_REGEX = 4;

const REGEX_PRECEDERS = new Set(['', '(', '[', '{', ',', ';', ':', '=', '!', '?', '&', '|', '+', '-', '*', '%', '~', '^', '<', '>', '/']);
const REGEX_KEYWORDS = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);

/**
 * Classify every character in a JS/TS/JSX/TSX source as code, comment, string,
 * template-literal text, or regex literal. Offsets are preserved so callers can
 * filter regex matches by the kind at `match.index` without rewriting the source.
 */
export function classifyJs(source) {
  const text = String(source ?? '');
  const length = text.length;
  const kinds = new Uint8Array(length);
  if (length === 0) return kinds;

  const mark = (from, to, kind) => {
    const start = Math.max(0, from);
    const end = Math.min(length, to);
    for (let k = start; k < end; k += 1) kinds[k] = kind;
  };

  const canStartRegex = (lastToken) => REGEX_PRECEDERS.has(lastToken) || REGEX_KEYWORDS.has(lastToken);

  const scanTemplate = (start) => {
    mark(start, start + 1, JS_TEMPLATE);
    let i = start + 1;
    while (i < length) {
      const ch = text[i];
      if (ch === '\\') {
        mark(i, i + 2, JS_TEMPLATE);
        i += 2;
        continue;
      }
      if (ch === '`') {
        mark(i, i + 1, JS_TEMPLATE);
        return i + 1;
      }
      if (ch === '$' && text[i + 1] === '{') {
        mark(i, i + 2, JS_TEMPLATE);
        i = scanCode(i + 2, true);
        if (i < length && text[i] === '}') i += 1;
        continue;
      }
      mark(i, i + 1, JS_TEMPLATE);
      i += 1;
    }
    return length;
  };

  const scanCode = (start, stopAtBrace) => {
    let i = start;
    let braceDepth = 0;
    let lastToken = '';
    while (i < length) {
      const ch = text[i];
      const next = text[i + 1];
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        i += 1;
        continue;
      }
      if (ch === '/' && next === '/') {
        let end = i + 2;
        while (end < length && text[end] !== '\n') end += 1;
        mark(i, end, JS_COMMENT);
        i = end;
        continue;
      }
      if (ch === '/' && next === '*') {
        const close = text.indexOf('*/', i + 2);
        const end = close === -1 ? length : close + 2;
        mark(i, end, JS_COMMENT);
        i = end;
        continue;
      }
      if (ch === '"' || ch === "'") {
        let j = i + 1;
        let closed = false;
        while (j < length) {
          const c = text[j];
          if (c === '\\') {
            j += 2;
            continue;
          }
          if (c === '\n' || c === '\r') break;
          if (c === ch) {
            j += 1;
            closed = true;
            break;
          }
          j += 1;
        }
        if (closed) {
          mark(i, j, JS_STRING);
          i = j;
          lastToken = 'value';
          continue;
        }
        // An unmatched quote before a newline is almost always an apostrophe
        // in JSX text or template prose; treat it as ordinary code text.
        lastToken = 'value';
        i += 1;
        continue;
      }
      if (ch === '`') {
        i = scanTemplate(i);
        lastToken = 'value';
        continue;
      }
      if (ch === '/' && canStartRegex(lastToken)) {
        let j = i + 1;
        let inClass = false;
        let closed = false;
        while (j < length) {
          const c = text[j];
          if (c === '\\') {
            j += 2;
            continue;
          }
          if (c === '\n' || c === '\r') break;
          if (c === '[') inClass = true;
          else if (c === ']') inClass = false;
          else if (c === '/' && !inClass) {
            j += 1;
            closed = true;
            break;
          }
          j += 1;
        }
        if (closed) {
          while (j < length && /[a-z]/i.test(text[j])) j += 1;
          mark(i, j, JS_REGEX);
          i = j;
          lastToken = 'value';
          continue;
        }
      }
      if (/[A-Za-z_$]/.test(ch)) {
        let j = i + 1;
        while (j < length && /[\w$]/.test(text[j])) j += 1;
        const word = text.slice(i, j);
        lastToken = REGEX_KEYWORDS.has(word) ? word : 'value';
        i = j;
        continue;
      }
      if (/[0-9]/.test(ch)) {
        let j = i + 1;
        while (j < length && /[\w.]/.test(text[j])) j += 1;
        lastToken = 'value';
        i = j;
        continue;
      }
      if (stopAtBrace) {
        if (ch === '{') braceDepth += 1;
        else if (ch === '}') {
          if (braceDepth === 0) return i;
          braceDepth -= 1;
        }
      }
      if (ch === ')' || ch === ']' || ch === '}') lastToken = 'value';
      else lastToken = ch;
      i += 1;
    }
    return i;
  };

  scanCode(0, false);
  return kinds;
}

/** Replace only JS/TS comments with spaces, preserving strings, templates, and offsets. */
export function jsCommentMask(source, kinds = classifyJs(source)) {
  const text = String(source ?? '');
  const out = text.split('');
  for (let i = 0; i < text.length; i += 1) {
    if (kinds[i] === JS_COMMENT && text[i] !== '\n' && text[i] !== '\r') out[i] = ' ';
  }
  return out.join('');
}

/** Replace everything that is not executable code (strings, templates, regex, comments) with spaces. */
export function jsCodeOnly(source, kinds = classifyJs(source)) {
  const text = String(source ?? '');
  const out = text.split('');
  for (let i = 0; i < text.length; i += 1) {
    if (kinds[i] !== JS_CODE && text[i] !== '\n' && text[i] !== '\r') out[i] = ' ';
  }
  return out.join('');
}

/** Strip JS/TS comments while preserving newlines and character offsets. */
export function stripJsComments(source) {
  return jsCommentMask(source);
}

/**
 * True when the env-var name at `index` is actually read from the environment
 * (or destructured from one), not just mentioned in prose, UI copy, or a string.
 */
export function isEnvReferenceAt(source, index, kinds) {
  const text = String(source ?? '');
  if (kinds && kinds[index] !== JS_CODE) return false;
  const before = text.slice(Math.max(0, index - 140), index);
  if (/(?:\bprocess\s*\??\.\s*env|\bimport\.meta\.env|\bDeno\.env|\bBun\.env|\bos\.environ|\bos\.getenv|\benv)\s*(?:\.\s*$|\?\s*\.\s*$|\[\s*['"]\s*$|\.\s*get\s*\(\s*['"]\s*$|\(\s*['"]\s*$)/.test(before)) {
    return true;
  }
  // Destructuring: `const { NAME } = process.env` / `{ NAME: alias } = import.meta.env`.
  const beforeBlock = text.slice(Math.max(0, index - 400), index);
  const afterBlock = text.slice(index, Math.min(text.length, index + 300));
  const open = beforeBlock.lastIndexOf('{');
  const close = afterBlock.indexOf('}');
  if (open === -1 || close === -1) return false;
  const insideBefore = beforeBlock.slice(open + 1);
  const insideAfter = afterBlock.slice(0, close);
  if (/[{}]/.test(insideBefore) || /[{}]/.test(insideAfter)) return false;
  const tail = afterBlock.slice(close + 1);
  return /^\s*=\s*(?:await\s+)?(?:process\s*\.\s*env|import\.meta\.env|Deno\.env|Bun\.env)\b/.test(tail);
}

const SEVERITY_NOTE = {
  critical: 'Critical — someone can take over data, money, or accounts without special access. Block launch until this is fixed.',
  high: 'High — a serious breach or outage is likely if this ships. Fix it before launch.',
  medium: 'Medium — a real weakness, but it usually needs an extra condition or step to exploit. Fix it soon.',
  low: 'Low — minor hygiene or defense-in-depth gap. Worth cleaning up, but not a launch blocker.',
};

const DEFAULT_BLAST_RADIUS = {
  auth: {
    critical: 'Anyone on the internet can reach other people’s data, accounts, or admin actions. The impact spreads across every user of the app.',
    high: 'Anyone who finds the endpoint or flaw can act with the app’s own access, reading or changing data that should be private. No insider access is needed.',
    medium: 'Signed-in users or sites the visitor already trusts can reach further than intended. Impact is bounded, but it can spread across accounts.',
    low: 'A narrow weakness that mainly lowers defense in depth. Exploiting it still depends on another mistake or a motivated visitor.',
  },
  keys: {
    critical: 'Anyone who can load the site, repo, or bundle gets a working credential. Its blast radius is whatever that key can reach — data, money, or infrastructure — until it is rotated.',
    high: 'Anyone with repo or bundle access gets a working credential. Until it is rotated, it can be used from anywhere without touching your app.',
    medium: 'A credential or sensitive value is exposed to a limited audience. Rotating it closes the exposure; leaving it widens over time.',
    low: 'Mostly metadata or a stale artifact. Little direct access, but it hints at how the app is built and is worth cleaning up.',
  },
  database: {
    critical: 'Queries slow to a crawl for every user at once and can take the app down under launch traffic.',
    high: 'Every matching query scans the whole table. As data grows this turns into slow pages and timeouts for all users.',
    medium: 'Some queries get slower as the table grows. The effect is gradual and easy to miss until traffic arrives.',
    low: 'A small performance tax today, with a larger one as the table grows.',
  },
  exposure: {
    critical: 'Anything on the public web — your repo metadata, environment file, database dump, or private API data — is readable by anyone, including people who never use your product.',
    high: 'Anyone who requests the page or endpoint gets this information without an account. It maps your app or leaks data that should stay private.',
    medium: 'Public response details make it easier to attack or misuse the app, and visitors may not realize the exposure exists.',
    low: 'A small amount of build or runtime detail is visible to anyone. It is worth trimming, but it does not unlock data by itself.',
  },
  code: {
    critical: 'Unsafe code that handles visitor input can let an attacker read or destroy data, run their own code, or take over the server.',
    high: 'A dangerous pattern sits in production code. If untrusted input reaches it, the impact spreads to every user and record the app can reach.',
    medium: 'A risky pattern weakens a clear boundary — uploads, rendering, redirects, or build checks. It can become a real breach when another input path feeds it.',
    low: 'A minor code or configuration weakness that lowers defense in depth. Clean it up, but it needs another condition to cause harm.',
  },
  forms: {
    critical: 'Real payments, signups, or access changes can be forged or silently lost for every customer. The damage applies to the whole account or tenant.',
    high: 'Real submissions or payment events can fail silently or be spoofed. Leads and orders disappear without an error, or the wrong people get access.',
    medium: 'Some failed or replayed requests slip through without a visible error. Impact is usually limited to the affected submission or customer.',
    low: 'A minor reliability gap. A failure is possible but unlikely to affect many users.',
  },
};

function uniqueSteps(steps) {
  const list = (steps ?? []).map((step) => clampText(step, 240)).filter(Boolean);
  return list.length >= 3 ? list.slice(0, 3) : null;
}

function defaultPlaybook(category, fix) {
  const first = category === 'keys'
    ? 'Revoke or rotate the exposed value with its provider first; removing it from the code is not enough.'
    : category === 'exposure'
      ? 'Confirm the exposed URL or header from the evidence above, then remove or authenticate it before launch.'
      : category === 'code'
        ? 'Reproduce the risky path from the evidence line and confirm untrusted input can reach it.'
        : category === 'auth'
          ? 'Confirm the exposure from the evidence above, then close the access path before launch.'
          : category === 'database'
            ? 'Add the missing index in a new migration; use CONCURRENTLY if the table is already large and live.'
            : 'Reproduce the failing or spoofable flow, then harden the handler so failures are visible.';
  return [first, clampText(fix, 200), 'Re-run NLeaks and confirm this finding no longer appears.'];
}

function buildFixPrompt({ category, severity, title, evidence, fix, playbook }) {
  const where = evidence?.file
    ? `${evidence.file}${evidence.line ? `:${evidence.line}` : ''}`
    : 'the location shown in the finding';
  const steps = uniqueSteps(playbook) ?? [fix, 'Make the smallest safe change.', 'Re-run the scan to confirm.'];
  return withFixPromptGuardrail([
    'Fix only this NLeaks finding. Make the smallest change needed and do not refactor unrelated code.',
    `Finding: [${String(severity).toUpperCase()}] ${title}`,
    `Where: ${where}`,
    `What to change: ${clampText(steps[1], 220)}`,
    `Guardrail: ${clampText(steps[0], 180)}`,
    `Verify: ${clampText(steps[2], 180)}`,
  ].join('\n'));
}

export function findingBase({
  id,
  category,
  severity,
  title,
  what,
  why,
  fix,
  evidence,
  fixCode,
  fixLanguage,
  confidence,
  blastRadius,
  playbook,
  fixPrompt,
  severityNote,
}) {
  const steps = uniqueSteps(playbook) ?? defaultPlaybook(category, fix);
  const evidencePath = evidence?.file ? String(evidence.file).replace(/:\d+(?::\d+)?$/, '') : '';
  const fingerprint = hashValue([category, title, evidencePath].join('|'));
  return {
    id: migrateFindingId(id),
    category,
    severity,
    title,
    what,
    why,
    fix,
    ...(fixCode ? { fixCode, fixLanguage: fixLanguage ?? 'bash' } : {}),
    ...(evidence ? { evidence } : {}),
    ...(confidence ? { confidence } : {}),
    severityNote: severityNote ?? SEVERITY_NOTE[severity] ?? SEVERITY_NOTE.medium,
    blastRadius: blastRadius ?? DEFAULT_BLAST_RADIUS[category]?.[severity] ?? 'Impact depends on how this component is reachable in production.',
    playbook: steps,
    fixPrompt: withFixPromptGuardrail(fixPrompt ?? buildFixPrompt({ category, severity, title, evidence, fix, playbook: steps })),
    fingerprint,
  };
}

/** Fill in the plain-English safety fields on older or hand-written findings. */
export function normalizeFinding(finding) {
  const steps = uniqueSteps(finding.playbook) ?? defaultPlaybook(finding.category, finding.fix);
  const evidencePath = finding.evidence?.file ? String(finding.evidence.file).replace(/:\d+(?::\d+)?$/, '') : '';
  return {
    ...finding,
    id: finding.id === undefined ? finding.id : migrateFindingId(finding.id),
    severityNote: finding.severityNote ?? SEVERITY_NOTE[finding.severity] ?? SEVERITY_NOTE.medium,
    blastRadius: finding.blastRadius ?? DEFAULT_BLAST_RADIUS[finding.category]?.[finding.severity] ?? 'Impact depends on how this component is reachable in production.',
    playbook: finding.playbook?.length === 3 ? finding.playbook : steps,
    fixPrompt: withFixPromptGuardrail(finding.fixPrompt ?? buildFixPrompt({
      category: finding.category,
      severity: finding.severity,
      title: finding.title,
      evidence: finding.evidence,
      fix: finding.fix,
      playbook: steps,
    })),
    fingerprint: finding.fingerprint ?? hashValue([finding.category, finding.title, evidencePath].join('|')),
  };
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const bySeverity = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    if (bySeverity !== 0) return bySeverity;
    return String(a.title).localeCompare(String(b.title));
  });
}

export function plural(count, singular, pluralForm = `${singular}s`) {
  return `${count} ${count === 1 ? singular : pluralForm}`;
}

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}
