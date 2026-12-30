import {
  clampText,
  findMatching,
  findingBase,
  hashValue,
  lineInfo,
  normalizePath,
  plural,
  splitTopLevel,
} from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const FIRESTORE_ROOT = '/databases/{database}/documents';
const STORAGE_ROOT = '/b/{bucket}/o';
const RULE_METHODS = new Set(['read', 'get', 'list', 'write', 'create', 'update', 'delete']);
const USER_COLLECTIONS = new Set([
  'users', 'user', 'profiles', 'profile', 'accounts', 'account', 'customers', 'customer', 'members', 'member',
]);
const USER_VAR_PATTERN = /^(?:userId|user_id|uid|ownerId|owner_id|accountId|account_id|customerId|customer_id)$/;
const OWNER_FIELDS = new Set([
  'ownerid', 'owner_id', 'userid', 'user_id', 'uid', 'tenantid', 'tenant_id',
  'orgid', 'org_id', 'accountid', 'account_id', 'authorid', 'author_id', 'customerid', 'customer_id',
]);

function serviceLabel(service) {
  return service === 'firestore' ? 'Firestore' : 'Storage';
}

function entityWord(service) {
  return service === 'firestore' ? 'document' : 'file';
}

/** Replace rules comments with spaces so offsets and line numbers stay intact. */
export function maskRulesComments(text) {
  const source = String(text ?? '');
  let out = '';
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '/' && next === '/') {
      let j = i + 2;
      while (j < source.length && source[j] !== '\n') j += 1;
      out += ' '.repeat(j - i);
      i = j;
      continue;
    }
    if (ch === '/' && next === '*') {
      let j = i + 2;
      while (j < source.length && !(source[j] === '*' && source[j + 1] === '/')) j += 1;
      const end = j < source.length ? j + 2 : source.length;
      out += source.slice(i, end).replace(/[^\r\n]/g, ' ');
      i = end;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < source.length) {
        if (source[j] === '\\') {
          j += 2;
          continue;
        }
        if (source[j] === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      const end = Math.min(j, source.length);
      out += source.slice(i, end);
      i = end;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function stripJsonComments(text) {
  const source = String(text ?? '');
  let out = '';
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '/' && next === '/') {
      let j = i + 2;
      while (j < source.length && source[j] !== '\n') j += 1;
      out += ' '.repeat(j - i);
      i = j;
      continue;
    }
    if (ch === '/' && next === '*') {
      let j = i + 2;
      while (j < source.length && !(source[j] === '*' && source[j + 1] === '/')) j += 1;
      const end = j < source.length ? j + 2 : source.length;
      out += source.slice(i, end).replace(/[^\r\n]/g, ' ');
      i = end;
      continue;
    }
    if (ch === '"') {
      let j = i + 1;
      while (j < source.length) {
        if (source[j] === '\\') {
          j += 2;
          continue;
        }
        if (source[j] === '"') {
          j += 1;
          break;
        }
        j += 1;
      }
      const end = Math.min(j, source.length);
      out += source.slice(i, end);
      i = end;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function removeTrailingCommas(text) {
  const source = String(text ?? '');
  let out = '';
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < source.length) {
        if (source[j] === '\\') {
          j += 2;
          continue;
        }
        if (source[j] === '"') {
          j += 1;
          break;
        }
        j += 1;
      }
      const end = Math.min(j, source.length);
      out += source.slice(i, end);
      i = end;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < source.length && /\s/.test(source[j])) j += 1;
      if (source[j] === '}' || source[j] === ']') {
        i += 1;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

function parseJsonLoose(text) {
  try {
    return JSON.parse(text);
  } catch {
    const withoutComments = stripJsonComments(text);
    try {
      return JSON.parse(withoutComments);
    } catch {
      try {
        return JSON.parse(removeTrailingCommas(withoutComments));
      } catch {
        return null;
      }
    }
  }
}

function normalizeRulePath(rawPath) {
  const raw = String(rawPath ?? '').trim();
  if (!raw || raw === '/') return '/';
  return `/${raw.replace(/^\/+/, '').replace(/\/+$/, '')}`;
}

function joinRulePath(parent, child) {
  const part = String(child ?? '').trim();
  if (!part) return normalizeRulePath(parent);
  if (!parent || parent === '/') return normalizeRulePath(part);
  return normalizeRulePath(`${parent}/${part.replace(/^\/+/, '')}`);
}

function dataPathFor(service, rawPath) {
  const p = normalizeRulePath(rawPath);
  if (service === 'firestore') {
    if (p === FIRESTORE_ROOT) return '/';
    if (p.startsWith(`${FIRESTORE_ROOT}/`)) return p.slice(FIRESTORE_ROOT.length);
    const match = p.match(/^\/databases\/\{[^}]+\}\/documents(\/.*)?$/);
    if (match) return match[1] || '/';
    return p;
  }
  if (p === STORAGE_ROOT) return '/';
  if (p.startsWith(`${STORAGE_ROOT}/`)) return p.slice(STORAGE_ROOT.length);
  const match = p.match(/^\/b\/\{[^}]+\}\/o(\/.*)?$/);
  if (match) return match[1] || '/';
  return p;
}

function normalizeConfigPath(configPath, rulesPath) {
  const baseDir = normalizePath(configPath).split('/').slice(0, -1).join('/');
  const raw = String(rulesPath ?? '').trim().replace(/\\/g, '/');
  if (!raw) return '';
  const joined = raw.startsWith('/') ? raw.slice(1) : (baseDir ? `${baseDir}/${raw}` : raw);
  const parts = [];
  for (const part of joined.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (parts.length > 0) parts.pop();
      continue;
    }
    parts.push(part);
  }
  return parts.join('/');
}

function collectFirebaseConfig(files) {
  const configFiles = files.filter((file) => {
    const path = normalizePath(file.path);
    const base = path.split('/').pop() ?? '';
    return base.toLowerCase() === 'firebase.json';
  });
  const references = [];
  for (const configFile of configFiles) {
    const data = parseJsonLoose(configFile.text);
    if (!data || typeof data !== 'object' || Array.isArray(data)) continue;
    for (const [key, service] of [['firestore', 'firestore'], ['storage', 'storage']]) {
      if (!(key in data)) continue;
      const entries = Array.isArray(data[key]) ? data[key] : [data[key]];
      for (const entry of entries) {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
        if (typeof entry.rules !== 'string' || !entry.rules.trim()) continue;
        const configuredPath = entry.rules.trim();
        references.push({
          configFile,
          service,
          configuredPath,
          rulesPath: normalizeConfigPath(configFile.path, configuredPath),
        });
      }
    }
  }
  return { configFiles, references };
}

function unwrapParens(expr) {
  let text = String(expr ?? '').trim();
  while (text.startsWith('(')) {
    const close = findMatching(text, 0, '(', ')');
    if (close !== text.length - 1) break;
    text = text.slice(1, -1).trim();
  }
  return text;
}

function normalizeExpr(expr) {
  return String(expr ?? '').replace(/\s+/g, ' ').trim();
}

function extractReturnExpression(body) {
  const match = /\breturn\b([\s\S]*?)(?:;|$)/i.exec(body);
  return (match ? match[1] : body).trim();
}

function collectFunctions(masked, start, end) {
  const functions = new Map();
  const re = /\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{/g;
  re.lastIndex = start;
  let match;
  while ((match = re.exec(masked)) !== null) {
    if (match.index >= end) break;
    const open = match.index + match[0].lastIndexOf('{');
    const close = findMatching(masked, open, '{', '}');
    if (close === -1 || close > end) break;
    const body = masked.slice(open + 1, close);
    functions.set(match[1], {
      params: match[2].split(',').map((param) => param.trim()).filter(Boolean),
      body: extractReturnExpression(body),
    });
    re.lastIndex = close + 1;
  }
  return functions;
}

function expandOnce(expr, functions) {
  for (const [name, fn] of functions) {
    const re = new RegExp(`\\b${escapeRegExp(name)}\\s*\\(`, 'g');
    const match = re.exec(expr);
    if (!match) continue;
    const open = match.index + match[0].length - 1;
    const close = findMatching(expr, open, '(', ')');
    if (close === -1) continue;
    const argsText = expr.slice(open + 1, close).trim();
    const args = argsText ? splitTopLevel(argsText, ',').map((arg) => arg.trim()) : [];
    let replacement = fn.body;
    for (let i = 0; i < fn.params.length; i += 1) {
      const value = args[i] ?? 'null';
      replacement = replacement.replace(
        new RegExp(`(?<![\\w.])${escapeRegExp(fn.params[i])}\\b`, 'g'),
        `(${value})`,
      );
    }
    return `${expr.slice(0, match.index)}(${replacement})${expr.slice(close + 1)}`;
  }
  return null;
}

function expandCondition(condition, functions) {
  let out = condition;
  for (let i = 0; i < 6; i += 1) {
    const next = expandOnce(out, functions);
    if (next === null || next === out) break;
    out = next;
  }
  return out;
}

function findStatementEnd(masked, start, end) {
  for (let i = start; i < end; i += 1) {
    const ch = masked[i];
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < end) {
        if (masked[j] === '\\') {
          j += 2;
          continue;
        }
        if (masked[j] === ch) {
          j += 1;
          break;
        }
        j += 1;
      }
      i = j - 1;
      continue;
    }
    if (ch === ';') return i;
  }
  return -1;
}

function parseAllow(masked, start, end) {
  const statement = masked.slice(start, end).replace(/\s+/g, ' ').trim();
  const match = /^allow\s+([A-Za-z]+(?:\s*,\s*[A-Za-z]+)*)\s*(.*)$/.exec(statement);
  if (!match) return null;
  const methods = match[1]
    .split(',')
    .map((method) => method.trim().toLowerCase())
    .filter((method) => RULE_METHODS.has(method));
  if (methods.length === 0) return null;
  const tail = match[2].trim();
  let condition = '';
  if (tail) {
    if (!tail.startsWith(':')) return null;
    const afterColon = tail.slice(1).trim();
    const ifMatch = /^if\b([\s\S]*)$/i.exec(afterColon);
    if (!ifMatch) return null;
    condition = ifMatch[1].trim();
  }
  return { methods, condition };
}

function walkBlock(masked, start, end, parentPath, service, functions, rules) {
  let cursor = start;
  const keywordRe = /\b(match|allow|function)\b/g;
  while (cursor < end) {
    keywordRe.lastIndex = cursor;
    const match = keywordRe.exec(masked);
    if (!match || match.index >= end) break;
    const keyword = match[1];
    const from = masked.slice(match.index, end);
    if (keyword === 'allow') {
      const statementEnd = findStatementEnd(masked, match.index, end);
      if (statementEnd === -1) break;
      const parsed = parseAllow(masked, match.index, statementEnd);
      if (parsed) {
        rules.push({
          ...parsed,
          service,
          rawPath: parentPath,
          dataPath: dataPathFor(service, parentPath),
          offset: match.index,
          statementEnd,
          functions,
        });
      }
      cursor = statementEnd + 1;
      continue;
    }
    if (keyword === 'match') {
      const head = /^match\s+['"]?((?:[^{}'\n"]|\{[^{}\n]*\})*)['"]?\s*\{/.exec(from);
      if (!head) {
        cursor = match.index + 5;
        continue;
      }
      const open = match.index + head[0].lastIndexOf('{');
      const close = findMatching(masked, open, '{', '}');
      if (close === -1 || close > end) break;
      const nextPath = joinRulePath(parentPath, head[1]);
      walkBlock(masked, open + 1, close, nextPath, service, functions, rules);
      cursor = close + 1;
      continue;
    }
    const head = /^function\s+[A-Za-z_]\w*\s*\([^)]*\)\s*\{/.exec(from);
    if (!head) {
      cursor = match.index + 8;
      continue;
    }
    const open = match.index + head[0].lastIndexOf('{');
    const close = findMatching(masked, open, '{', '}');
    if (close === -1 || close > end) break;
    cursor = close + 1;
  }
}

function parseRulesFile(file, hintService) {
  const text = String(file.text ?? '');
  const masked = maskRulesComments(text);
  const services = [];
  const serviceRe = /\bservice\s+([A-Za-z][\w.]*)\s*\{/g;
  let match;
  while ((match = serviceRe.exec(masked)) !== null) {
    const name = match[1].toLowerCase();
    const service = name === 'cloud.firestore' ? 'firestore' : name === 'firebase.storage' ? 'storage' : null;
    if (!service) continue;
    const open = match.index + match[0].lastIndexOf('{');
    const close = findMatching(masked, open, '{', '}');
    if (close === -1) continue;
    services.push({ service, bodyStart: open + 1, bodyEnd: close });
  }
  if (services.length === 0 && hintService) {
    services.push({ service: hintService, bodyStart: 0, bodyEnd: masked.length });
  }
  const rules = [];
  const seenServices = new Set();
  for (const entry of services) {
    seenServices.add(entry.service);
    const functions = collectFunctions(masked, entry.bodyStart, entry.bodyEnd);
    walkBlock(masked, entry.bodyStart, entry.bodyEnd, '', entry.service, functions, rules);
  }
  return { services: [...seenServices], rules };
}

function methodsAllowWrite(methods) {
  return methods.some((method) => method === 'write' || method === 'create' || method === 'update' || method === 'delete');
}

function methodsAllowRead(methods) {
  return methods.some((method) => method === 'read' || method === 'get' || method === 'list');
}

function methodsCheckFields(methods) {
  return methods.some((method) => method === 'write' || method === 'create' || method === 'update');
}

function actionsPhrase(service, methods) {
  const read = methodsAllowRead(methods);
  const write = methodsAllowWrite(methods);
  if (service === 'storage') {
    if (read && write) return 'list, download, upload, overwrite, or delete files';
    if (write) return 'upload, overwrite, or delete files';
    return 'list and download files';
  }
  if (read && write) return 'read and change documents';
  if (write) return 'create, change, or delete documents';
  return 'read documents';
}

function isAlwaysTrueExpr(expr) {
  const text = unwrapParens(normalizeExpr(expr)).toLowerCase();
  if (!text) return true;
  if (/^(?:true|1\s*==\s*1|true\s*==\s*true)$/.test(text)) return true;
  if (/\|\|\s*\(?\s*true\s*\)?\s*$/i.test(text)) return true;
  if (/^\s*\(?\s*true\s*\)?\s*\|\|/i.test(text)) return true;
  return false;
}

function isTestModeExpr(expr) {
  const text = normalizeExpr(expr);
  return /request\.time\s*<=?\s*timestamp\.(?:date|value)\s*\(/i.test(text)
    || /timestamp\.(?:date|value)\s*\([^)]*\)\s*>=?\s*request\.time/i.test(text);
}

function isAuthOnlyExpr(expr) {
  const text = unwrapParens(normalizeExpr(expr)).toLowerCase();
  return /^(?:request\.auth\s*!=\s*null|request\.auth\.uid\s*!=\s*null)$/.test(text)
    || /^request\.auth\s*!=\s*null\s*&&\s*request\.auth\.uid\s*!=\s*null$/.test(text);
}

function isAdminExpr(expr) {
  return /\brequest\.auth\.token\s*\.\s*(?:admin|isadmin|staff|moderator|role|roles|permissions|editor)\b/i.test(expr)
    || /\brequest\.auth\.token\s*\[\s*['"](?:admin|role|roles|permissions)['"]\s*\]/i.test(expr)
    || /\b(?:isAdmin|isStaff|hasRole|hasPermission|isModerator)\s*\(/i.test(expr);
}

function hasOwnershipCheck(expr, variable) {
  const name = escapeRegExp(variable);
  const patterns = [
    new RegExp(`\\brequest\\.auth\\.uid\\s*==\\s*\\(*\\s*${name}\\s*\\)*(?![\\w$])`, 'i'),
    new RegExp(`(?<![\\w$])\\b${name}\\b\\s*\\)*\\s*==\\s*\\(*\\s*request\\.auth\\.uid`, 'i'),
    /\brequest\.auth\.uid\s*==\s*\(*\s*(?:request\.resource\.data|resource\.data)\.[A-Za-z_]\w*/i,
    /(?:request\.resource\.data|resource\.data)\.[A-Za-z_]\w*\s*==\s*request\.auth\.uid\b/i,
  ];
  return patterns.some((pattern) => pattern.test(expr));
}

function hasFieldValidation(expr) {
  if (/\.(?:hasOnly|hasAny|affectedKeys|changedKeys|diff|keys)\s*\(/i.test(expr)) return true;
  const fields = [...expr.matchAll(/\brequest\.resource\.data\.([A-Za-z_]\w*)/gi)]
    .map((match) => match[1].toLowerCase());
  return fields.some((field) => !OWNER_FIELDS.has(field));
}

function templateVariable(segment) {
  const match = /^\{\s*([A-Za-z_]\w*)\s*(?:=.*)?\}$/.exec(segment);
  return match ? match[1] : null;
}

function userScopedVariable(dataPath) {
  const segments = normalizeRulePath(dataPath).split('/').filter(Boolean);
  for (let i = 0; i < segments.length; i += 1) {
    const variable = templateVariable(segments[i]);
    if (!variable) continue;
    const previous = (segments[i - 1] ?? '').toLowerCase();
    if (USER_COLLECTIONS.has(previous) || USER_VAR_PATTERN.test(variable)) return variable;
  }
  return null;
}

function scopeLabel(service, dataPath) {
  if (!dataPath || dataPath === '/') {
    return service === 'firestore' ? 'at the database root' : 'at the Storage root';
  }
  return `under ${dataPath}`;
}

function targetPathForFix(service, dataPath, variable) {
  if (service === 'firestore') {
    return dataPath && dataPath !== '/' ? dataPath : '/{collection}/{docId}';
  }
  if (variable && dataPath && dataPath !== '/') return dataPath;
  return '/users/{userId}/{allPaths=**}';
}

function buildFixCode({ service, dataPath, methods, variable, mode }) {
  const target = targetPathForFix(service, dataPath, variable);
  const ownerVariable = variable || (service === 'storage' ? 'userId' : null);
  const ownerExpr = ownerVariable
    ? `request.auth.uid == ${ownerVariable}`
    : 'request.auth.uid == resource.data.ownerId';
  const allowedMethods = methods.filter((method) => RULE_METHODS.has(method));
  const methodList = allowedMethods.length > 0 ? allowedMethods.join(', ') : 'read, write';
  let body;
  if (mode === 'write-validation') {
    const createOwner = ownerVariable ? ownerExpr : 'request.resource.data.ownerId == request.auth.uid';
    const updateOwner = ownerExpr;
    body = `      // Allow clients to create only the fields they should control
      allow create: if request.auth != null
        && ${createOwner}
        && request.resource.data.keys().hasOnly(['displayName', 'photoURL']);

      // On update, block changes to role, plan, credits, price, or owner fields
      allow update: if request.auth != null
        && ${updateOwner}
        && request.resource.data.diff(resource.data).affectedKeys()
             .hasOnly(['displayName', 'photoURL']);`;
  } else {
    const comment = mode === 'open'
      ? '      // Replace this with the ownership or role check your app needs\n'
      : '';
    body = `${comment}      allow ${methodList}: if request.auth != null\n        && ${ownerExpr};`;
  }
  if (service === 'firestore') {
    return `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match ${target} {\n${body}\n    }\n  }\n}`;
  }
  return `rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match ${target} {\n${body}\n    }\n  }\n}`;
}

function statementSnippet(text, start, end) {
  return String(text ?? '').slice(start, Math.min(end + 1, String(text).length)).replace(/\s+/g, ' ').trim().slice(0, 240);
}

function buildRuleFinding({ file, rule, kind, expandedCondition }) {
  const service = rule.service;
  const label = serviceLabel(service);
  const entity = entityWord(service);
  const line = lineInfo(file.text, rule.offset).line;
  const scope = scopeLabel(service, rule.dataPath);
  const originalCondition = rule.condition || '';
  const shownCondition = originalCondition ? clampText(originalCondition, 150) : 'no condition';
  const snippet = statementSnippet(file.text, rule.offset, rule.statementEnd) || `allow ${rule.methods.join(', ')};`;
  const variable = userScopedVariable(rule.dataPath);
  const writes = methodsAllowWrite(rule.methods);
  const fixCode = buildFixCode({
    service,
    dataPath: rule.dataPath,
    methods: rule.methods,
    variable,
    mode: kind === 'write-validation' ? 'write-validation' : kind === 'open' ? 'open' : 'check',
  });
  const baseId = `auth-firebase-${kind}-${shortHash(`${file.path}:${rule.service}:${rule.dataPath}:${rule.offset}:${rule.methods.join(',')}:${originalCondition}`)}`;
  const common = {
    id: baseId,
    category: 'auth',
    confidence: 'high',
    evidence: { file: file.path, line, snippet },
    fixLanguage: 'rules',
  };

  if (kind === 'open') {
    const actions = actionsPhrase(service, rule.methods);
    return findingBase({
      ...common,
      severity: writes ? 'critical' : 'high',
      title: `${label} rules let anyone ${actions} ${scope}`,
      what: `\`${file.path}:${line}\` allows \`${rule.methods.join(', ')}\` ${scope} with ${rule.condition ? `\`${shownCondition}\`` : 'no condition at all'}. ${service === 'firestore' ? 'That condition matches every request' : 'That lets every request through'}, so the rule does not restrict who can use this path.`,
      why: service === 'firestore'
        ? 'Firestore Security Rules are the only thing standing between the public Firebase config in every browser and your data. An always-open rule exposes every document on this path to anyone on the internet, including reads, writes, or deletes when those methods are allowed.'
        : "Firebase Storage uses the same public Firebase project config in every browser and enforces access through these rules. An always-open rule lets strangers list, read, upload, overwrite, or delete files whenever those methods are allowed.",
      fix: `Replace the open condition with the ownership or role check your app actually needs. For user data, require \`request.auth != null\` and compare \`request.auth.uid\` to the owner id. If this path is genuinely public, allow only read access and keep writes closed.`,
      fixCode,
      blastRadius: writes
        ? `Anyone with the project's public Firebase config can ${actions} ${scope}, including other users' ${entity}s.`
        : `Anyone with the project's public Firebase config can ${actions} ${scope}, exposing private ${entity}s.`,
      playbook: [
        `Find where your app uses ${rule.dataPath === '/' ? 'this root path' : `\`${rule.dataPath}\``} and decide who should be allowed.`,
        'Replace the open or missing condition with an auth, ownership, or role check and allow only the methods the app needs.',
        `Test with an unauthenticated client and a second signed-in account; both should be denied unless they own the ${entity}.`,
      ],
    });
  }

  if (kind === 'test-mode') {
    return findingBase({
      ...common,
      severity: writes ? 'critical' : 'high',
      title: `${label} rules still use a temporary test-mode date ${scope}`,
      what: `\`${file.path}:${line}\` still uses the Firebase console's temporary test-mode condition (\`${shownCondition}\`) ${scope}. Until that date passes, every request matches; after it passes, every request is denied.`,
      why: "Test mode is designed for a few weeks of setup, not for launch. While the date is in the future, anyone with the public Firebase config can use this path. Once it expires, real users start getting permission errors.",
      fix: 'Replace the request.time date check with a real ownership or role condition, deploy the rules, and confirm the app still works after the temporary date would have passed.',
      fixCode,
      blastRadius: writes
        ? `Until the date passes, anyone can ${actionsPhrase(service, rule.methods)} ${scope}; afterwards legitimate users are locked out.`
        : `Until the date passes, anyone can ${actionsPhrase(service, rule.methods)} ${scope}; afterwards legitimate users are locked out.`,
      playbook: [
        'Open the rules file at the flagged line and confirm the request.time test is still there.',
        'Replace the temporary date with request.auth-based ownership or role checks and deploy the rules.',
        'Test as an anonymous visitor and as a normal signed-in user, then confirm the cut-off date no longer controls access.',
      ],
    });
  }

  if (kind === 'auth-only') {
    return findingBase({
      ...common,
      severity: 'high',
      title: `${label} rule ${scope} only checks that someone is signed in`,
      what: `\`${file.path}:${line}\` allows \`${rule.methods.join(', ')}\` ${scope} whenever the caller is signed in (\`${shownCondition}\`${expandedCondition && expandedCondition !== originalCondition ? `, expanded from the helper to \`${clampText(expandedCondition, 150)}\`` : ''}). Any account that can sign in passes, including a brand-new account.`,
      why: `Being signed in is not the same as owning a specific ${entity}. If a rule only checks \`request.auth != null\`, one user can read or change another user's ${entity} by changing the id in the request.`,
      fix: `Tighten the condition so it ties access to the signed-in user, for example \`request.auth != null && request.auth.uid == ${variable || 'resource.data.ownerId'}\`. Use a custom claim or role check if admins genuinely need broader access.`,
      fixCode,
      blastRadius: `Any signed-in account can ${actionsPhrase(service, rule.methods)} ${scope}, including other users' ${entity}s.`,
      playbook: [
        `Inspect the rule at \`${file.path}:${line}\` and decide which ${entity}s the signed-in user should actually reach.`,
        'Add an ownership check (request.auth.uid against the owner id) or an explicit role claim; do not rely on sign-in alone.',
        `Sign in as a second test user and confirm they cannot access the first user's ${entity}.`,
      ],
    });
  }

  if (kind === 'ownership') {
    return findingBase({
      ...common,
      severity: writes ? 'high' : 'medium',
      title: `${label} rule ${scope} does not check who owns the ${entity}`,
      what: `\`${file.path}:${line}\` targets a user-scoped path (${scope}), but its condition \`${shownCondition}\` does not compare \`request.auth.uid\` with \`${variable}\`${expandedCondition && expandedCondition !== originalCondition ? ` (helpers expand to \`${clampText(expandedCondition, 150)}\`)` : ''}.`,
      why: `The \`${variable}\` value comes from the request path, so the caller chooses it. Without a check that it matches the signed-in user, a caller can swap in another user's id to ${service === 'firestore' ? 'read or change their documents' : 'download or overwrite their files'}.`,
      fix: `Add \`request.auth != null && request.auth.uid == ${variable}\` to the condition, and keep admin overrides behind a custom claim checked in the same rule.`,
      fixCode,
      blastRadius: `Any caller who meets the rest of this condition can ${actionsPhrase(service, rule.methods)} another user's ${entity} by changing \`${variable}\` in the request.`,
      playbook: [
        `Trace how \`${variable}\` is used by the app and confirm whether non-admin users should ever reach another user's ${entity}.`,
        `Tie the rule to the signed-in user with \`request.auth.uid == ${variable}\`, and gate admin access behind a verified custom claim.`,
        `Change the id in the URL to a second test user's ${entity} and confirm the request is denied.`,
      ],
    });
  }

  // write-validation
  const methodLabel = rule.methods.join('/');
  return findingBase({
    ...common,
    severity: 'medium',
    title: `Firestore ${methodLabel} rule ${scope} lets clients change any field`,
    what: `\`${file.path}:${line}\` allows \`${rule.methods.join(', ')}\` ${scope} with \`${shownCondition}\`, but the condition never validates the fields in \`request.resource.data\` or limits which keys can change. A signed-in client can set or overwrite any field on the document, including \`role\`, \`plan\`, \`credits\`, \`isPaid\`, \`price\`, or \`subscription\` if those fields exist.`,
    why: 'Firestore stores every field the client sends in a create or update. Rules are the only server-side gate: if they do not allowlist editable keys, a user can promote themselves, change their plan, or overwrite an owner field even when the ownership check passes.',
    fix: 'Allowlist the fields clients may create or change. Use `request.resource.data.keys().hasOnly([...])` on create and `request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])` on update. Keep role, plan, credits, payment status, price, and owner fields controlled by server code or the Admin SDK.',
    fixCode,
    confidence: 'medium',
    blastRadius: 'A signed-in user can write fields the UI never exposes, which can escalate their role, change billing state, grant themselves credits, or move a document to another owner.',
    playbook: [
      `List the fields a normal client is actually allowed to set on ${rule.dataPath === '/' ? 'this path' : `\`${rule.dataPath}\``}.`,
      'Add field allowlists on create and update, and keep privileged fields (role, plan, credits, isPaid, price, owner ids) server-controlled.',
      'Try saving an extra role or credits field from the browser and confirm Firestore rejects it.',
    ],
  });
}

function buildMissingRulesFinding({ configFile, service, configuredPath, rulesPath }) {
  const label = serviceLabel(service);
  const configText = String(configFile.text ?? '');
  const index = configText.indexOf(configuredPath);
  const loc = lineInfo(configText, index === -1 ? 0 : index);
  const snippet = loc.text.trim().slice(0, 240) || `"${configuredPath}"`;
  return findingBase({
    id: `auth-firebase-missing-rules-${shortHash(`${configFile.path}:${service}:${rulesPath}`)}`,
    category: 'auth',
    severity: 'medium',
    title: `firebase.json configures ${label} rules at \`${configuredPath}\`, but the file is missing`,
    what: `\`${configFile.path}\` points ${label} rules at \`${configuredPath}\`${rulesPath && rulesPath !== configuredPath ? ` (resolved to \`${rulesPath}\`)` : ''}, but no matching file was included in the repository or archive scanned.`,
    why: 'The Firebase CLI reads this path when you deploy. If the rules file is missing or gitignored, deployment fails or leaves previously deployed rules in place - which may still be open or in test mode. NLeaks also cannot review rules it cannot see.',
    fix: `Commit the rules file at \`${rulesPath || configuredPath}\`, or update \`firebase.json\` to point at the file's real path. Deploy and confirm the live rules match the file you reviewed.`,
    fixCode: `// firebase.json\n{\n  "${service}": { "rules": "${configuredPath}" }\n}\n\n// Commit ${rulesPath || configuredPath} next to firebase.json (or at the configured path)\nrules_version = '2';\nservice ${service === 'firestore' ? 'cloud.firestore' : 'firebase.storage'} {\n  // ...your reviewed rules...\n}`,
    fixLanguage: 'rules',
    evidence: { file: configFile.path, line: loc.line, snippet },
    confidence: 'high',
    blastRadius: 'If the path is wrong or the file is gitignored, firebase deploy cannot ship the rules you reviewed and the live project may keep older, possibly open, rules.',
    playbook: [
      `Check \`${configFile.path}\` and confirm the ${label} rules path is \`${configuredPath}\`.`,
      `Commit the rules file at \`${rulesPath || configuredPath}\` or correct the path in firebase.json.`,
      'Run firebase deploy and open the Firebase console to confirm the deployed rules are the reviewed version.',
    ],
  });
}

/**
 * Static Firebase Security Rules audit for repo scans.
 * Reads firestore.rules / storage.rules (and firebase.json references) without
 * running the Firebase emulator or calling Google APIs.
 */
export function scanFirebaseRules(files) {
  const usable = (Array.isArray(files) ? files : []).filter((file) => file && !file.isTest);
  const findings = [];
  const stats = {
    firebaseConfigFiles: 0,
    rulesFilesChecked: 0,
    firestoreRulesFiles: 0,
    storageRulesFiles: 0,
    allowRulesChecked: 0,
    alwaysOpenRules: 0,
    testModeRules: 0,
    authOnlyRules: 0,
    ownershipGaps: 0,
    unrestrictedWrites: 0,
    missingRulesFiles: 0,
  };
  const byPath = new Map(usable.map((file) => [normalizePath(file.path), file]));
  const { configFiles, references } = collectFirebaseConfig(usable);
  stats.firebaseConfigFiles = configFiles.length;

  const targets = new Map();
  const missingSeen = new Set();
  for (const ref of references) {
    const file = byPath.get(ref.rulesPath);
    if (!file) {
      const key = `${ref.configFile.path}:${ref.service}:${ref.rulesPath}`;
      if (missingSeen.has(key)) continue;
      missingSeen.add(key);
      stats.missingRulesFiles += 1;
      findings.push(buildMissingRulesFinding(ref));
      continue;
    }
    const previous = targets.get(ref.rulesPath);
    targets.set(ref.rulesPath, {
      file,
      hint: previous?.hint ?? ref.service,
      referenced: true,
    });
  }

  for (const file of usable) {
    const normalized = normalizePath(file.path);
    const base = normalized.split('/').pop() ?? '';
    let hint = null;
    if (/^firestore(?:\.[^/]+)?\.rules$/i.test(base)) hint = 'firestore';
    else if (/^storage(?:\.[^/]+)?\.rules$/i.test(base)) hint = 'storage';
    if (!hint || targets.has(normalized)) continue;
    targets.set(normalized, { file, hint, referenced: false });
  }

  const seenFindings = new Set();
  const pushFinding = (finding) => {
    const key = `${finding.evidence?.file ?? ''}|${finding.title}`;
    if (seenFindings.has(key)) return;
    seenFindings.add(key);
    findings.push(finding);
  };

  for (const { file, hint } of targets.values()) {
    const parsed = parseRulesFile(file, hint);
    const services = parsed.services.length > 0 ? parsed.services : [hint].filter(Boolean);
    if (services.length > 0) {
      stats.rulesFilesChecked += 1;
      if (services.includes('firestore')) stats.firestoreRulesFiles += 1;
      if (services.includes('storage')) stats.storageRulesFiles += 1;
    }
    for (const rule of parsed.rules) {
      stats.allowRulesChecked += 1;
      const expandedCondition = expandCondition(rule.condition, rule.functions ?? new Map());
      const explicit = rule.condition.trim();
      const open = !explicit || isAlwaysTrueExpr(expandedCondition);
      const testMode = !open && isTestModeExpr(expandedCondition);
      const authOnly = !open && !testMode && isAuthOnlyExpr(expandedCondition);
      const variable = userScopedVariable(rule.dataPath);
      const adminGated = isAdminExpr(expandedCondition);

      if (open) {
        stats.alwaysOpenRules += 1;
        pushFinding(buildRuleFinding({ file, rule, kind: 'open', expandedCondition }));
        continue;
      }
      if (testMode) {
        stats.testModeRules += 1;
        pushFinding(buildRuleFinding({ file, rule, kind: 'test-mode', expandedCondition }));
        continue;
      }
      if (authOnly) {
        stats.authOnlyRules += 1;
        pushFinding(buildRuleFinding({ file, rule, kind: 'auth-only', expandedCondition }));
        continue;
      }
      if (variable && !adminGated && !hasOwnershipCheck(expandedCondition, variable)) {
        stats.ownershipGaps += 1;
        pushFinding(buildRuleFinding({ file, rule, kind: 'ownership', expandedCondition }));
        continue;
      }
      if (
        rule.service === 'firestore'
        && methodsCheckFields(rule.methods)
        && !adminGated
        && !hasFieldValidation(expandedCondition)
      ) {
        stats.unrestrictedWrites += 1;
        pushFinding(buildRuleFinding({ file, rule, kind: 'write-validation', expandedCondition }));
      }
    }
  }

  const checks = [];
  if (stats.firebaseConfigFiles > 0) {
    checks.push(`Read ${plural(stats.firebaseConfigFiles, 'firebase.json')} for Firestore and Storage rules paths.`);
  }
  if (stats.rulesFilesChecked > 0) {
    checks.push(`Read ${plural(stats.rulesFilesChecked, 'Firebase rules file')} (${plural(stats.allowRulesChecked, 'allow rule')}) for always-open rules, test-mode dates, sign-in-only checks, missing ownership, and unrestricted Firestore writes. Firebase rules are checked statically; the emulator is not run.`);
  } else if (stats.firebaseConfigFiles > 0) {
    checks.push('Firebase config was found, but no Firestore or Storage rules files were included to scan.');
  }
  if (stats.missingRulesFiles > 0) {
    checks.push(`${plural(stats.missingRulesFiles, 'rules file')} referenced by firebase.json ${stats.missingRulesFiles === 1 ? 'was' : 'were'} missing from the scanned files.`);
  }

  return { findings, stats, checks };
}
