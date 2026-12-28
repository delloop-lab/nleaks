import { maskSqlComments, splitSqlStatements } from './database.js';
import {
  JS_CODE,
  JS_STRING,
  classifyJs,
  findingBase,
  findMatching,
  hashValue,
  jsCodeOnly,
  lineInfo,
  maskSecret,
  normalizePath,
  plural,
  stripJsComments,
} from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

const CODE_EXT = /\.(?:[cm]?[jt]sx?|vue|svelte|py|rb|php|java|kt|go)$/i;

function maskedSource(file) {
  const path = normalizePath(file.path);
  const text = String(file.text ?? '');
  if (/\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(path)) return stripJsComments(text);
  if (/\.py$/i.test(path)) return text.replace(/^[ \t]*#.*$/gm, (line) => ' '.repeat(line.length));
  return text;
}

function shortExcerpt(line) {
  return line.trim().slice(0, 240);
}

// ---------------------------------------------------------------------------
// Raw SQL built from strings
// ---------------------------------------------------------------------------

const REQUEST_INPUT_HINT = /(?<![.\w])(?:req|request|body|params|query|searchParams|args|form|input|cookies?|headers?)\b/i;

function scanSqlInterpolation(file, text, findings, stats, isCode = () => true) {
  const candidates = [];
  const seen = new Set();
  const add = (index, kind) => {
    if (!isCode(index)) return;
    const loc = lineInfo(text, index);
    const key = `${loc.line}:${kind}`;
    if (seen.has(key)) return;
    seen.add(key);
    candidates.push({ index, kind, loc });
  };

  // prisma.$queryRawUnsafe(...) is explicitly the unsafe API.
  let match;
  const unsafeRe = /\$queryRawUnsafe\s*\(/g;
  while ((match = unsafeRe.exec(text)) !== null) add(match.index, 'unsafe');

  // .query(`... ${x}`) / .execute(`... ${x}`) / .raw(`... ${x}`) with SQL keywords or query method.
  const templateRe = /\.(?:query|execute|exec|raw|rawQuery|run)\s*\(\s*`([^`]*\$\{[^`]*)`/g;
  while ((match = templateRe.exec(text)) !== null) {
    const method = match[0].slice(0, match[0].indexOf('(')).toLowerCase();
    const body = match[1];
    const isQueryMethod = /^\.(?:query|raw|rawquery)$/.test(method);
    if (isQueryMethod || /\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|WHERE|FROM)\b/i.test(body)) {
      add(match.index, 'template');
    }
  }

  // "SELECT ... " + variable / string concatenation.
  const concatRe = /\.(?:query|execute|exec|raw|rawQuery|run)\s*\(\s*(?:["'`][^"'`\n]*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|WHERE|FROM)[^"'`\n]*["'`]\s*\+\s*[\w$.[\]()]+|\w+\s*\+\s*["'`][^"'`\n]*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER))/gi;
  while ((match = concatRe.exec(text)) !== null) add(match.index, 'concat');

  // Python f-string or .format()/`%` SQL in execute().
  const pyLineRe = /\.(?:execute|executemany)\s*\(\s*(?:f["'][^"'\n]*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)[^"'\n]*\{|["'][^"'\n]*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)[^"'\n]*(?:["']\s*%\s*[\w(]|["']\s*\.format\s*\())/gi;
  while ((match = pyLineRe.exec(text)) !== null) add(match.index, 'python');

  // Template literal assigned to a query variable then passed to query — cover common two-line pattern.
  const sqlTemplateVar = /(?:const|let|var)\s+(\w+)\s*=\s*`([^`]*\$\{[^`]*)`/g;
  while ((match = sqlTemplateVar.exec(text)) !== null) {
    const varName = match[1];
    if (!/\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)\b/i.test(match[2])) continue;
    const useRe = new RegExp(`\\.(?:query|execute|exec|raw|rawQuery|run)\\s*\\(\\s*${varName}\\b`);
    if (useRe.test(text)) add(match.index, 'template-var');
  }

  for (const candidate of candidates.slice(0, 3)) {
    stats.sqlInterpolation += 1;
    const line = candidate.loc.text;
    const userControlled = REQUEST_INPUT_HINT.test(line) || REQUEST_INPUT_HINT.test(file.text.slice(Math.max(0, candidate.index - 160), candidate.index + 220));
    const severity = candidate.kind === 'unsafe' || userControlled ? 'critical' : 'high';
    const title = candidate.kind === 'unsafe'
      ? 'Your code sends raw SQL through `$queryRawUnsafe`'
      : userControlled
        ? 'A SQL query is built by inserting request data directly into the string'
        : 'A SQL query is built by pasting values into the string';
    findings.push(
      findingBase({
        id: `code-sql-injection-${shortHash(`${file.path}:${candidate.loc.line}:${candidate.kind}`)}`,
        category: 'code',
        severity,
        title,
        what: `\`${file.path}:${candidate.loc.line}\` builds SQL by concatenating or interpolating values into the query string${userControlled ? ', and nearby code reads from the request' : ''}. The database receives the final mixed string, not code plus separate values.`,
        why: 'When a value like a search term, id, or sort option is pasted into SQL, a quote in that value can end the query early and start a new one. An attacker can read other users’ rows, edit or delete data, or sometimes run commands on the database server.',
        fix: 'Use parameterized queries (placeholders like $1 or ?) and pass values in a separate array. With Prisma, use the tagged-template `$queryRaw` instead of `$queryRawUnsafe`; with Drizzle or node-postgres use `sql` template values or `pool.query(text, values)`.',
        fixCode: `// Node-postgres: values stay separate from SQL\nconst { rows } = await pool.query(\n  "SELECT id, title FROM notes WHERE user_id = $1 AND title ILIKE $2",\n  [session.user.id, \`%\${search}%\`],\n);\n\n// Prisma: tagged template is parameterized\nconst rows = await prisma.$queryRaw\`SELECT * FROM notes WHERE user_id = \${userId}\`;`,
        fixLanguage: 'ts',
        evidence: { file: file.path, line: candidate.loc.line, snippet: shortExcerpt(line) },
        confidence: 'high',
        blastRadius: 'Anyone who can influence the interpolated value can read or modify any row the database user can reach — often every table, including other customers’ accounts.',
        playbook: [
          `Find the interpolated or concatenated values in the query at ${file.path}:${candidate.loc.line}.`,
          'Rewrite the query with placeholders and pass the values separately (or use the safe tagged-template API).',
          'Send a value containing a single quote and confirm it is treated as text, not SQL.',
        ],
      }),
    );
  }
}

// ---------------------------------------------------------------------------
// eval / dynamic code execution
// ---------------------------------------------------------------------------

function scanDynamicExecution(file, text, findings, stats, isCode = () => true) {
  const patterns = [
    {
      name: 'eval',
      re: /\beval\s*\(/g,
      label: 'eval() runs whatever string it is given',
    },
    {
      name: 'Function',
      re: /\bnew\s+Function\s*\(/g,
      label: 'new Function() builds code from a string at runtime',
    },
    {
      name: 'vm',
      re: /\bvm\s*\.\s*runIn(?:New|This)?Context\s*\(/g,
      label: 'vm.runInContext() executes dynamically built code',
    },
    {
      name: 'timer-string',
      re: /\b(?:setTimeout|setInterval)\s*\(\s*["'`]/g,
      label: 'setTimeout/setInterval is given code as a string',
    },
    {
      name: 'child-exec',
      re: /\b(?:exec|execSync)\s*\(\s*(?:["'`][^"'`]*["'`]\s*\+|`[^`]*\$\{|[^"'`\s)]+\s*\+)/g,
      label: 'A shell command is built from concatenated strings',
    },
  ];
  let count = 0;
  for (const pattern of patterns) {
    pattern.re.lastIndex = 0;
    let match;
    while ((match = pattern.re.exec(text)) !== null && count < 2) {
      if (!isCode(match.index)) continue;
      const loc = lineInfo(text, match.index);
      const around = file.text.slice(Math.max(0, match.index - 200), match.index + 260);
      const userControlled = REQUEST_INPUT_HINT.test(around);
      const isShell = pattern.name === 'child-exec';
      const severity = userControlled ? 'critical' : isShell ? 'high' : 'medium';
      stats.dynamicExecution += 1;
      count += 1;
      const title = isShell
        ? 'A shell command is built by joining strings together'
        : `Dynamic code execution: ${pattern.label}`;
      findings.push(
        findingBase({
          id: `code-dynamic-exec-${shortHash(`${file.path}:${loc.line}:${pattern.name}`)}`,
          category: 'code',
          severity,
          title,
          what: `\`${file.path}:${loc.line}\` uses \`${pattern.name === 'timer-string' ? 'a string timer callback' : pattern.name}\`${userControlled ? ' near values that come from the request' : ''}. The code being run is assembled at runtime instead of being fixed source code.`,
          why: 'Dynamic execution turns data into code. If any part of the string can be shaped by a visitor — a query parameter, header, webhook body, or stored value — that visitor can run their own JavaScript or shell command on your server with your environment variables and database access.',
          fix: isShell
            ? 'Use `execFile`/`spawn` with an argument array instead of building a shell string, and allowlist the command and arguments. Never pass request data into a shell.'
            : 'Remove eval/new Function/string timers. Use JSON.parse for data, a lookup table of allowed handlers, or real functions passed directly to setTimeout.',
          fixCode: isShell
            ? `import { execFile } from "node:child_process";\n\n// Arguments are passed separately; no shell parses them\nawait new Promise((resolve, reject) => {\n  execFile("convert", ["input.png", "output.jpg"], (err) => (err ? reject(err) : resolve()));\n});`
            : `// Instead of eval(input), map allowed actions to real functions\nconst handlers = { preview: renderPreview, export: exportFile };\nconst handler = handlers[action];\nif (!handler) return Response.json({ error: "Unknown action" }, { status: 400 });\nhandler(payload);`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: shortExcerpt(loc.text) },
          confidence: userControlled ? 'high' : 'medium',
          blastRadius: userControlled
            ? 'A visitor can run arbitrary code on your server, reading environment secrets, querying the database, and taking over the deployment.'
            : 'If any input path can reach this call, it becomes remote code execution in the server process. Even without user input it makes the app harder to audit and unsafe to extend.',
          playbook: [
            `Locate where the string passed to ${pattern.name === 'timer-string' ? 'setTimeout/setInterval' : pattern.name} comes from at ${file.path}:${loc.line}.`,
            isShell
              ? 'Replace the shell string with execFile/spawn and an argument array plus an allowlist.'
              : 'Replace dynamic execution with JSON.parse, a fixed handler map, or a direct function reference.',
            'Search for all other eval/new Function/string timer calls and test with hostile input.',
          ],
        }),
      );
    }
  }
}

// ---------------------------------------------------------------------------
// SSRF: server-side fetch of a URL supplied by the visitor
// ---------------------------------------------------------------------------

function scanSsrf(file, text, findings, stats, isCode = () => true) {
  const sinks = [];
  const directRe = /\b(?:fetch|axios(?:\.(?:get|post|put|request))?|got(?:\.(?:get|post))?|ky(?:\.(?:get|post))?|undici\.request|http\.get|https\.get|request)\s*\(\s*(?:req|request)\.(?:query|body|params)(?:\.\w+|\[\s*["'][^"']+["']\s*\])?/g;
  let match;
  while ((match = directRe.exec(text)) !== null) {
    if (!isCode(match.index)) continue;
    const loc = lineInfo(text, match.index);
    sinks.push({ index: match.index, loc, direct: true, note: 'request value passed directly as the URL' });
  }

  const tainted = new Map();
  const assignRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:new\s+URL\s*\(\s*)?(?:String\s*\(\s*)?(?:req|request)\.(?:query|body|params)(?:\.\w+|\[\s*["'][^"']+["']\s*\])?/g;
  while ((match = assignRe.exec(text)) !== null) {
    tainted.set(match[1], match.index);
  }
  const destructRe = /\b(?:const|let|var)\s*\{([^}]{1,200})\}\s*=\s*(?:await\s+)?(?:req|request)\.(?:query|body|params|json\s*\(\s*\)|formData\s*\(\s*\))/g;
  while ((match = destructRe.exec(text)) !== null) {
    for (const part of match[1].split(',')) {
      const name = part.trim().split(/[:=]/)[0].trim();
      if (/^[A-Za-z_$][\w$]*$/.test(name)) tainted.set(name, match.index);
    }
  }
  // Python request input.
  const pyDirect = /\b(?:requests\.(?:get|post|put|head|request)|urllib\.request\.urlopen|urlopen|httpx\.(?:get|post)|aiohttp)\s*\(\s*request\.(?:args|form|json|values|get_json\(\))(?:\.get\([^)]*\)|\[[^\]]+\]|\.\w+)?/g;
  while ((match = pyDirect.exec(text)) !== null) {
    if (!isCode(match.index)) continue;
    const loc = lineInfo(text, match.index);
    sinks.push({ index: match.index, loc, direct: true, note: 'request value passed directly as the URL' });
  }
  const pyAssign = /\b([A-Za-z_]\w*)\s*=\s*request\.(?:args|form|values)\.get\s*\([^)]*\)|\b([A-Za-z_]\w*)\s*=\s*request\.(?:json|get_json\(\))(?:\.get\([^)]*\)|\[[^\]]+\])?/g;
  while ((match = pyAssign.exec(text)) !== null) {
    tainted.set(match[1] || match[2], match.index);
  }

  const sinkNames = ['fetch', 'axios.get', 'axios.post', 'axios', 'got.get', 'got', 'ky.get', 'ky', 'undici.request', 'http.get', 'https.get', 'request', 'requests.get', 'requests.post', 'requests.request', 'urlopen', 'httpx.get', 'httpx.post'];
  for (const [varName] of tainted) {
    const escaped = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    for (const sink of sinkNames) {
      const escapedSink = sink.replace(/\./g, '\\.');
      const re = new RegExp(`\\b${escapedSink}\\s*\\(\\s*${escaped}(?![\\w$])`, 'g');
      let hit;
      while ((hit = re.exec(text)) !== null) {
        if (!isCode(hit.index)) continue;
        // Only consider uses after the assignment (or anywhere for handler-scoped variables).
        const loc = lineInfo(text, hit.index);
        sinks.push({ index: hit.index, loc, direct: false, note: `\`${varName}\` came from the request` });
      }
    }
  }

  if (sinks.length === 0) return;
  const chosen = sinks.sort((a, b) => a.index - b.index).slice(0, 2);
  const seenLines = new Set();
  for (const sink of chosen) {
    if (seenLines.has(sink.loc.line)) continue;
    seenLines.add(sink.loc.line);
    stats.ssrf += 1;
    findings.push(
      findingBase({
        id: `code-ssrf-${shortHash(`${file.path}:${sink.loc.line}`)}`,
        category: 'code',
        severity: sink.direct ? 'critical' : 'high',
        title: 'Your server fetches a URL taken from the request (SSRF)',
        what: `\`${file.path}:${sink.loc.line}\` makes an outbound request to a URL the caller can choose (${sink.note}). The server, not the visitor’s browser, performs the fetch.`,
        why: 'The server can reach things the visitor cannot: cloud metadata at 169.254.169.254, internal admin panels, databases, and localhost services. An attacker can also use it to scan your private network or read cloud credentials. Even with an allowlist, redirects and DNS tricks can bypass naive checks.',
        fix: 'Do not accept arbitrary URLs. Accept an id or enum, map it to a fixed URL server-side, or validate against an exact host allowlist. When fetching, resolve DNS first, block private/link-local/loopback IPs on every redirect, disable redirects, and use a short timeout.',
        fixCode: `// Accept an id or known key, then look up the URL yourself\nconst allow = new Map([\n  ["docs", "https://docs.example.com/"],\n  ["status", "https://status.example.com/api"],\n]);\nconst base = allow.get(String(req.query.target ?? ""));\nif (!base) return Response.json({ error: "Unknown target" }, { status: 400 });\n\nconst res = await fetch(base, { redirect: "manual", signal: AbortSignal.timeout(5000) });`,
        fixLanguage: 'ts',
        evidence: { file: file.path, line: sink.loc.line, snippet: shortExcerpt(sink.loc.text) },
        confidence: sink.direct ? 'high' : 'medium',
        blastRadius: sink.direct
          ? 'Any visitor can make your server send requests to internal services and cloud metadata endpoints, potentially stealing cloud credentials and reaching every customer’s data.'
          : 'If an attacker can control this request value, they can direct your server at internal networks and cloud metadata, exposing credentials or internal services.',
        playbook: [
          `Trace the URL used at ${file.path}:${sink.loc.line} back to the request parameter.`,
          'Replace arbitrary URL input with an id mapped to a fixed server-side URL or an exact host allowlist.',
          'Block private/link-local IPs after DNS resolution, turn off redirects, and test with http://169.254.169.254/.',
        ],
      }),
    );
  }
}

// ---------------------------------------------------------------------------
// Weak password hashing
// ---------------------------------------------------------------------------

const PASSWORD_WORD = /\b(?:password|passwd|pwd|passphrase|user_?pass)\b/i;

function scanPasswordHashing(file, text, findings, stats, kinds = null) {
  const lines = [];
  const startOffset = [];
  let lineStart = 0;
  for (let i = 0; i <= text.length; i += 1) {
    if (i !== text.length && text[i] !== '\n') continue;
    let lineEnd = i;
    if (lineEnd > lineStart && text[lineEnd - 1] === '\r') lineEnd -= 1;
    startOffset.push(lineStart);
    lines.push(text.slice(lineStart, lineEnd));
    lineStart = i + 1;
  }
  const codeText = kinds ? jsCodeOnly(text, kinds) : null;
  const codeLines = codeText ? codeText.split(/\r?\n/) : null;
  const isCodeMatch = (index, match) => {
    if (!kinds || !match) return true;
    const offset = (startOffset[index] ?? 0) + match.index;
    return kinds[offset] === JS_CODE;
  };
  const report = (lineIndex, severity, algorithm, detail, fixCode, fixLanguage = 'ts') => {
    const lineNo = lineIndex + 1;
    if (findings.some((finding) => finding.id === `code-weak-hash-${shortHash(`${file.path}:${algorithm}`)}`)) return;
    stats.weakPasswordHashing += 1;
    const line = lines[lineIndex] ?? '';
    findings.push(
      findingBase({
        id: `code-weak-hash-${shortHash(`${file.path}:${algorithm}`)}`,
        category: 'code',
        severity,
        title: `Passwords are hashed with ${algorithm}`,
        what: `\`${file.path}:${lineNo}\` hashes a password with ${algorithm}${detail}. Fast, general-purpose hashes are designed to be quick, which is exactly what password cracking wants.`,
        why: 'If your database is ever leaked, attackers can try billions of MD5/SHA guesses per second on a GPU. Unsalted or fast hashes reveal common passwords in seconds, and the same password then unlocks other sites where users reused it.',
        fix: 'Hash passwords with a slow, memory-hard algorithm built for passwords: Argon2id (preferred) or bcrypt with a cost of at least 12. Each password must get its own random salt, and you should rehash on next login when you raise the cost.',
        fixCode,
        fixLanguage,
        evidence: { file: file.path, line: lineNo, snippet: shortExcerpt(line) },
        confidence: 'high',
        blastRadius: 'A leaked user table turns into readable passwords for many accounts, and password reuse lets attackers sign in to users’ other services too.',
        playbook: [
          `Replace ${algorithm} with Argon2id or bcrypt (cost 12+) wherever passwords are hashed at ${file.path}:${lineNo}.`,
          'On the next successful login, detect old hash formats and rehash the password with the new algorithm.',
          'Confirm new signups store the new hash format and old weak hashes are migrated over time.',
        ],
      }),
    );
  };

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const contextLines = codeLines ?? lines;
    const windowText = [contextLines[index - 1] ?? '', contextLines[index] ?? '', contextLines[index + 1] ?? ''].join('\n');
    if (!PASSWORD_WORD.test(windowText)) continue;
    const hashMatch = line.match(/\bhashlib\.(?:md5|sha1|sha256)\s*\(|\b(?:md5|sha1|sha256)\s*\(\s*\$?(?:password|passwd|pwd)/i);
    if (hashMatch && isCodeMatch(index, hashMatch)) {
      const algo = line.match(/hashlib\.(\w+)|\b(md5|sha1|sha256)\s*\(/i)?.[1] ?? line.match(/\b(md5|sha1|sha256)\s*\(/i)?.[1] ?? 'a fast hash';
      const lc = algo.toLowerCase();
      if (lc === 'md5' || lc === 'sha1') report(index, 'high', lc.toUpperCase(), ' — an unsalted fast hash designed for checksums, not passwords', `from argon2 import PasswordHasher\n\nph = PasswordHasher()\nhashed = ph.hash(password)`, 'python');
      else if (lc === 'sha256') report(index, 'medium', 'unsalted SHA-256', ' — a fast hash that is easy to brute-force', `import bcrypt\n\nhashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))`, 'python');
    }
    const createHash = line.match(/createHash\s*\(\s*["'](md5|sha1|sha256|sha512)["']\s*\)/i);
    if (createHash && isCodeMatch(index, createHash)) {
      const algo = createHash[1].toLowerCase();
      if (algo === 'md5' || algo === 'sha1') {
        report(index, 'high', algo.toUpperCase(), ' — an unsalted fast hash designed for checksums, not passwords', `import bcrypt from "bcryptjs";\n\nconst hash = await bcrypt.hash(password, 12);\n// verify: await bcrypt.compare(password, user.passwordHash)`);
      } else {
        report(index, 'medium', `unsalted ${algo.toUpperCase()}`, ' — a fast hash that attackers can brute-force quickly', `import argon2 from "argon2";\n\nconst hash = await argon2.hash(password, { type: argon2.argon2id });\n// verify: await argon2.verify(user.passwordHash, password)`);
      }
    }
    const md5Call = line.match(/["'`](?:md5|sha1)["']\s*\)|(?:\bmd5|\bsha1)\s*\(\s*\$?(?:password|passwd|pwd)/i);
    if (md5Call && isCodeMatch(index, md5Call) && !createHash && !/hashlib\./i.test(line)) {
      const algo = /sha1/i.test(md5Call[0]) ? 'SHA-1' : 'MD5';
      report(index, 'high', algo, ' — an unsalted fast hash designed for checksums, not passwords', `// Use a password-specific library (bcrypt or argon2) instead of ${algo}.`);
    }
    const bcryptHash = line.match(/bcrypt\.(?:hash|hashSync|genSalt|genSaltSync)\s*\(\s*(?:[^,()]+,\s*)?(\d+)\s*[,)]/);
    if (bcryptHash && isCodeMatch(index, bcryptHash)) {
      const rounds = Number(bcryptHash[1]);
      if (Number.isFinite(rounds) && rounds > 0 && rounds < 10) {
        report(index, 'medium', `bcrypt with cost ${rounds}`, ' — the work factor is low enough to crack quickly', `const hash = await bcrypt.hash(password, 12);`, 'ts');
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Unbounded DELETE / UPDATE
// ---------------------------------------------------------------------------

const SEED_SCRIPT_PATH = /(?:^|\/)(?:seeds?|fixtures?|mocks?|scripts?|tooling|migrations?)(?:\/|\.|-|_)|(?:^|\/)(?:seed|fixture|mock)\.[^/]+$/i;

function scanSqlFileDml(file, findings, stats) {
  const masked = maskSqlComments(String(file.text ?? ''));
  const statements = splitSqlStatements(masked);
  for (const statement of statements) {
    const sql = statement.text.trim();
    if (!sql) continue;
    let kind = null;
    if (/^DELETE\s+FROM\b/i.test(sql) && !/\bWHERE\b/i.test(sql)) kind = 'delete';
    else if (/^UPDATE\s+[\w."`[\]]+\s+SET\b/i.test(sql) && !/\bWHERE\b/i.test(sql)) kind = 'update';
    else if (/^TRUNCATE\b/i.test(sql)) kind = 'truncate';
    if (!kind) continue;
    addUnboundedDmlFinding(file, statement.offset ?? 0, kind, { confidence: 'high' }, findings, stats);
  }
}

function addUnboundedDmlFinding(file, index, kind, extra, findings, stats) {
  const loc = lineInfo(file.text, index);
  const id = `code-unbounded-dml-${shortHash(`${file.path}:${loc.line}:${kind}`)}`;
  if (findings.some((finding) => finding.id === id)) return;
  stats.unboundedDml += 1;
  const labels = {
    delete: 'DELETE with no WHERE clause',
    update: 'UPDATE with no WHERE clause',
    truncate: 'TRUNCATE',
    prisma: 'deleteMany/updateMany without a where filter',
    mongo: 'remove/deleteMany with an empty filter',
  };
  const isSql = kind === 'delete' || kind === 'update' || kind === 'truncate';
  const title = kind === 'delete'
    ? 'A DELETE statement removes every row in the table'
    : kind === 'update'
      ? 'An UPDATE statement changes every row in the table'
      : kind === 'truncate'
        ? 'A TRUNCATE statement wipes a whole table'
        : kind === 'prisma'
          ? 'A Prisma bulk delete/update has no where filter'
          : 'A Mongoose delete removes every document matching an empty filter';
  findings.push(
    findingBase({
      id,
      category: 'code',
      severity: 'high',
      title,
      what: `\`${file.path}:${loc.line}\` runs ${labels[kind]}. The statement is not limited to one user, one id, or one tenant — every row in the table matches.`,
      why: 'One bug, a missing validation, or a crafted request can empty or overwrite the whole table in a single call. If this runs from an API route, admin panel, or background job without an ownership/tenant filter, a single bad request wipes every customer’s data with no confirmation step.',
      fix: 'Add a WHERE clause (or a `where` filter / non-empty Mongoose filter) that scopes the delete or update to the exact ids, user, or tenant you mean to change. For seeded resets or maintenance, keep them in a script that is never imported by production routes.',
      fixCode: isSql
        ? `-- Delete only one user’s note (never the whole table)\nDELETE FROM notes WHERE id = $1 AND user_id = $2;\n\n-- Update only the rows that belong to the caller\nUPDATE notes SET archived = true WHERE user_id = $1 AND id = $2;`
        : `// Prisma: scope the bulk call to the caller\nawait prisma.note.deleteMany({ where: { userId: session.user.id, id } });\nawait prisma.note.updateMany({\n  where: { userId: session.user.id, id },\n  data: { archived: true },\n});\n\n// Mongoose: never pass an empty filter\nawait Note.deleteMany({ _id: id, userId: session.user.id });`,
      fixLanguage: isSql ? 'sql' : 'ts',
      evidence: { file: file.path, line: loc.line, snippet: shortExcerpt(loc.text) },
      confidence: extra.confidence ?? 'medium',
      blastRadius: 'The entire table — every customer’s notes, orders, or account records — can be erased or overwritten in one call if any request reaches this statement.',
      playbook: [
        `Open ${file.path}:${loc.line} and trace what filters the DELETE/UPDATE.`,
        'Add a WHERE / where / non-empty filter that scopes the operation to specific rows, a user, or a tenant.',
        'Run the query inside a transaction against a copy of real data and confirm only the intended rows change.',
      ],
    }),
  );
}

function scanCodeDml(file, text, findings, stats) {
  // Prisma / Mongoose bulk calls.
  const bulkRe = /\b(deleteMany|updateMany|remove)\s*\(/g;
  let match;
  while ((match = bulkRe.exec(text)) !== null) {
    const method = match[1];
    const open = match.index + match[0].length - 1;
    const close = findMatching(text, open, '(', ')');
    const args = text.slice(open + 1, close === -1 ? Math.min(text.length, open + 160) : close).trim();
    if (method === 'remove') {
      if (args === '' || /^\{\s*\}$/.test(args)) addUnboundedDmlFinding(file, match.index, 'mongo', {}, findings, stats);
      continue;
    }
    const hasWhere = /\bwhere\b/.test(args);
    const emptyWhere = /\bwhere\s*:\s*\{\s*\}/.test(args);
    if (emptyWhere) {
      addUnboundedDmlFinding(file, match.index, 'prisma', {}, findings, stats);
      continue;
    }
    if (hasWhere) continue;
    // Mongoose accepts the filter directly (`deleteMany({ expired: true })`), so a
    // non-empty object without `where` is left alone unless it is clearly a Prisma
    // updateMany payload (`data:`) or an empty filter.
    if (args === '' || /^\{\s*\}$/.test(args)) {
      addUnboundedDmlFinding(file, match.index, 'prisma', {}, findings, stats);
    } else if (method === 'updateMany' || /\bdata\s*:/.test(args)) {
      addUnboundedDmlFinding(file, match.index, 'prisma', {}, findings, stats);
    }
  }

  // Raw SQL strings inside code.
  const sqlStrRe = /(['"`])((?:\s*)(?:DELETE\s+FROM|UPDATE\s+[\w."`[\]]+\s+SET|TRUNCATE\s+(?:TABLE\s+)?)\b[^'"`]*?)\1/gi;
  while ((match = sqlStrRe.exec(text)) !== null) {
    const body = match[2];
    if (/^TRUNCATE/i.test(body.trim())) {
      addUnboundedDmlFinding(file, match.index, 'truncate', { confidence: 'medium' }, findings, stats);
    } else if (!/\bWHERE\b/i.test(body)) {
      const kind = /^\s*DELETE/i.test(body) ? 'delete' : 'update';
      addUnboundedDmlFinding(file, match.index, kind, { confidence: 'medium' }, findings, stats);
    }
  }
}

function scanUnboundedDml(file, text, findings, stats) {
  const path = normalizePath(file.path);
  if (SEED_SCRIPT_PATH.test(path)) return;
  if (/\.sql$/i.test(path) || file.kind === 'sql') {
    scanSqlFileDml(file, findings, stats);
    return;
  }
  if (!CODE_EXT.test(path)) return;
  scanCodeDml(file, text, findings, stats);
}

// ---------------------------------------------------------------------------
// Upload validation
// ---------------------------------------------------------------------------

const UPLOAD_LIBRARY = /\b(?:multer|busboy|formidable|IncomingForm|FileInterceptor|UploadFile|FilesInterceptor)\b/;
const UPLOAD_FORM_FILE = /\.formData\s*\(\s*\)[\s\S]{0,400}?\.get\s*\(\s*['"](?:file|files|image|images|avatar|upload|attachment|document|media|photo|pdf|resume)['"]\s*\)/i;
const UPLOAD_SIZE_CHECK = /\b(?:MAX_(?:FILE_)?SIZE|max(?:File)?Size|maxBytes|sizeLimit|bodySizeLimit|limits\s*:\s*\{|content-length)\b|\.size\s*[<>]=?\s*\w|file\.size|fileSize/i;
const UPLOAD_TYPE_CHECK = /\b(?:ALLOWED_(?:MIME|MIME_TYPES?|TYPES?|EXTENSIONS?|FILE_TYPES?)|allowed(?:Mime|MimeTypes?|Types?|Extensions?|FileTypes?)|mimeType|mimetype|fileType|extname)\b|\.type\s*(?:===?|!==?|\.includes)|['"](?:image\/(?:png|jpe?g|gif|webp|avif|svg\+xml)|application\/pdf|text\/plain)['"]|\.(?:png|jpe?g|gif|webp|pdf)['"]|\.endsWith\s*\(\s*['"]\./i;
const UPLOAD_MAGIC_CHECK = /\b(?:magic(?:Bytes|Number)?|fileTypeFrom|detectFileType|fileSignature|firstBytes|readFirstBytes|looksLikeZip|0x89|0xffd8|ffd8ff|89504e47|504b0304)\b|%PDF|PK\\x03\\x04|0x25\s*,\s*0x50\s*,\s*0x44\s*,\s*0x46|0x50\s*,\s*0x4b\s*,\s*0x03\s*,\s*0x04/i;

function scanUploadValidation(file, text, findings, stats, isCodeAt = () => true, codeText = text) {
  const path = normalizePath(file.path);
  if (!/\.(?:[cm]?[jt]sx?|py|rb|php)$/i.test(path)) return;
  const libraryHit = UPLOAD_LIBRARY.test(codeText);
  const reqFilesHit = /\b(?:req|request)\.files\b/.test(codeText);
  const formDataHit = /\.formData\s*\(\s*\)/.test(codeText) && UPLOAD_FORM_FILE.test(text);
  const isUpload = libraryHit || reqFilesHit || formDataHit;
  if (!isUpload) return;

  stats.uploadHandlers += 1;
  const hasSize = UPLOAD_SIZE_CHECK.test(text);
  const hasType = UPLOAD_TYPE_CHECK.test(text);
  const hasMagic = UPLOAD_MAGIC_CHECK.test(text);
  if (!hasSize || !hasType) {
    const id = `code-upload-validation-${shortHash(`${path}:${hasSize ? 'type' : hasType ? 'size' : 'both'}`)}`;
    if (!findings.some((finding) => finding.id === id)) {
      stats.uploadValidationGaps += 1;
      const firstLine = text.split(/\r?\n/).find((line) => line.trim())?.trim() ?? '';
      const missing = [!hasSize ? 'a maximum file size' : null, !hasType ? 'an allowed MIME/extension list (and magic-byte check)' : null].filter(Boolean).join(' and ');
      const title = !hasSize && !hasType
        ? 'File upload handler has no size cap or type allowlist'
        : !hasSize
          ? 'File upload handler does not cap the file size'
          : 'File upload handler accepts any file type';
      findings.push(
        findingBase({
          id,
          category: 'code',
          severity: hasType ? 'medium' : 'high',
          title,
          what: `\`${file.path}\` accepts user uploads, but we found no ${missing}. The handler trusts whatever bytes and size the visitor sends.${hasMagic ? '' : ''}`,
          why: 'An upload handler without a size cap can be filled until storage or the bill runs out. Without a type allowlist, visitors can upload HTML, SVG, or scripts and, if the file is served from your domain, run them against other users. Checking only the filename extension or the browser-supplied `Content-Type` is easy to bypass.',
          fix: 'Reject files larger than a fixed limit before reading them into memory. Allow only the specific MIME types and extensions you need, and confirm the first bytes (magic numbers) match the claimed type before storing or serving the file.',
          fixCode: `const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB, match your plan\nconst ALLOWED = new Map([\n  ["image/png", [0x89, 0x50, 0x4e, 0x47]],\n  ["image/jpeg", [0xff, 0xd8, 0xff]],\n]);\n\nexport async function POST(req: Request) {\n  const form = await req.formData();\n  const file = form.get("file");\n  if (!(file instanceof File)) return Response.json({ error: "No file" }, { status: 400 });\n  if (file.size > MAX_UPLOAD_BYTES) return Response.json({ error: "File too large" }, { status: 413 });\n  const expected = ALLOWED.get(file.type);\n  const head = new Uint8Array(await file.slice(0, expected?.length ?? 0).arrayBuffer());\n  if (!expected || !expected.every((byte, index) => head[index] === byte)) {\n    return Response.json({ error: "Unsupported file type" }, { status: 415 });\n  }\n  // Store under a random name, never the visitor-supplied filename.\n  return Response.json({ ok: true });\n}`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: 1, snippet: (text.split(/\r?\n/).find((line) => /formData|multer|busboy|formidable|UploadFile|FileInterceptor|files/.test(line)) ?? firstLine).trim().slice(0, 240) },
          confidence: 'medium',
          blastRadius: hasType ? 'Anyone can upload arbitrarily large files, exhausting storage or bandwidth for every user.' : 'Visitors can upload executable HTML/SVG or oversized files; served from your domain, that can turn into stored XSS against signed-in users or a storage-exhaustion outage.',
          playbook: [
            `Find the upload handler in ${path} and list the file types it really needs.`,
            'Enforce a maximum byte size before buffering, and reject anything outside an explicit MIME + extension allowlist.',
            'Verify the file’s first bytes, rename it to a random id, and test with an oversized .html/.svg file and a disguised .png.',
          ],
        }),
      );
    }
  }

  // Size and type checks are not enough on their own: the browser-supplied MIME type and
  // the filename extension are both attacker-controlled. Verify the file's first bytes.
  if (hasSize && hasType && !hasMagic) {
    const id = `code-upload-validation-${shortHash(`${path}:magic`)}`;
    if (!findings.some((finding) => finding.id === id)) {
      stats.uploadValidationGaps += 1;
      const firstLine = text.split(/\r?\n/).find((line) => line.trim())?.trim() ?? '';
      findings.push(
        findingBase({
          id,
          category: 'code',
          severity: 'medium',
          title: 'Upload handler checks the declared file type, not the file’s actual bytes',
          what: `\`${file.path}\` caps upload size and checks a MIME type, extension, or the browser-supplied \`file.type\`, but we found no check of the file’s magic bytes. A visitor can claim any \`Content-Type\` or rename a file to a trusted extension.`,
          why: 'Type checks based on the filename or the `Content-Type` header are controlled by the uploader. An attacker can send an HTML, SVG, or executable payload disguised as an image; if it is later served from your domain, browsers may run it as a script (stored XSS) or handle it as the wrong content type.',
          fix: 'Read the first few bytes of the upload and compare them with the expected signature for the allowed type (PNG starts with 89 50 4E 47, JPEG with FF D8 FF, PDF with %PDF, and so on). Reject the file when its bytes disagree with the claimed type instead of trusting the extension or header.',
          fixCode: `const SIGNATURES = {\n  "image/png": [0x89, 0x50, 0x4e, 0x47],\n  "image/jpeg": [0xff, 0xd8, 0xff],\n  "application/pdf": [0x25, 0x50, 0x44, 0x46],\n};\n\nconst head = new Uint8Array(await file.slice(0, 8).arrayBuffer());\nconst expected = SIGNATURES[file.type];\nif (!expected || !expected.every((byte, index) => head[index] === byte)) {\n  return Response.json({ error: "File bytes do not match the claimed type" }, { status: 415 });\n}`,
          fixLanguage: 'ts',
          evidence: { file: path, line: 1, snippet: (text.split(/\r?\n/).find((line) => /\.type\b|mimetype|extname|ALLOWED|allowed/i.test(line)) ?? firstLine).trim().slice(0, 240) },
          confidence: 'medium',
          blastRadius: 'Visitors can disguise HTML, SVG, or executable files as an allowed type and have them served from your domain; when another user opens one, script can run with your origin and that user’s session.',
          playbook: [
            `Find the upload handler in ${path} and list the file types it allows.`,
            'Read the first bytes of every upload and compare them with the expected signature for its allowed MIME type.',
            'Upload an HTML/SVG file renamed to .png with a fake image/png header and confirm it is rejected.',
          ],
        }),
      );
    }
  }

  const publicPathRe = /(?:path\.(?:join|resolve)\s*\([^)]*['"](?:public|static)['"][^)]*\)|['"][./\\]*(?:public|static)[/\\](?:uploads?|files?|images?|media|assets)[/\\]?['"])/gi;
  let writesPublic = false;
  let publicMatch;
  while ((publicMatch = publicPathRe.exec(text)) !== null) {
    if (isCodeAt(publicMatch.index)) {
      writesPublic = true;
      break;
    }
  }
  const hasWrite = /\b(?:writeFile|writeFileSync|createWriteStream|copyFile|renameSync|rename\(|diskStorage|destination)\b|\.mv\s*\(|\.save\s*\(/.test(codeText);
  if (writesPublic && hasWrite) {
    const id = `code-upload-public-${shortHash(path)}`;
    if (!findings.some((finding) => finding.id === id)) {
      stats.uploadValidationGaps += 1;
      const usesOriginal = /\boriginalname\b|\.originalFilename\b|\bfile\.name\b|files\[\d+\]\.name/.test(text);
      findings.push(
        findingBase({
          id,
          category: 'code',
          severity: 'medium',
          title: 'Uploaded files are written into a public folder',
          what: `\`${path}\` saves user-uploaded files under \`public/\` (or \`static/\`), where your web server or framework serves them directly at a guessable URL${usesOriginal ? ', using the visitor-supplied filename' : ''}.`,
          why: usesOriginal
            ? 'When the original filename is kept, a visitor can upload `../../.env` style paths, overwrite other files, or add a second extension that the server executes or the browser runs as HTML/SVG. Public files are also reachable by anyone who guesses the name.'
            : 'Files under `public/` are served by the web server as-is. An uploaded `.html` or `.svg` runs script on your own domain (stored XSS), and every file is reachable by anyone who guesses its name.',
          fix: 'Store uploads outside the public web root in private object storage (S3/R2/Supabase private bucket). If they must be public, generate a random filename yourself, force a safe `Content-Type` and `Content-Disposition: attachment`, and serve them from a separate domain or an authenticated route.',
          fixCode: `import { randomUUID } from "node:crypto";\n\n// Random key, never the visitor's originalname; store outside public/ or in a private bucket\nconst key = \`uploads/\${randomUUID()}.bin\`;\n// ...upload bytes to private storage, then stream them back through an authenticated route\n// with Content-Disposition: attachment and the validated Content-Type.`,
          fixLanguage: 'ts',
          evidence: { file: path, line: 1, snippet: (text.split(/\r?\n/).find((line) => /public|static|uploads?/i.test(line)) ?? firstLine).trim().slice(0, 240) },
          confidence: 'medium',
          blastRadius: 'Anyone can plant HTML/SVG or oversized files on your own domain and share the URL; when a signed-in user opens it, the script runs with your origin and can act as that user.',
          playbook: [
            `Find where ${path} writes uploads under public/ or static/.`,
            'Move uploads to private storage outside the web root, and replace the filename with a random id.',
            'Serve files through a route that sets Content-Disposition: attachment and the validated Content-Type; confirm the old public URL no longer serves uploads.',
          ],
        }),
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Dangerous raw HTML sinks
// ---------------------------------------------------------------------------

const XSS_SOURCE = /\b(?:req|request|body|query|params|searchParams|formData|input|comment|comments|message|messages|content|post|posts|bio|description|markdown|md|html|text|summary|output|result|results|data|rows?|records?|notes?|articles?|reviews?|emails?|subject|prompt|prompts|completion|completions|response|llm|ai|generated|draft|answer|reply|user(?:Content|Input|Text|Message|Data)?|searchParams|searchParams|fetched|stored|saved|loaded|dbData|note|article|review)\b|\.(?:content|body|text|html|markdown|message|description|summary|bio|comment|title|output|result|data|answer|reply|note)\b/i;
// Exempt only when content is actually passed through a sanitizer call. A bare
// `import DOMPurify from "dompurify"` near a raw sink must not hide it.
const XSS_SANITIZER = /\bDOMPurify\s*\.\s*sanitize\s*\(|\b(?:sanitizeHtml|sanitize|escapeHtml|filterXSS|xss|sanitizeMarkdown)\s*\(/i;

function addXssFinding(file, index, kind, detail, findings, stats) {
  const loc = lineInfo(file.text, index);
  const id = `code-xss-sink-${shortHash(`${file.path}:${loc.line}:${kind}`)}`;
  if (findings.some((finding) => finding.id === id)) return;
  stats.xssSinks += 1;
  const sinkNames = {
    dsi: 'dangerouslySetInnerHTML',
    innerHTML: '.innerHTML',
    outerHTML: '.outerHTML',
    insertAdjacentHTML: 'insertAdjacentHTML()',
    documentWrite: 'document.write()',
    rehypeRaw: 'rehypeRaw',
  };
  const sink = sinkNames[kind] ?? kind;
  const firstLine = file.text.split(/\r?\n/).find((line) => line.trim())?.trim() ?? '';
  findings.push(
    findingBase({
      id,
      category: 'code',
      severity: 'high',
      title: `Raw HTML from dynamic content is rendered with ${sink}`,
      what: `\`${file.path}:${loc.line}\` passes dynamic content${detail ? ` (${detail})` : ''} straight into the browser as HTML through ${sink}. Nothing strips script tags, event handlers, or \`javascript:\` URLs first.`,
      why: 'Raw HTML sinks treat any `<script>`, `<img onerror=…>`, or `<svg onload=…>` in the value as real page code. When the content comes from a visitor, a comment, a database row, an uploaded document, or an LLM response, an attacker can store a script that runs in every other visitor’s session — including admins.',
      fix: 'Render untrusted content as text (let React escape it) or parse Markdown without raw HTML. If HTML really is required, sanitize it first with DOMPurify on the client or sanitize-html on the server using a strict tag/attribute allowlist, and never pass unsanitized content to `dangerouslySetInnerHTML`.',
      fixCode: kind === 'rehypeRaw'
        ? `// Do not enable raw HTML from markdown content\nimport ReactMarkdown from "react-markdown";\nimport remarkGfm from "remark-gfm";\n\n<ReactMarkdown remarkPlugins={[remarkGfm]}>{markdown}</ReactMarkdown>\n// If raw HTML is truly required, sanitize with rehype-sanitize first.`
        : `import DOMPurify from "dompurify";\n\n// Sanitize before rendering any stored or user-supplied HTML\nconst safe = DOMPurify.sanitize(untrustedHtml, { ALLOWED_TAGS: ["b", "i", "em", "strong", "a", "p", "br", "ul", "li"] });\n\n// React: prefer plain text; only use innerHTML with sanitized output\n<div dangerouslySetInnerHTML={{ __html: safe }} />\n// Vanilla: element.innerHTML = safe;`,
      fixLanguage: 'tsx',
      evidence: { file: file.path, line: loc.line, snippet: (detail ? shortExcerpt(loc.text) : shortExcerpt(firstLine || loc.text)) },
      confidence: 'medium',
      blastRadius: 'Stored or reflected script execution in the viewer’s browser can steal sessions, change account details, or act as an admin for every visitor who sees the content.',
      playbook: [
        `Open ${file.path}:${loc.line} and trace where the HTML value comes from.`,
        'Render it as text, or sanitize it with DOMPurify/sanitize-html before it reaches the HTML sink.',
        'Submit a test value like `<img src=x onerror=alert(1)>` and confirm it shows as text and does not run.',
      ],
    }),
  );
}

function scanXssSinks(file, text, findings, stats, isCodeAt = () => true) {
  const path = normalizePath(file.path);
  if (!/\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i.test(path) && file.kind !== 'html') return;

  const noteSink = (index, kind, rhs, extra = {}) => {
    const start = Math.max(0, index - 220);
    const end = Math.min(file.text.length, index + 360);
    const windowText = file.text.slice(start, end);
    if (/application\/ld\+json/i.test(windowText)) return;
    if (XSS_SANITIZER.test(windowText) || XSS_SANITIZER.test(rhs ?? '')) return;
    if (extra.requireMarkdown && !/\bReactMarkdown\b|\bMarkdown\b|\bremark\b|\bmarked\b|\bmdx\b|\brehypePlugins\b|rehype-(?!raw)[a-z]|\.use\(\s*rehypeRaw\b/i.test(file.text)) return;
    const value = String(rhs ?? '');
    if (!value.trim()) return;
    // Skip constant strings with no dynamic parts.
    if (/^['"`][^'"`$+]*['"`]$/.test(value.trim())) return;
    if (!XSS_SOURCE.test(value)) return;
    addXssFinding(file, index, kind, extra.detail, findings, stats);
  };

  let match;
  // React dangerouslySetInnerHTML={{ __html: ... }}. Test the expression passed to __html,
  // not the surrounding JSX, so a constant string that happens to contain words like
  // "data" or "content" is not mistaken for dynamic input.
  const dsiRe = /\bdangerouslySetInnerHTML\b/g;
  while ((match = dsiRe.exec(text)) !== null) {
    if (!isCodeAt(match.index)) continue;
    const jsxWindow = text.slice(match.index, match.index + 300);
    const htmlExpr = jsxWindow.match(/__html\s*:\s*([\s\S]{0,200}?)\s*\}\s*\}/);
    if (!htmlExpr) continue;
    noteSink(match.index, 'dsi', htmlExpr[1], { detail: '__html' });
  }

  // element.innerHTML = ... / +=
  const innerRe = /\.(?:inner|outer)HTML\s*\+?=\s*([^;\n]{0,180})/g;
  while ((match = innerRe.exec(text)) !== null) {
    if (!isCodeAt(match.index)) continue;
    const kind = /\.outerHTML/.test(match[0]) ? 'outerHTML' : 'innerHTML';
    noteSink(match.index, kind, match[1]);
  }

  const adjacentRe = /\binsertAdjacentHTML\s*\(\s*[^,]+,\s*([\s\S]{0,200}?)\)/g;
  while ((match = adjacentRe.exec(text)) !== null) {
    if (!isCodeAt(match.index)) continue;
    noteSink(match.index, 'insertAdjacentHTML', match[1]);
  }

  const writeRe = /\bdocument\.write(?:ln)?\s*\(\s*([\s\S]{0,200}?)\)/g;
  while ((match = writeRe.exec(text)) !== null) {
    if (!isCodeAt(match.index)) continue;
    noteSink(match.index, 'documentWrite', match[1]);
  }

  // rehypeRaw enables raw HTML in markdown pipelines.
  const rehypeRe = /\brehypeRaw\b/g;
  while ((match = rehypeRe.exec(text)) !== null) {
    if (!isCodeAt(match.index)) continue;
    const line = lineInfo(text, match.index).text;
    if (/^\s*(?:import|export)\b/.test(line) || /from\s+['"]rehype-raw['"]/.test(line)) continue;
    if (/^\s*rehypeRaw\s*:/.test(text.slice(match.index)) || /:\s*['"`]rehypeRaw['"`]/.test(text.slice(Math.max(0, match.index - 80), match.index + 20))) continue;
    // The plugin must be used in an expression/pipeline, not merely mentioned in JSX prose.
    const near = text.slice(Math.max(0, match.index - 60), Math.min(text.length, match.index + 80));
    if (!/[={\[(,]\s*rehypeRaw\b|\brehypeRaw\s*[\]}),;]/.test(near)) continue;
    noteSink(match.index, 'rehypeRaw', text.slice(Math.max(0, match.index - 300), match.index + 500), {
      requireMarkdown: true,
      detail: 'markdown rendered with rehypeRaw',
    });
    break;
  }
}

// ---------------------------------------------------------------------------
// Build config weakening
// ---------------------------------------------------------------------------

function scanBuildConfig(file, text, findings, stats) {
  const path = normalizePath(file.path);
  if (!/\.(?:[cm]?[jt]s)$/i.test(path)) return;
  const isNextConfig = /(?:^|\/)next\.config\.[cm]?[jt]s$/i.test(path);
  const isViteConfig = /(?:^|\/)(?:vite|vitest|astro|rollup|svelte|nuxt)\.config\.[cm]?[jt]s$/i.test(path);
  if (!isNextConfig && !isViteConfig) return;

  const add = (key, index, severity, title, what, why, fix, fixCode, fixLanguage) => {
    const id = `code-build-config-${key}-${shortHash(path)}`;
    if (findings.some((finding) => finding.id === id)) return;
    stats.buildConfigFlags += 1;
    const loc = lineInfo(file.text, index);
    findings.push(
      findingBase({
        id,
        category: 'code',
        severity,
        title,
        what: `\`${file.path}:${loc.line}\` ${what}`,
        why,
        fix,
        fixCode,
        fixLanguage: fixLanguage ?? 'js',
        evidence: { file: path, line: loc.line, snippet: shortLoc(loc.text) },
        confidence: 'high',
        blastRadius: key === 'sourcemap'
          ? 'Anyone can download your original source code, internal routes, and comments; if build values or keys were inlined, they are exposed too.'
          : key === 'remote-images'
            ? 'Attackers can point your image optimizer at arbitrary hosts, abusing your server as a proxy and potentially serving malicious SVGs from your domain.'
            : 'Type, lint, or image errors reach production instead of stopping the deploy, so real bugs ship without anyone seeing them.',
        playbook: [
          `Open ${file.path}:${loc.line} and find the weakened setting.`,
          `Remove or turn off the weakening option and fix the underlying build errors it was hiding.`,
          'Run a production build locally and confirm it fails on errors, then re-run NLeaks.',
        ],
      }),
    );
  };

  let match;
  if (isNextConfig) {
    if ((match = /\bignoreBuildErrors\s*:\s*true\b/.exec(text))) {
      add('ignore-build-errors', match.index, 'high',
        'Your Next.js build ignores TypeScript errors',
        'sets `typescript.ignoreBuildErrors: true`, so production builds still succeed when TypeScript finds type errors.',
        'Type errors are often missing null checks, wrong field names, or broken API shapes. Shipping past them means the build says “OK” while a route crashes or writes the wrong data on launch day.',
        'Remove `ignoreBuildErrors: true`, run `tsc --noEmit`, and fix the reported errors before deploying.',
        `// next.config.js\nconst nextConfig = {\n  // typescript: { ignoreBuildErrors: false } (the default)\n};\n\n// Then fix errors locally:\n// npx tsc --noEmit`, 'js');
    }
    if ((match = /\bignoreDuringBuilds\s*:\s*true\b/.exec(text))) {
      add('ignore-eslint', match.index, 'medium',
        'Your Next.js build ignores ESLint errors',
        'sets `eslint.ignoreDuringBuilds: true`, so lint failures no longer stop a deploy.',
        'Lint rules catch unused auth imports, missing hook dependencies, unsafe patterns, and accidental `console.log`s. Silencing them in CI lets those regressions reach production.',
        'Remove `ignoreDuringBuilds: true` and either fix the lint errors or downgrade the specific noisy rules in your ESLint config.',
        `// next.config.js\nconst nextConfig = {\n  // eslint: { ignoreDuringBuilds: false } (the default)\n};`, 'js');
    }
    if (((match = /\bhostname\s*:\s*['"]\*{1,2}['"]/.exec(text)) && /\bremotePatterns\b/.test(text))
      || (match = /\bdomains\s*:\s*\[[^\]]*['"]\*['"][^\]]*\]/.exec(text))) {
      add('remote-image-wildcard', match.index, 'medium',
        'Your image config allows any remote host',
        'allows any hostname in Next.js `images.remotePatterns` / `images.domains`, so any URL can be passed to the image optimizer.',
        'A wildcard image host lets anyone use your server to fetch and resize arbitrary URLs (including internal ones or huge files) and can serve remote SVGs under your own domain.',
        'Replace the wildcard with the exact hostnames your images come from, restricted to HTTPS paths you control.',
        `// next.config.js\nmodule.exports = {\n  images: {\n    remotePatterns: [\n      { protocol: "https", hostname: "images.yourdomain.com", pathname: "/**" },\n    ],\n  },\n};`, 'js');
    }
    if ((match = /\bdangerouslyAllowSVG\s*:\s*true\b/.exec(text))) {
      add('allow-svg', match.index, 'medium',
        'Your image optimizer is allowed to serve remote SVGs',
        'sets `images.dangerouslyAllowSVG: true`, so remote SVG files are optimized and served from your domain.',
        'SVG files can contain scripts and event handlers. Serving an attacker-supplied SVG from your own origin can turn into stored XSS whenever someone opens the image URL directly.',
        'Turn off `dangerouslyAllowSVG` unless every SVG comes from a host you control, and keep a strict `contentSecurityPolicy`/`contentDispositionType` on the image optimizer if you must enable it.',
        `// next.config.js\nmodule.exports = {\n  images: {\n    dangerouslyAllowSVG: false,\n    // If you must allow SVG from trusted hosts:\n    // contentDispositionType: "attachment",\n    // contentSecurityPolicy: "default-src 'self'; script-src 'none'; sandbox;",\n  },\n};`, 'js');
    }
    if ((match = /\bproductionBrowserSourceMaps\s*:\s*true\b/.exec(text))) {
      add('sourcemap', match.index, 'medium',
        'Your production build publishes browser source maps',
        'sets `productionBrowserSourceMaps: true`, so production builds emit `.map` files for every client bundle.',
        'Source maps rebuild your original TypeScript/JSX, comments, internal routes, and any values inlined into the bundle. They are meant for private error tracking, not for public hosting.',
        'Turn off `productionBrowserSourceMaps` (or hide them from the public deploy and upload them privately to your error tracker instead).',
        `// next.config.js\nmodule.exports = {\n  productionBrowserSourceMaps: false,\n};`, 'js');
    }
  }
  if (isViteConfig && (match = /\bsourcemap\s*:\s*(?:true|['"]hidden['"]|['"]inline['"])/.exec(text))) {
    add('sourcemap', match.index, 'medium',
      'Your Vite production build publishes source maps',
      `sets \`sourcemap: ${match[0].split(':')[1].trim()}\`, so production builds emit source maps for client bundles.`,
      'Public source maps expose your original source files, comments, and internal routes to anyone who opens DevTools or fetches the `.map` URL.',
      'Set `build.sourcemap` to `false` for production, or upload maps privately to your error tracker and strip them from the deployed files.',
      `// vite.config.js\nexport default {\n  build: { sourcemap: false },\n};`, 'js');
  }
}

function shortLoc(line) {
  return String(line ?? '').trim().slice(0, 240);
}

// ---------------------------------------------------------------------------
// Open redirects
// ---------------------------------------------------------------------------

const REDIRECT_SOURCE = /\b(?:req|request)\.(?:query|params|body)\b|\bsearchParams\b|\b(?:returnTo|return_to|redirectTo|redirect_to|redirect_uri|callbackUrl|callback_url|next|continue|destination|dest|target|back|url)\b/i;
const REDIRECT_GUARD = /startsWith\s*\(\s*['"]\/['"]|isSafe(?:Redirect|Url|URL)?|allowed(?:Host|Origin|Domain|Redirect)s?|allowlist|whitelist|new URL\s*\([\s\S]{0,120}?\.origin\s*===?|\.origin\s*===?\s*(?:req|request)\.|path\.startsWith|isRelative/i;

function scanOpenRedirects(file, text, findings, stats) {
  const path = normalizePath(file.path);
  if (!/\.(?:[cm]?[jt]sx?|py|rb|php)$/i.test(path)) return;
  const sinks = [];
  let match;
  const callRe = /(?:\bredirect|\bres\.redirect\s*\(\s*(?:301|302|303|307|308)?\s*,?|NextResponse\.redirect|Response\.redirect|window\.location(?:\.href)?\s*=|location\.assign)\s*\(?/g;
  while ((match = callRe.exec(text)) !== null) {
    const start = match.index;
    const openCount = (match[0].match(/\(/g) ?? []).length;
    if (openCount === 0 && !/^window\.location/.test(match[0])) continue;
    const argStart = start + match[0].length;
    const arg = text.slice(argStart, argStart + 220).split(/[;\n]/)[0].trim();
    if (!arg) continue;
    // A literal prefix fixes the destination host/path (for example redirect("/login?next=" + ...)
    // or new URL("/dashboard?tab=" + ..., request.url)), so the target is not attacker-chosen.
    if (/^['"]/.test(arg) || /^`(?!\s*\$\{)/.test(arg)) continue;
    if (/^new\s+URL\s*\(\s*['"`](?:\/(?!\/)|https?:\/\/)/i.test(arg)) continue;
    const region = text.slice(Math.max(0, start - 260), argStart + arg.length + 40);
    if (!REDIRECT_SOURCE.test(arg) && !REDIRECT_SOURCE.test(region)) continue;
    if (REDIRECT_GUARD.test(region)) continue;
    // Only flag when the destination argument itself is request/param-derived or a redirect-param variable.
    const argIsSource = /(?:req|request)\.(?:query|params|body)\b|\bsearchParams\b|^\s*(?:next|returnTo|return_to|redirectTo|redirect_uri|callbackUrl|callback_url|continue|destination|dest|target|back|url)\b/i.test(arg);
    if (!argIsSource) continue;
    sinks.push({ index: start, loc: lineInfo(file.text, start), arg: arg.slice(0, 160) });
  }
  for (const sink of sinks.slice(0, 2)) {
    const id = `code-open-redirect-${shortHash(`${path}:${sink.loc.line}`)}`;
    if (findings.some((finding) => finding.id === id)) continue;
    stats.openRedirects += 1;
    findings.push(
      findingBase({
        id,
        category: 'code',
        severity: 'medium',
        title: 'A redirect forwards visitors to an attacker-chosen URL',
        what: `\`${file.path}:${sink.loc.line}\` redirects to a destination taken from the request (\`${shortLoc(sink.arg)}\`) without checking that it is a local path or an allowed host.`,
        why: 'Open redirects are used in phishing: a link that starts on your trusted domain bounces the victim to a look-alike login page. They also weaken OAuth and email-link flows that trust the redirect target, and let attackers pass their own value into `next`/`returnTo` parameters.',
        fix: 'Only allow relative paths that start with a single `/` (not `//`), or allowlist the exact hosts you redirect to. Resolve the value with `new URL(target, origin)` and reject it unless the origin matches your own.',
        fixCode: `const ALLOWED_HOSTS = new Set(["yourdomain.com", "www.yourdomain.com"]);\n\nfunction safeRedirect(target: string | null): string {\n  if (!target) return "/";\n  // Relative paths only; "//evil.com" is rejected.\n  if (target.startsWith("/") && !target.startsWith("//")) return target;\n  try {\n    const url = new URL(target);\n    if (ALLOWED_HOSTS.has(url.hostname)) return url.toString();\n  } catch {}\n  return "/";\n}\n\n// redirect(safeRedirect(searchParams.get("next")));`,
        fixLanguage: /\.[cm]?tsx?$/i.test(path) ? 'ts' : 'js',
        evidence: { file: path, line: sink.loc.line, snippet: shortLoc(sink.loc.text) },
        confidence: 'medium',
        blastRadius: 'Phishing links that begin on your trusted domain can bounce visitors to a fake login or payment page, and OAuth/email redirect targets can be abused to steal tokens.',
        playbook: [
          `Open ${file.path}:${sink.loc.line} and see where the redirect target comes from.`,
          'Allow only local paths that start with a single slash or exact allowlisted hosts; reject everything else.',
          'Try `?next=https://evil.example` and `?next=//evil.example` and confirm both land on a safe page.',
        ],
      }),
    );
  }
}

/**
 * Static security checks: SQL string interpolation, eval/dynamic execution,
 * SSRF-prone server fetches, weak password hashing, unbounded DELETE/UPDATE,
 * upload validation, dangerous HTML sinks, build-config weakening, and open redirects.
 */
export function scanStaticSecurity(files) {
  const usable = (files ?? []).filter((file) => {
    if (file.isTest) return false;
    const path = normalizePath(file.path);
    return CODE_EXT.test(path) || /\.sql$/i.test(path);
  });
  const findings = [];
  const stats = {
    filesScanned: 0,
    sqlInterpolation: 0,
    dynamicExecution: 0,
    ssrf: 0,
    weakPasswordHashing: 0,
    unboundedDml: 0,
    uploadHandlers: 0,
    uploadValidationGaps: 0,
    xssSinks: 0,
    buildConfigFlags: 0,
    openRedirects: 0,
  };

  for (const file of usable) {
    const path = normalizePath(file.path);
    const isSqlFile = /\.sql$/i.test(path) || file.kind === 'sql';
    if (file.kind !== 'code' && file.kind !== 'sql' && !CODE_EXT.test(path)) continue;
    stats.filesScanned += 1;
    if (isSqlFile) {
      scanUnboundedDml(file, String(file.text ?? ''), findings, stats);
      continue;
    }
    const rawText = String(file.text ?? '');
    const isJsLike = /\.(?:[cm]?[jt]sx?|vue|svelte)$/i.test(path);
    const kinds = isJsLike ? classifyJs(rawText) : null;
    const text = maskedSource(file);
    const codeOnly = kinds ? jsCodeOnly(text, kinds) : text;
    const isCodeAt = (index) => {
      if (!kinds) return true;
      if (index <= 0) return kinds[0] === JS_CODE;
      // A literal string/path inside executable code is a valid match; a match
      // nested inside an outer string or template is example text, not code.
      if (kinds[index] === JS_CODE) return true;
      if (kinds[index] === JS_STRING && kinds[index - 1] === JS_CODE) return true;
      return false;
    };
    scanSqlInterpolation(file, text, findings, stats, isCodeAt);
    scanDynamicExecution(file, text, findings, stats, isCodeAt);
    scanSsrf(file, text, findings, stats, isCodeAt);
    scanPasswordHashing(file, text, findings, stats, kinds);
    scanUnboundedDml(file, text, findings, stats);
    scanUploadValidation(file, text, findings, stats, isCodeAt, codeOnly);
    scanXssSinks(file, text, findings, stats, isCodeAt);
    scanBuildConfig(file, text, findings, stats);
    scanOpenRedirects(file, text, findings, stats);
  }

  const total = stats.sqlInterpolation + stats.dynamicExecution + stats.ssrf + stats.weakPasswordHashing
    + stats.unboundedDml + stats.uploadValidationGaps + stats.xssSinks + stats.buildConfigFlags + stats.openRedirects;
  const checks = [
    `Read ${stats.filesScanned} source ${stats.filesScanned === 1 ? 'file' : 'files'} for interpolated raw SQL, unbounded DELETE/UPDATE, eval/new Function, request-controlled server-side fetches (SSRF), weak password hashing, unvalidated uploads, raw HTML sinks, weakened build configs, and open redirects.`,
    stats.buildConfigFlags > 0
      ? `Checked Next.js/Vite build configs and found ${plural(stats.buildConfigFlags, 'weakened setting')}.`
      : 'Checked Next.js/Vite build configs for ignored type/lint errors, wildcard image hosts, disabled SVG checks, and public source maps; none were found.',
    total === 0
      ? 'None of those dangerous patterns were found. This is pattern-based static analysis, not a proof of safety.'
      : 'These are static heuristics; each finding includes the matching line so you can confirm it before changing code.',
  ];

  return { findings, checks, stats };
}
