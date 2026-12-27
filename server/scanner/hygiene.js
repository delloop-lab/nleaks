import { gitignoreCoversEnv, looksLikePlaceholder, scanSecretsForFiles } from './secrets.js';
import {
  findingBase,
  hashValue,
  lineInfo,
  normalizePath,
  plural,
} from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

const AGENT_CONFIG_PATTERN = /(?:^|\/)(?:\.mcp\.json|mcp\.json|mcp\.config\.json|claude_desktop_config\.json|\.cursor\/(?:mcp\.json|settings\.json|rules)|\.vscode\/(?:settings|mcp|tasks|launch)\.json|\.idea\/(?:workspace\.xml|dataSources\.xml|dataSources\.local\.xml)|\.continue\/config\.(?:json|ya?ml)|\.aider\.conf\.ya?ml|\.aider\.chat\.history\.md|\.claude\/settings(?:\.local)?\.json|\.codex\/config\.toml|\.windsurf\/mcp\.json|\.gemini\/settings\.json)$/i;

const ARTIFACT_CONFIG_KEY = /(?:token|api[_-]?key|apikey|secret|password|passwd|authorization|bearer|private[_-]?key|access[_-]?key|client[_-]?secret|connection[_-]?string|database[_-]?url)/i;

function configSecretNames(file) {
  const names = new Set();
  const ruleFindings = scanSecretsForFiles([{ ...file, isTest: false }]);
  for (const finding of ruleFindings) {
    const key = typeof finding.evidence?.snippet === 'string'
      ? finding.evidence.snippet.match(/([A-Za-z0-9_.-]{3,})\s*[:=]/)?.[1]
      : null;
    names.add(key ? `${key} (masked credential)` : 'provider credential');
  }
  const linePattern = /["']?([A-Za-z0-9_.-]*(?:token|api[_-]?key|apikey|secret|password|passwd|authorization|private[_-]?key|access[_-]?key|client[_-]?secret|database[_-]?url)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*["']([^"'\r\n]{8,})["']/gi;
  let match;
  while ((match = linePattern.exec(file.text)) !== null) {
    const key = match[1];
    let value = match[2].trim();
    if (/^bearer\s+/i.test(value)) value = value.replace(/^bearer\s+/i, '');
    if (looksLikePlaceholder(value, key)) continue;
    if (/^(?:process\.env|env\.|os\.environ|import\.meta\.env|\$\{?|%[A-Z_]+%|\[)/i.test(value)) continue;
    if (/(?:your|example|sample|dummy|fake|placeholder|changeme|change-me|todo|replace)/i.test(value) && value.length < 40) continue;
    if (value.length < 8) continue;
    if (/^(?:true|false|null|none|undefined|application\/json)$/i.test(value)) continue;
    names.add(key);
  }
  return [...new Set(names)];
}

function scanConfigFiles(files, findings, stats) {
  const secretConfigPaths = [];
  for (const file of files) {
    const path = normalizePath(file.path);
    if (!AGENT_CONFIG_PATTERN.test(path)) continue;
    stats.editorConfigsChecked += 1;
    const names = configSecretNames(file);
    if (names.length === 0) continue;
    stats.editorConfigsWithSecrets += 1;
    secretConfigPaths.push(path);
    const loc = lineInfo(file.text, 0);
    const isMcp = /mcp|claude_desktop|aider|claude|codex|continue|gemini|windsurf|cursor/i.test(path);
    findings.push(
      findingBase({
        id: `keys-agent-config-${shortHash(path)}`,
        category: 'keys',
        severity: 'critical',
        title: `${isMcp ? 'Your AI/MCP editor config' : 'Your editor config'} contains a live credential`,
        what: `\`${path}\` is committed to the repo and contains values for ${names.slice(0, 5).map((name) => `\`${name}\``).join(', ')}. We masked the values and did not store them.`,
        why: 'Editor, MCP, and AI-assistant configs are meant for one developer’s machine. When they are committed or zipped with the project, every teammate, contractor, screenshot, or clone gets the same live token — and MCP configs often carry database and deploy credentials with broad access.',
        fix: 'Treat the values as leaked: revoke and rotate each token with its provider first. Then move the config out of the repo, add its path to `.gitignore`, and commit a `.example` file with placeholder values.',
        fixCode: `# .gitignore\n.vscode/\n.idea/\n.cursor/mcp.json\n.mcp.json\n.claude/settings.local.json\n\n# Keep a safe template instead: mcp.example.json with "YOUR_TOKEN_HERE"`,
        fixLanguage: 'bash',
        evidence: { file: path, line: loc.line, snippet: `Committed config contains credentials for: ${names.slice(0, 6).join(', ')} (values hidden)` },
        confidence: 'high',
        blastRadius: 'Anyone with the repo, an old clone, or the uploaded archive gets working credentials that can read or change whatever those tokens control — often databases, cloud accounts, or AI billing.',
        playbook: [
          'Revoke and rotate every credential named in this config with its provider.',
          'Remove the config from the repo, add its path to .gitignore, and commit an example file with placeholders.',
          'Purge the file from Git history and re-run NLeaks to confirm no live config tokens remain.',
        ],
      }),
    );
  }
  return secretConfigPaths;
}

function scanSqliteDumps(files, findings, stats) {
  const dumps = [];
  for (const file of files) {
    const path = normalizePath(file.path);
    const base = path.split('/').pop() ?? '';
    const ext = base.toLowerCase().split('.').pop();
    if (!['sqlite', 'sqlite3', 'db', 'db3'].includes(ext)) continue;
    // A plain .db file in a config folder is rare; SQLite dumps and local databases are the target.
    if (file.kind !== 'artifact' && !/\.(?:sqlite|sqlite3|db3)$/i.test(base) && !/(?:data|database|local|prod|dump|backup|app|main|storage|users?)\.db$/i.test(base)) continue;
    dumps.push(file);
  }
  stats.sqliteDumps = dumps.length;
  for (const file of dumps.slice(0, 4)) {
    const publicPath = /(?:^|\/)(?:public|static|assets|uploads|dist|build|out)\//i.test(file.path);
    const severity = publicPath ? 'high' : 'medium';
    findings.push(
      findingBase({
        id: `keys-local-sqlite-${shortHash(file.path)}`,
        category: 'keys',
        severity,
        title: publicPath ? 'A local SQLite database ships in your public files' : 'A local SQLite database is committed to the repo',
        what: `\`${file.path}\` looks like a SQLite database${file.artifactSize ? ` (${Math.max(1, Math.round(file.artifactSize / 1024))} KB)` : ''} stored inside the project${publicPath ? ' under a folder that is deployed to the web' : ''}.`,
        why: 'Local SQLite files usually hold real rows from development or a scrape — emails, sessions, password hashes, or customer data. If the file is committed or served from a public folder, anyone who can fetch the repo or site can download the whole database and query it offline.',
        fix: 'Remove the database file from the repo and the deploy, add its pattern to `.gitignore`, and recreate it from migrations or a seed script. If it was ever served publicly or pushed, treat the data inside as exposed.',
        fixCode: `# .gitignore\n*.sqlite\n*.sqlite3\n*.db\n*.db-wal\n*.db-shm\ndata/*.sqlite\n\n# Remove it from git tracking (after backing up anything you need locally)\ngit rm --cached path/to/local.db`,
        fixLanguage: 'bash',
        evidence: { file: file.path, line: 1, snippet: `SQLite database file present${file.artifactSize ? ` · ${file.artifactSize} bytes` : ''}` },
        confidence: 'high',
        blastRadius: publicPath
          ? 'Anyone who can load the site can download the database and read every row in it, including user accounts, emails, and password hashes.'
          : 'Anyone with repo or archive access gets the full database and can read every user record inside it offline.',
        playbook: [
          'Delete the SQLite file from the deploy and stop tracking it in Git.',
          'Add *.sqlite, *.sqlite3, and *.db to .gitignore, and seed local data from migrations instead.',
          'If the file was public or pushed, rotate any credentials inside it and notify affected users.',
        ],
      }),
    );
  }
}

function scanOsJunk(files, findings, stats) {
  const junk = files.filter((file) => {
    const base = normalizePath(file.path).split('/').pop()?.toLowerCase();
    return base === '.ds_store' || base === 'thumbs.db' || base === 'desktop.ini';
  });
  stats.osJunkFiles = junk.length;
  if (junk.length === 0) return;
  findings.push(
    findingBase({
      id: `keys-os-junk-${shortHash(junk.map((file) => file.path).slice(0, 6).join('|'))}`,
      category: 'keys',
      severity: 'low',
      title: 'Finder and Explorer junk files are in the project',
      what: `Found ${plural(junk.length, 'operating-system metadata file')} such as ${junk.slice(0, 4).map((file) => `\`${file.path}\``).join(', ')}.`,
      why: '`.DS_Store` and `Thumbs.db` leak folder names, recent file names, and machine details, and they usually mean `.gitignore` is incomplete — which is how real secrets and local databases sneak into the repo next.',
      fix: 'Delete these files, add them to `.gitignore`, and keep `.gitignore` shared at the repo root.',
      fixCode: `# .gitignore\n.DS_Store\nThumbs.db\ndesktop.ini\n\n# Stop tracking any that are already committed\ngit rm --cached .DS_Store`,
      fixLanguage: 'bash',
      evidence: { file: junk[0].path, line: 1, snippet: junk.slice(0, 5).map((file) => file.path).join('\n') },
      confidence: 'high',
      blastRadius: 'Low direct impact — mostly leaked local file names and a warning sign that other local artifacts may also be committed.',
      playbook: [
        'Delete .DS_Store, Thumbs.db, and desktop.ini files from the repository.',
        'Add them to the root .gitignore and remove any tracked copies from the index.',
        'Search the repo for other local files that should be ignored.',
      ],
    }),
  );
}

function scanGitignore(files, findings, stats) {
  const root = files.find((file) => normalizePath(file.path) === '.gitignore');
  if (!root) {
    stats.gitignore = 'missing';
    return;
  }
  stats.gitignore = 'present';
  const missing = [];
  if (!gitignoreCoversEnv(files, '.env')) missing.push('.env');
  if (!gitignoreCoversEnv(files, '.env.local')) missing.push('.env.local');
  if (!/(?:^|\n)\s*(?:\*\*\/)?node_modules\/?\s*(?:\n|$)/.test(root.text)) missing.push('node_modules');
  if (!/(?:^|\n)\s*(?:\*\*\/)?\.DS_Store\s*(?:\n|$)/.test(root.text)) missing.push('.DS_Store');
  if (!/(?:^|\n)\s*(?:\*\*\/)?\*?\.(?:sqlite|sqlite3|db)/.test(root.text)) missing.push('*.sqlite / *.db');
  if (missing.length === 0) return;
  const envMissing = missing.some((item) => item.startsWith('.env'));
  stats.gitignoreWeak = true;
  stats.gitignoreMissing = missing;
  findings.push(
    findingBase({
      id: `keys-gitignore-weak-${shortHash(root.text)}`,
      category: 'keys',
      severity: envMissing ? 'medium' : 'low',
      title: 'Your .gitignore leaves local secrets and data uncovered',
      what: `\`.gitignore\` does not currently ignore: ${missing.map((item) => `\`${item}\``).join(', ')}.${envMissing ? ' That means a local `.env` file or `.env.local` override can be committed with one `git add .`.' : ''}`,
      why: 'A weak `.gitignore` is how secrets, local databases, and editor configs end up in history. Once a file is committed, deleting it later does not remove it from earlier commits or clones.',
      fix: 'Add patterns for env files (keeping an example file), dependencies, OS junk, local databases, and editor/AI configs to the root `.gitignore`, then verify with `git status`.',
      fixCode: `# .gitignore — base protections\n.env\n.env.*\n!.env.example\nnode_modules/\n.DS_Store\nThumbs.db\n*.sqlite\n*.sqlite3\n*.db\n.vscode/\n.idea/\n.mcp.json\n.cursor/mcp.json`,
      fixLanguage: 'bash',
      evidence: { file: '.gitignore', line: 1, snippet: missing.map((item) => `missing: ${item}`).join('\n') },
      confidence: 'high',
      blastRadius: envMissing
        ? 'One `git add .` can commit live API keys and database passwords into history, where anyone with repo access can read them.'
        : 'Local databases, editor files, and OS junk can slip into commits, leaking data or credentials over time.',
      playbook: [
        'Open the root .gitignore and add the missing patterns shown above.',
        'Keep a committed .env.example with placeholders so teammates know which variables are needed.',
        'Run `git status` and confirm no .env, database, or editor config files appear as untracked to add.',
      ],
    }),
  );
}

/** Leftover local artifacts, agent/editor configs with tokens, and weak .gitignore rules. */
export function scanHygiene(files) {
  const usable = files.filter((file) => !file.isTest);
  const findings = [];
  const stats = {
    editorConfigsChecked: 0,
    editorConfigsWithSecrets: 0,
    sqliteDumps: 0,
    osJunkFiles: 0,
    gitignore: 'unknown',
    gitignoreWeak: false,
    gitignoreMissing: [],
  };
  const secretConfigPaths = scanConfigFiles(usable, findings, stats);
  scanSqliteDumps(usable, findings, stats);
  scanOsJunk(usable, findings, stats);
  scanGitignore(usable, findings, stats);

  const checks = [
    `Checked ${plural(stats.editorConfigsChecked, 'editor/MCP config file')} for embedded tokens; ${stats.editorConfigsWithSecrets} contained credentials.`,
    `Scanned for .DS_Store style junk files (${stats.osJunkFiles} found) and local SQLite databases (${stats.sqliteDumps} found).`,
    stats.gitignore === 'missing'
      ? 'No root .gitignore was present to review.'
      : stats.gitignoreWeak
        ? `Read .gitignore; it is missing patterns for ${stats.gitignoreMissing.join(', ')}.`
        : 'Read .gitignore; env files, dependencies, OS junk, and local databases are covered.',
  ];

  return { findings, checks, stats, secretConfigPaths };
}
