import { findingBase, hashValue, normalizePath, plural } from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

const LOCKFILE_NAMES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock'];

// Popular packages used as the reference set for lookalike detection.
const POPULAR = new Set([
  'lodash', 'react', 'react-dom', 'express', 'axios', 'next', 'typescript', 'zod', 'prisma', 'dotenv',
  'stripe', 'mongoose', 'sequelize', 'pg', 'mysql2', 'sqlite3', 'redis', 'cors', 'helmet', 'jsonwebtoken',
  'bcryptjs', 'bcrypt', 'uuid', 'cheerio', 'socket.io', 'ws', 'vite', 'webpack', 'eslint', 'prettier',
  'tailwindcss', 'postcss', 'autoprefixer', 'framer-motion', 'lucide-react', 'redux', 'zustand', 'swr',
  'vue', 'nuxt', 'svelte', 'firebase', 'openai', 'anthropic', 'langchain', 'nodemailer', 'resend', 'twilio',
  'classnames', 'clsx', 'date-fns', 'dayjs', 'moment', 'marked', 'commander', 'yargs', 'chalk', 'debug',
  'nanoid', 'validator', 'joi', 'yup', 'multer', 'sharp', 'puppeteer', 'playwright', 'jest', 'vitest',
  'mocha', 'nodemon', 'ts-node', 'tsx', 'esbuild', 'rollup', 'parcel', 'turbo', 'concurrently', 'cross-env',
  'rimraf', 'glob', 'minimatch', 'semver', 'undici', 'node-fetch', 'got', 'superagent', 'request',
  'body-parser', 'cookie-parser', 'compression', 'morgan', 'passport', 'next-auth', 'drizzle-orm',
  'drizzle-kit', 'knex', 'typeorm', 'web3', 'ethers', 'pino', 'winston', 'ioredis', 'bullmq', 'graphql',
  'apollo-server', 'socket.io-client', 'zustand', 'react-hook-form', 'react-router-dom', 'sonner', 'radix-ui',
]);

// Real, popular packages that happen to be one edit away from another popular name.
const SAFE_NEAR_MISSES = new Set(['preact', 'react-spring', 'express-rate-limit', 'fastify', 'koa', 'hapi']);

function editDistanceAtMostOne(a, b) {
  if (a === b) return true;
  const lenDiff = Math.abs(a.length - b.length);
  if (lenDiff > 1) return false;
  let i = 0;
  let j = 0;
  let edits = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      i += 1;
      j += 1;
      continue;
    }
    edits += 1;
    if (edits > 1) return false;
    if (a.length === b.length) {
      // Adjacent transposition counts as one edit.
      if (a[i] === b[j + 1] && a[i + 1] === b[j]) {
        i += 2;
        j += 2;
        continue;
      }
      i += 1;
      j += 1;
    } else if (a.length > b.length) {
      i += 1;
    } else {
      j += 1;
    }
  }
  if (i < a.length || j < b.length) edits += 1;
  return edits <= 1;
}

/** Suggest a popular package name when a package looks like a one-edit typo of it. */
export function typosquatSuggestion(name) {
  const lower = String(name ?? '').toLowerCase();
  if (!lower || lower.startsWith('@') || POPULAR.has(lower) || SAFE_NEAR_MISSES.has(lower)) return null;
  if (lower.length < 5 || !/^[a-z0-9._-]+$/.test(lower)) return null;
  for (const candidate of POPULAR) {
    if (candidate.includes('@') || candidate.includes('/')) continue;
    if (Math.abs(candidate.length - lower.length) > 1) continue;
    if (editDistanceAtMostOne(lower, candidate)) return candidate;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Lockfile parsing
// ---------------------------------------------------------------------------

function parsePackageLock(text) {
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    return [];
  }
  const out = [];
  if (json && json.packages && typeof json.packages === 'object') {
    for (const [key, value] of Object.entries(json.packages)) {
      if (!value || typeof value !== 'object' || value.link) continue;
      // Skip the root project ("") and workspace packages ("packages/foo"): they are not registry dependencies.
      const marker = key.lastIndexOf('node_modules/');
      if (marker === -1) continue;
      const name = key.slice(marker + 'node_modules/'.length);
      const version = value.version;
      if (name && typeof version === 'string' && version) out.push({ name, version });
    }
    return out;
  }
  if (json && json.dependencies && typeof json.dependencies === 'object') {
    const walk = (deps) => {
      for (const [name, value] of Object.entries(deps)) {
        if (!value || typeof value !== 'object') continue;
        if (typeof value.version === 'string' && value.version) out.push({ name, version: value.version });
        if (value.dependencies && typeof value.dependencies === 'object') walk(value.dependencies);
      }
    };
    walk(json.dependencies);
  }
  return out;
}

function parseYarnLock(text) {
  const out = [];
  const lines = String(text).split(/\r?\n/);
  let header = '';
  for (const line of lines) {
    if (!line.trim()) {
      header = '';
      continue;
    }
    if (!/^\s/.test(line) && /:\s*$/.test(line)) {
      header = line.replace(/:\s*$/, '');
      continue;
    }
    const version = line.match(/^\s+version[:\s]+"?([^"\s]+)"?\s*$/)?.[1];
    if (!version || !header) continue;
    const firstSpec = header.split(',')[0].trim().replace(/^["']|["']$/g, '');
    const name = firstSpec.match(/^(@?[^@]+)@/)?.[1] ?? firstSpec;
    if (name) out.push({ name, version });
    header = '';
  }
  return out;
}

function parsePnpmLock(text) {
  const out = [];
  const pattern = /^\s{2,6}['"]?\/?(@?[a-z0-9][\w.-]*(?:\/[a-z0-9][\w.-]*)?)@([0-9][^:'"(\s]*)/gm;
  let match;
  while ((match = pattern.exec(text)) !== null) {
    const version = match[2].replace(/_/g, '+').split('(')[0];
    if (version && !version.startsWith('link:')) out.push({ name: match[1], version });
  }
  return out;
}

function parseBunLock(text) {
  const out = [];
  const pattern = /["'](@?[a-z0-9][\w.-]*(?:\/[a-z0-9][\w.-]*)?)@([0-9][^"'\s,)]*)/g;
  let match;
  while ((match = pattern.exec(text)) !== null) {
    out.push({ name: match[1], version: match[2] });
  }
  return out;
}

function parsePackageJson(text) {
  try {
    const json = JSON.parse(text);
    return {
      ...(json.dependencies && typeof json.dependencies === 'object' ? json.dependencies : {}),
      ...(json.devDependencies && typeof json.devDependencies === 'object' ? json.devDependencies : {}),
    };
  } catch {
    return {};
  }
}

/** Extract packages from the repo's package.json and preferred lockfile. */
export function parseLockfile(files) {
  const usable = (files ?? []).filter((file) => file && file.path);
  const rootPackage = usable.find((file) => /(^|\/)package\.json$/i.test(normalizePath(file.path)) && !file.isTest);
  const directDeps = rootPackage ? parsePackageJson(rootPackage.text) : {};
  const directNames = new Set(Object.keys(directDeps));

  const candidates = [];
  for (const name of LOCKFILE_NAMES) {
    const found = usable.find((file) => {
      const normalized = normalizePath(file.path);
      return normalized === name || normalized.endsWith(`/${name}`);
    });
    if (found) candidates.push({ name, file: found });
  }
  if (candidates.length === 0) {
    return { manager: null, lockfile: null, directNames, directDeps, packages: [] };
  }
  // Prefer npm's package-lock first, then pnpm, yarn, bun, shrinkwrap.
  const priority = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock'];
  candidates.sort((a, b) => priority.indexOf(a.name) - priority.indexOf(b.name));
  const chosen = candidates[0];
  let parsed = [];
  if (chosen.name === 'package-lock.json' || chosen.name === 'npm-shrinkwrap.json') parsed = parsePackageLock(chosen.file.text);
  else if (chosen.name === 'pnpm-lock.yaml') parsed = parsePnpmLock(chosen.file.text);
  else if (chosen.name === 'yarn.lock') parsed = parseYarnLock(chosen.file.text);
  else if (chosen.name === 'bun.lock') parsed = parseBunLock(chosen.file.text);

  const seen = new Map();
  for (const pkg of parsed.slice(0, 2500)) {
    const name = String(pkg.name ?? '').trim();
    const version = String(pkg.version ?? '').trim();
    if (!name || !version) continue;
    const key = `${name}@${version}`;
    if (!seen.has(key)) seen.set(key, { name, version, direct: directNames.has(name) });
  }
  return {
    manager: chosen.name === 'package-lock.json' || chosen.name === 'npm-shrinkwrap.json' ? 'npm'
      : chosen.name === 'pnpm-lock.yaml' ? 'pnpm'
        : chosen.name === 'yarn.lock' ? 'yarn' : 'bun',
    lockfile: normalizePath(chosen.file.path),
    directNames,
    directDeps,
    packages: [...seen.values()],
  };
}

// ---------------------------------------------------------------------------
// Network-backed checks (injectable for tests)
// ---------------------------------------------------------------------------

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  async function run() {
    while (next < items.length) {
      const current = next;
      next += 1;
      results[current] = await worker(items[current], current);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, Math.max(1, items.length)) }, () => run()));
  return results;
}

const severityForVuln = (vuln) => {
  const label = String(vuln?.database_specific?.severity ?? vuln?.ecosystem_specific?.severity ?? '').toUpperCase();
  if (label.includes('CRITICAL')) return 'critical';
  if (label.includes('HIGH')) return 'high';
  if (label.includes('MODERATE') || label.includes('MEDIUM')) return 'medium';
  if (label.includes('LOW')) return 'low';
  return 'medium';
};

function fixedVersionFor(vuln, name) {
  const affected = Array.isArray(vuln?.affected) ? vuln.affected : [];
  const relevant = affected.find((entry) => entry?.package?.name === name) ?? affected[0];
  const ranges = Array.isArray(relevant?.ranges) ? relevant.ranges : [];
  let fixed = null;
  for (const range of ranges) {
    for (const event of range?.events ?? []) {
      if (event?.fixed) fixed = event.fixed;
    }
  }
  return fixed;
}

async function defaultQueryOsv(queries, fetchImpl) {
  const response = await fetchImpl('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ queries }),
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) throw new Error(`OSV returned ${response.status}`);
  const data = await response.json();
  return Array.isArray(data?.results) ? data.results : [];
}

async function defaultVersionExists(name, version, fetchImpl) {
  const url = `https://registry.npmjs.org/${name}/${encodeURIComponent(version)}`;
  const response = await fetchImpl(url, {
    method: 'GET',
    headers: { accept: 'application/json' },
    signal: AbortSignal.timeout(5000),
  });
  if (response.status === 404) return false;
  if (response.ok) return true;
  return null;
}

// ---------------------------------------------------------------------------
// Scanner entry point
// ---------------------------------------------------------------------------

export async function scanSupplyChain(files, options = {}) {
  const findings = [];
  const stats = {
    lockfiles: [],
    packages: 0,
    directDependencies: 0,
    advisories: 0,
    typosquats: 0,
    unresolved: 0,
    cveChecked: false,
    registryChecked: false,
  };
  const usable = (files ?? []).filter((file) => !file.isTest);
  const lock = parseLockfile(usable);
  const lockfiles = usable
    .map((file) => normalizePath(file.path))
    .filter((path) => LOCKFILE_NAMES.some((name) => path === name || path.endsWith(`/${name}`)));
  stats.lockfiles = lockfiles;
  stats.packages = lock.packages.length;
  stats.directDependencies = lock.directNames.size;

  // 1. Typosquat / lookalike names (pure, no network).
  const squats = [];
  for (const pkg of lock.packages) {
    const suggestion = typosquatSuggestion(pkg.name);
    if (!suggestion) continue;
    if (squats.some((item) => item.name === pkg.name)) continue;
    squats.push({ ...pkg, suggestion });
  }
  stats.typosquats = squats.length;
  for (const pkg of squats.slice(0, 4)) {
    findings.push(
      findingBase({
        id: `dep-typosquat-${shortHash(`${pkg.name}:${pkg.version}`)}`,
        category: 'code',
        severity: pkg.direct ? 'high' : 'medium',
        title: `Dependency “${pkg.name}” looks like a typo of “${pkg.suggestion}”`,
        what: `\`${lock.lockfile}\` includes \`${pkg.name}@${pkg.version}\`${pkg.direct ? ' as a direct dependency' : ' as a transitive dependency'}. The name is one edit away from the popular package \`${pkg.suggestion}\`.`,
        why: 'Lookalike package names are a common supply-chain attack: a typo installs a stranger’s package that can run scripts during install and read your environment variables, tokens, and source code. Even a harmless typo means you are not running the library you meant to.',
        fix: `Confirm whether you meant \`${pkg.suggestion}\`. If so, replace \`${pkg.name}\` in package.json and regenerate the lockfile. If you truly need this package, pin it, review its publisher, and install with scripts disabled until you trust it.`,
        fixCode: `# Replace the lookalike with the intended package\nnpm uninstall ${pkg.name}\nnpm install ${pkg.suggestion}\n\n# If it was a typo in package.json, fix it there and run:\nrm -rf node_modules package-lock.json && npm install`,
        fixLanguage: 'bash',
        evidence: { file: lock.lockfile, line: 1, snippet: `${pkg.name}@${pkg.version}  →  did you mean ${pkg.suggestion}?` },
        confidence: 'medium',
        blastRadius: 'Install scripts in the wrong package run on every teammate’s machine and in CI, where they can read secrets and tamper with builds for every user.',
        playbook: [
          `Check package.json and the lockfile to confirm whether “${pkg.suggestion}” was intended.`,
          `Remove “${pkg.name}” and regenerate the lockfile from a clean install.`,
          'Rotate any secrets that were present in environments where dependencies were installed.',
        ],
      }),
    );
  }

  if (lock.packages.length === 0) {
    return {
      findings,
      stats,
      checks: [
        lockfiles.length === 0
          ? 'No package-lock.json, yarn.lock, pnpm-lock.yaml, or bun.lock was found, so dependency CVEs, typosquats, and unresolvable packages could not be checked.'
          : `Found ${lock.lockfile} but could not read any package versions from it.`,
      ],
    };
  }

  // 2. Registry resolution: does each locked version exist?
  const existsImpl = options.existsImpl ?? ((name, version) => defaultVersionExists(name, version, options.fetchImpl ?? globalThis.fetch));
  const numericVersions = lock.packages.filter((pkg) => /^\d+\.\d+\.\d+/.test(pkg.version));
  const resolutionTargets = [
    ...numericVersions.filter((pkg) => pkg.direct),
    ...numericVersions.filter((pkg) => !pkg.direct),
  ].slice(0, 40);
  if (!options.offline) {
    const resolution = await mapLimit(resolutionTargets, 6, async (pkg) => {
      try {
        return { pkg, exists: await existsImpl(pkg.name, pkg.version) };
      } catch {
        return { pkg, exists: null };
      }
    });
    const missing = resolution.filter((item) => item.exists === false);
    stats.registryChecked = true;
    stats.unresolved = missing.length;
    for (const { pkg } of missing.slice(0, 4)) {
      findings.push(
        findingBase({
          id: `dep-unresolved-${shortHash(`${pkg.name}:${pkg.version}`)}`,
          category: 'code',
          severity: 'medium',
          title: `Lockfile pins ${pkg.name}@${pkg.version}, which npm does not have`,
          what: `\`${lock.lockfile}\` references \`${pkg.name}@${pkg.version}\`, but the npm registry returned 404 for that exact version.`,
          why: 'A lockfile entry that cannot be installed means builds may fail or silently fall back to a different version. It can also be a sign of a hand-edited lockfile, a package that was unpublished, or a dependency-confusion attempt aimed at a private registry.',
          fix: 'Regenerate the lockfile from a clean install with the registry you actually use. If the package is private, commit the `.npmrc` scope mapping or use the private registry intentionally.',
          fixCode: `rm -rf node_modules package-lock.json\nnpm install\n# then commit the regenerated package-lock.json`,
          fixLanguage: 'bash',
          evidence: { file: lock.lockfile, line: 1, snippet: `${pkg.name}@${pkg.version}  →  registry returned 404` },
          confidence: 'high',
          blastRadius: 'Builds using this lockfile fail or install different code, and any private-scope confusion could pull a stranger’s package into production.',
          playbook: [
            `Confirm whether ${pkg.name} is a public package or a private one.`,
            'If it is public, regenerate the lockfile; if private, configure the scoped registry in .npmrc.',
            'Run a clean `npm ci` and confirm the install succeeds from the lockfile.',
          ],
        }),
      );
    }
  }

  // 3. Known vulnerabilities via OSV.
  if (!options.offline) {
    const queryOsv = options.queryOsv ?? ((queries) => defaultQueryOsv(queries, options.fetchImpl ?? globalThis.fetch));
    const cveTargets = [...numericVersions]
      .sort((a, b) => Number(b.direct) - Number(a.direct))
      .slice(0, 80);
    try {
      const queries = cveTargets.map((pkg) => ({ package: { ecosystem: 'npm', name: pkg.name }, version: pkg.version }));
      const results = await queryOsv(queries);
      stats.cveChecked = true;
      let advisoryCount = 0;
      for (let index = 0; index < cveTargets.length && advisoryCount < 12; index += 1) {
        const pkg = cveTargets[index];
        const vulns = Array.isArray(results?.[index]?.vulns) ? results[index].vulns : [];
        for (const vuln of vulns.slice(0, 2)) {
          if (advisoryCount >= 12) break;
          advisoryCount += 1;
          const severity = severityForVuln(vuln);
          const id = String(vuln.id ?? 'advisory');
          const summary = String(vuln.summary ?? vuln.details ?? 'Known security issue reported for this package version.').replace(/\s+/g, ' ').slice(0, 220);
          const fixed = fixedVersionFor(vuln, pkg.name);
          findings.push(
            findingBase({
              id: `dep-cve-${shortHash(`${pkg.name}:${pkg.version}:${id}`)}`,
              category: 'code',
              severity,
              title: `${pkg.name}@${pkg.version} has a known vulnerability (${id})`,
              what: `\`${lock.lockfile}\` pins \`${pkg.name}@${pkg.version}\`, and the OSV vulnerability database lists ${id} for that version: ${summary}`,
              why: 'This package ships inside your app or build, so the vulnerable code reaches production. Attackers and scanners know these advisory ids and can match your version automatically — no special access to your code is needed.',
              fix: fixed
                ? `Upgrade \`${pkg.name}\` to ${fixed} or newer, regenerate the lockfile, and check the advisory for any breaking changes or workarounds.`
                : `Upgrade \`${pkg.name}\` to the latest patched release (check ${id} for the fixed version), regenerate the lockfile, and confirm tests still pass.`,
              fixCode: fixed
                ? `# Upgrade past the vulnerable range\nnpm install ${pkg.name}@^${fixed}\nnpm test`
                : `# Upgrade to the latest patched release\nnpm install ${pkg.name}@latest\nnpm test`,
              fixLanguage: 'bash',
              evidence: { file: lock.lockfile, line: 1, snippet: `${pkg.name}@${pkg.version} · ${id} · severity ${severity}` },
              confidence: 'high',
              blastRadius: severity === 'critical' || severity === 'high'
                ? `Every user of the app can be affected through the vulnerable code in ${pkg.name}; depending on the flaw this can mean data exposure, denial of service, or remote code execution.`
                : `The vulnerable ${pkg.name} code runs in your app or build. Exploitation usually needs specific conditions, but upgrading closes the known hole across every environment.`,
              playbook: [
                `Read ${id} and confirm which versions are patched.`,
                fixed ? `Upgrade ${pkg.name} to at least ${fixed} and regenerate the lockfile.` : `Upgrade ${pkg.name} to the latest patched release and regenerate the lockfile.`,
                'Run the test suite and re-run NLeaks to confirm the advisory is gone.',
              ],
            }),
          );
        }
      }
      stats.advisories = advisoryCount;
    } catch {
      stats.cveChecked = false;
    }
  }

  const checks = [
    `Read ${lock.lockfile} (${lock.manager}) with ${plural(lock.packages.length, 'locked package')}${lock.directNames.size ? ` and ${plural(lock.directNames.size, 'direct dependency', 'direct dependencies')}` : ''}.`,
    'Checked package names against popular packages for one-edit typosquat / lookalike names.',
    options.offline
      ? 'Registry and OSV vulnerability lookups were skipped (offline mode).'
      : `Checked ${Math.min(40, numericVersions.length)} locked versions against the npm registry for unresolvable packages and up to 80 against OSV for known vulnerabilities${stats.registryChecked || stats.cveChecked ? '' : ' (lookups did not complete — network may be unavailable)'}.`,
  ];
  if (stats.advisories === 0 && stats.cveChecked) checks.push('No known OSV advisories matched the checked package versions.');
  if (findings.length === 0) checks.push('No typosquat, unresolvable, or vulnerable dependencies were flagged.');

  return { findings, checks, stats };
}
