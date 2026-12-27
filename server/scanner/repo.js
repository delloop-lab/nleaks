import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import AdmZip from 'adm-zip';
import * as tar from 'tar';
import { hashValue, isProbablyBinary, normalizePath } from './utils.js';
import { nleaksFetch, NLeaksFetchError } from './safe-fetch.js';

export const MAX_FILES = 4000;
export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_TOTAL_BYTES = 48 * 1024 * 1024;
export const MAX_DOWNLOAD_BYTES = 55 * 1024 * 1024;

const MAX_GIT_HISTORY_FILES = 350;
const MAX_GIT_OBJECT_BYTES = 2 * 1024 * 1024;

const IGNORED_DIRS = new Set([
  'node_modules', '.git', '.hg', '.svn', '.next', '.nuxt', '.output', '.svelte-kit', '.turbo', '.vercel', '.netlify',
  'dist', 'build', 'out', 'coverage', '.nyc_output', 'vendor', '.venv', 'venv', 'env', '__pycache__', '.pytest_cache',
  '.mypy_cache', '.ruff_cache', '.tox', 'target', '.gradle', 'Pods', 'DerivedData', '.expo',
  '.parcel-cache', '.cache', 'tmp', 'temp', 'logs', '.terraform', 'site-packages', 'bower_components',
]);

const IGNORED_FILES = new Set([
  'composer.lock', 'Cargo.lock',
  'poetry.lock', 'Gemfile.lock', 'go.sum', 'bun.lockb',
]);

const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock']);

const IGNORED_EXTENSIONS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'bmp', 'ico', 'icns', 'tiff', 'psd', 'ai', 'sketch', 'fig',
  'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'mov', 'avi', 'webm', 'wav', 'ogg', 'flac', 'm4a',
  'zip', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'tar', 'jar', 'war', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
  'exe', 'dll', 'so', 'dylib', 'bin', 'dat', 'class', 'pyc', 'pyo', 'o', 'a', 'lib', 'wasm',
  'lock', 'map', 'svg', 'heic', 'DS_Store',
]);

const TEST_PATH_PATTERN = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|__fixtures__|__mocks__|mocks?|e2e|cypress|playwright|stories|__stories__)(\/|$)|\.(?:test|spec|stories|e2e)\.[^/]+$/i;

const ARTIFACT_BASENAME = /^(?:\.ds_store|thumbs\.db|desktop\.ini)$/i;
const ARTIFACT_EXT = /\.(?:sqlite|sqlite3|db3?|db-wal|db-shm)$/i;
const GIT_HISTORY_PATH = /^\.git\/(?:logs\/[^/]+(?:\/[^/]+)*|COMMIT_EDITMSG|ORIG_HEAD|objects\/[0-9a-f]{2}\/[0-9a-f]{38}|objects\/pack\/\.nleaks-packed)$/i;
const GIT_PACK_FILE = /^\.git\/objects\/pack\/[^/]+\.pack$/i;
const GIT_PACK_MARKER = '.git/objects/pack/.nleaks-packed';

export function isArtifactPath(filePath) {
  const base = normalizePath(filePath).split('/').pop() ?? '';
  return ARTIFACT_BASENAME.test(base) || ARTIFACT_EXT.test(base);
}

export function isGitHistoryPath(filePath) {
  return GIT_HISTORY_PATH.test(normalizePath(filePath));
}

export function isTestPath(filePath) {
  return TEST_PATH_PATTERN.test(normalizePath(filePath));
}

export function shouldIgnoreDir(name) {
  return IGNORED_DIRS.has(name) || name === '.git';
}

export function shouldIgnoreFile(filePath) {
  const normalized = normalizePath(filePath);
  if (isGitHistoryPath(normalized) || isArtifactPath(normalized)) return false;
  const base = normalized.split('/').pop() ?? '';
  const lower = base.toLowerCase();
  if (!base) return true;
  if (LOCKFILES.has(lower)) return false;
  if (IGNORED_FILES.has(base) || IGNORED_FILES.has(lower)) return true;
  if (lower.endsWith('.min.js.map') || lower.endsWith('.d.ts')) return false;
  if (lower.endsWith('.log')) return true;
  const ext = lower.includes('.') ? lower.split('.').pop() : '';
  if (ext && IGNORED_EXTENSIONS.has(ext)) return true;
  if (/^(id_rsa|id_dsa|id_ecdsa|id_ed25519)$/i.test(base)) return true; // binary-ish keys; not useful as text
  return false;
}

export function isIgnoredRepoPath(filePath) {
  const normalized = normalizePath(filePath);
  if (isGitHistoryPath(normalized)) return false;
  const parts = normalized.split('/');
  if (parts.some((part) => shouldIgnoreDir(part))) return true;
  return shouldIgnoreFile(normalized);
}

export function fileKind(filePath) {
  const p = normalizePath(filePath);
  const lower = p.toLowerCase();
  const base = lower.split('/').pop() ?? '';
  if (/(^|\/)\.env(\.|$)/.test(lower) || /(^|\/)(\.env|env\.local|env\.production)/.test(lower)) return 'env';
  if (base.endsWith('.prisma')) return 'prisma';
  if (base.endsWith('.sql')) return 'sql';
  if (/\.(tsx|jsx|ts|js|mjs|cjs|mts|cts|vue|svelte|astro)$/.test(base)) return 'code';
  if (/\.(html?)$/.test(base)) return 'html';
  if (/\.(py|rb|go|php|java|kt|cs)$/.test(base)) return 'code';
  if (base === 'package.json' || base === 'tsconfig.json' || base.endsWith('config.json')) return 'conf';
  if (/\.(ya?ml|toml|ini|properties|conf|cfg)$/.test(base)) return 'conf';
  if (/\.(json|jsonc)$/.test(base)) return 'json';
  if (/\.(md|mdx|txt|rst|adoc)$/.test(base)) return 'doc';
  if (/\.(xml|plist|gradle|sh|bash|ps1|zsh|fish|bat|cmd)$/.test(base)) return 'other';
  return 'other';
}

function relativeDepth(filePath) {
  return normalizePath(filePath).split('/').length;
}

function finalizeFiles(files, limits = {}) {
  const maxFiles = limits.maxFiles ?? MAX_FILES;
  const maxFileBytes = limits.maxFileBytes ?? MAX_FILE_BYTES;
  const maxTotalBytes = limits.maxTotalBytes ?? MAX_TOTAL_BYTES;
  const out = [];
  let total = 0;
  let skippedLarge = 0;

  for (const file of files) {
    if (out.length >= maxFiles) break;
    if (!file || !file.path) continue;
    const normalized = normalizePath(file.path);
    if (isIgnoredRepoPath(normalized)) continue;
    if (isArtifactPath(normalized)) {
      const rawSize = Number(file.artifactSize
        ?? (Buffer.isBuffer(file.buffer) ? file.buffer.length : Buffer.byteLength(String(file.buffer ?? '')))) || 0;
      out.push({
        path: normalized,
        text: `Artifact file (${rawSize} bytes)`,
        size: 0,
        kind: 'artifact',
        isTest: isTestPath(normalized),
        artifact: true,
        artifactSize: rawSize,
      });
      continue;
    }
    const buffer = Buffer.isBuffer(file.buffer) ? file.buffer : Buffer.from(file.buffer ?? '', 'utf8');
    if (buffer.length === 0 || buffer.length > maxFileBytes) {
      if (buffer.length > maxFileBytes) skippedLarge += 1;
      continue;
    }
    if (total + buffer.length > maxTotalBytes) {
      skippedLarge += 1;
      continue;
    }
    if (isProbablyBinary(buffer)) continue;
    total += buffer.length;
    out.push({
      path: normalized,
      text: buffer.toString('utf8'),
      size: buffer.length,
      kind: fileKind(normalized),
      isTest: isTestPath(normalized),
    });
  }
  return {
    files: out,
    meta: { fileCount: out.length, totalBytes: total, skippedLarge },
  };
}

function decodeGitLooseObject(buffer) {
  try {
    const inflated = zlib.inflateSync(buffer, { maxOutputLength: MAX_GIT_OBJECT_BYTES });
    const nul = inflated.indexOf(0);
    if (nul < 3) return null;
    const header = inflated.subarray(0, nul).toString('utf8');
    const match = header.match(/^(commit|tree|blob|tag) (\d+)$/);
    if (!match) return null;
    const type = match[1];
    if (type === 'tree') return null;
    const content = inflated.subarray(nul + 1);
    if (type === 'blob' && (content.length > 512 * 1024 || isProbablyBinary(content))) return null;
    return Buffer.from(`GITOBJ:${type}\n${content.toString('utf8')}`, 'utf8');
  } catch {
    return null;
  }
}

async function collectGitHistoryFromDirectory(root, files) {
  const state = { count: 0 };
  const addTextFile = async (rel, absolute, maxBytes = MAX_FILE_BYTES) => {
    if (state.count >= MAX_GIT_HISTORY_FILES || !isGitHistoryPath(rel)) return;
    const stat = await fs.stat(absolute).catch(() => null);
    if (!stat || !stat.isFile() || stat.size === 0 || stat.size > maxBytes) return;
    const buffer = await fs.readFile(absolute).catch(() => null);
    if (!buffer) return;
    files.push({ path: rel, buffer });
    state.count += 1;
  };
  const addObjectFile = async (rel, absolute) => {
    if (state.count >= MAX_GIT_HISTORY_FILES || !isGitHistoryPath(rel)) return;
    const stat = await fs.stat(absolute).catch(() => null);
    if (!stat || !stat.isFile() || stat.size === 0 || stat.size > MAX_GIT_OBJECT_BYTES) return;
    const raw = await fs.readFile(absolute).catch(() => null);
    if (!raw) return;
    const decoded = decodeGitLooseObject(raw);
    if (!decoded) return;
    files.push({ path: rel, buffer: decoded });
    state.count += 1;
  };

  const gitDir = path.join(root, '.git');
  const logsDir = path.join(gitDir, 'logs');
  const walkLogs = async (absolute, rel, depth) => {
    if (depth > 5 || state.count >= MAX_GIT_HISTORY_FILES) return;
    const entries = await fs.readdir(absolute, { withFileTypes: true }).catch(() => []);
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isDirectory()) await walkLogs(path.join(absolute, entry.name), `${rel}/${entry.name}`, depth + 1);
      else if (entry.isFile()) await addTextFile(`${rel}/${entry.name}`, path.join(absolute, entry.name));
    }
  };
  await walkLogs(logsDir, '.git/logs', 0);
  await addTextFile('.git/COMMIT_EDITMSG', path.join(gitDir, 'COMMIT_EDITMSG'));
  await addTextFile('.git/ORIG_HEAD', path.join(gitDir, 'ORIG_HEAD'));

  const objectsDir = path.join(gitDir, 'objects');
  const buckets = await fs.readdir(objectsDir, { withFileTypes: true }).catch(() => []);
  buckets.sort((a, b) => a.name.localeCompare(b.name));
  for (const bucket of buckets) {
    if (state.count >= MAX_GIT_HISTORY_FILES) break;
    if (!bucket.isDirectory() || !/^[0-9a-f]{2}$/i.test(bucket.name)) continue;
    const bucketAbs = path.join(objectsDir, bucket.name);
    const objects = await fs.readdir(bucketAbs, { withFileTypes: true }).catch(() => []);
    objects.sort((a, b) => a.name.localeCompare(b.name));
    for (const object of objects) {
      if (state.count >= MAX_GIT_HISTORY_FILES) break;
      if (!object.isFile() || !/^[0-9a-f]{38}$/i.test(object.name)) continue;
      await addObjectFile(`.git/objects/${bucket.name}/${object.name}`, path.join(bucketAbs, object.name));
    }
  }
  // Packed history cannot be unpacked without running git; record that it exists
  // so the history check can say clearly what it could not read.
  const packDir = path.join(objectsDir, 'pack');
  const packs = await fs.readdir(packDir, { withFileTypes: true }).catch(() => []);
  if (packs.some((entry) => entry.isFile() && /\.pack$/i.test(entry.name))) {
    files.push({ path: GIT_PACK_MARKER, buffer: Buffer.from('packed') });
  }
}

export async function loadRepoFromDirectory(root) {
  const files = [];
  const stack = [''];
  while (stack.length > 0 && files.length < MAX_FILES * 2) {
    const relDir = stack.pop();
    const absolute = path.join(root, relDir);
    let entries;
    try {
      entries = await fs.readdir(absolute, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (entry.name === '.git') {
          await collectGitHistoryFromDirectory(root, files);
          continue;
        }
        if (!shouldIgnoreDir(entry.name)) stack.push(rel);
        continue;
      }
      if (!entry.isFile()) continue;
      if (isArtifactPath(rel)) {
        const stat = await fs.stat(path.join(root, rel)).catch(() => null);
        if (stat?.isFile() && stat.size > 0) {
          files.push({ path: rel, buffer: Buffer.alloc(0), artifact: true, artifactSize: stat.size });
        }
        continue;
      }
      if (isIgnoredRepoPath(rel)) continue;
      const stat = await fs.stat(path.join(root, rel)).catch(() => null);
      if (!stat || stat.size === 0 || stat.size > MAX_FILE_BYTES) continue;
      const buffer = await fs.readFile(path.join(root, rel));
      files.push({ path: rel, buffer });
    }
  }
  return finalizeFiles(files);
}

function zipEntryPath(entryName) {
  const raw = String(entryName ?? '').replace(/\\/g, '/');
  if (!raw || raw.includes('\0') || raw.startsWith('/') || /^[a-zA-Z]:/.test(raw)) return null;
  const cleaned = normalizePath(raw);
  if (!cleaned) return null;
  const parts = cleaned.split('/');
  if (parts.some((part) => part === '..')) return null;
  return parts.filter((part) => part !== '.' && part !== '').join('/');
}

const MAX_ZIP_ENTRIES = 20000;
const MANIFEST_NAME_PATTERNS = [
  ['package.json', (text) => JSON.parse(text)?.name],
  ['composer.json', (text) => JSON.parse(text)?.name],
  ['pyproject.toml', (text) => text.match(/^\s*name\s*=\s*["']([^"']+)["']/m)?.[1]],
  ['Cargo.toml', (text) => text.match(/^\s*name\s*=\s*["']([^"']+)["']/m)?.[1]],
  ['go.mod', (text) => text.match(/^\s*module\s+(\S+)/m)?.[1]],
];

function manifestProjectName(files) {
  const byPath = new Map((files ?? []).map((file) => [file.path, file]));
  for (const [manifest, extract] of MANIFEST_NAME_PATTERNS) {
    const file = byPath.get(manifest);
    if (!file?.text) continue;
    let value = null;
    try {
      value = extract(file.text);
    } catch {
      value = null;
    }
    const name = typeof value === 'string' ? value.trim() : '';
    if (name) return { name, manifest };
  }
  return null;
}

export function sanitizeArchiveName(name) {
  const base = String(name ?? '').replace(/^.*[\\/]/, '').replace(/\.zip$/i, '').toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80);
  return base || 'uploaded-repo';
}

/**
 * Comparison key for uploaded archives so renaming the .zip keeps the history.
 * Order: package/manifest name, then project structure, then sanitized filename.
 */
export function computeProjectFingerprint(files, archiveName = '') {
  const manifest = manifestProjectName(files);
  if (manifest) {
    const name = manifest.name.toLowerCase();
    return {
      projectKey: `${manifest.manifest === 'package.json' ? 'pkg' : 'manifest'}:${hashValue(name)}`,
      projectKeySource: manifest.manifest === 'package.json' ? 'package-name' : 'manifest',
      projectLabel: manifest.name,
    };
  }
  const structure = [...new Set((files ?? []).map((file) => {
    const parts = String(file.path ?? '').split('/').filter(Boolean);
    if (parts.length === 0) return '';
    return parts.length > 2 ? `${parts[0]}/${parts[1]}` : parts.join('/');
  }).filter(Boolean))].sort();
  if (structure.length > 0) {
    return {
      projectKey: `structure:${hashValue(structure.join('\n'))}`,
      projectKeySource: 'structure',
    };
  }
  return {
    projectKey: `file:${hashValue(sanitizeArchiveName(archiveName))}`,
    projectKeySource: 'filename',
  };
}

export async function loadRepoFromZip(zipBuffer, options = {}) {
  let zip;
  try {
    zip = new AdmZip(zipBuffer);
  } catch {
    throw new NLeaksFetchError('That file is not a readable .zip archive.', 'ENLEAKS_BAD_ZIP');
  }
  const allEntries = zip.getEntries().filter((entry) => !entry.isDirectory);
  if (allEntries.length === 0) throw new NLeaksFetchError('That .zip archive is empty.', 'ENLEAKS_BAD_ZIP');
  if (allEntries.length > MAX_ZIP_ENTRIES) {
    throw new NLeaksFetchError('That .zip archive has too many files to scan. Zip only the source folder (without node_modules or build output).', 'ENLEAKS_BAD_ZIP');
  }

  const normalized = allEntries.map((entry) => ({ entry, fullPath: zipEntryPath(entry.entryName) })).filter((item) => item.fullPath);
  const firstSegments = new Set(normalized.map((item) => item.fullPath.split('/')[0]));
  const stripRoot = firstSegments.size === 1 && normalized.every((item) => item.fullPath.includes('/'));
  const files = [];
  let total = 0;

  for (const { entry, fullPath } of normalized) {
    if (files.length >= MAX_FILES) break;
    const rel = stripRoot ? fullPath.split('/').slice(1).join('/') : fullPath;
    if (!rel) continue;
    const declaredSize = Math.max(0, Number(entry.header?.size ?? 0));
    const compressedSize = Math.max(0, Number(entry.header?.compressedSize ?? 0));
    const packFile = GIT_PACK_FILE.test(rel);
    if (!packFile && isIgnoredRepoPath(rel)) continue;

    if (isArtifactPath(rel)) {
      if (declaredSize > 0) files.push({ path: rel, buffer: Buffer.alloc(0), artifact: true, artifactSize: declaredSize });
      continue;
    }

    if (packFile) {
      if (declaredSize > 0 && !files.some((file) => file.path === GIT_PACK_MARKER)) {
        files.push({ path: GIT_PACK_MARKER, buffer: Buffer.from('packed') });
      }
      continue;
    }

    const looseObject = rel.match(/^\.git\/objects\/[0-9a-f]{2}\/[0-9a-f]{38}$/i);
    const entryLimit = looseObject ? MAX_GIT_OBJECT_BYTES : MAX_FILE_BYTES;
    if (declaredSize > entryLimit || total + declaredSize > MAX_TOTAL_BYTES * 1.2) continue;
    // A non-empty compressed stream that claims to inflate to zero bytes is malformed
    // (and would bypass zlib's maxOutputLength guard). Skip it instead of inflating blindly.
    if (declaredSize === 0 && compressedSize > 0) continue;
    let buffer;
    try {
      buffer = entry.getData();
    } catch {
      continue;
    }
    if (!buffer || buffer.length === 0 || buffer.length > entryLimit) continue;
    if (total + buffer.length > MAX_TOTAL_BYTES * 1.2) continue;
    total += buffer.length;
    if (looseObject) {
      const decoded = decodeGitLooseObject(buffer);
      if (decoded) files.push({ path: rel, buffer: decoded });
      continue;
    }
    files.push({ path: rel, buffer });
  }
  if (files.length === 0) {
    throw new NLeaksFetchError('No readable source files were found in that .zip archive (node_modules and build folders are skipped).', 'ENLEAKS_EMPTY_ZIP');
  }
  const result = finalizeFiles(files);
  const fingerprint = computeProjectFingerprint(result.files, options.archiveName);
  return { ...result, meta: { ...result.meta, ...fingerprint } };
}

export function parseGitHubTarget(target) {
  const raw = String(target ?? '').trim();
  let url;
  try {
    url = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (host !== 'github.com' && host !== 'www.github.com') return null;
  const parts = url.pathname.split('/').filter(Boolean).map((part) => decodeURIComponent(part));
  if (parts.length < 2) {
    return { error: 'A GitHub link needs an owner and a repository, like github.com/yourname/yourapp.' };
  }
  const owner = parts[0].replace(/\.git$/i, '');
  const repo = parts[1].replace(/\.git$/i, '');
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo) || owner === '.' || owner === '..' || repo === '.' || repo === '..') {
    return { error: 'That GitHub repository name does not look valid.' };
  }
  let ref = '';
  if (parts.length > 2) {
    if (parts[2] === 'tree' || parts[2] === 'blob') {
      const refParts = parts.slice(3);
      if (refParts.length === 0 || refParts.some((part) => !part || part === '.' || part === '..' || part.length > 200) || refParts.join('/').length > 250) {
        return { error: 'That branch or tag name does not look valid.' };
      }
      ref = refParts.join('/');
    } else {
      return { error: 'Paste the main page of a GitHub repository (or a /tree/<branch> link). Issues, pull requests and profiles cannot be scanned.' };
    }
  }
  return { owner, repo, ref };
}

export async function downloadGitHubRepo(target, onProgress = () => {}) {
  const parsed = parseGitHubTarget(target);
  if (!parsed || parsed.error) {
    throw new NLeaksFetchError(parsed?.error ?? 'That is not a valid GitHub repository URL.', 'ENLEAKS_BAD_REPO');
  }
  const { owner, repo, ref } = parsed;
  const encodedRef = ref ? ref.split('/').map(encodeURIComponent).join('/') : 'HEAD';
  const codeloadUrl = `https://codeload.github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/tar.gz/${encodedRef}`;
  onProgress(`Downloading ${owner}/${repo} from GitHub…`);

  let response;
  try {
    response = await nleaksFetch(codeloadUrl, {
      maxBytes: MAX_DOWNLOAD_BYTES,
      timeoutMs: 30000,
      maxRedirects: 4,
      allowPrivate: false,
      headers: { accept: 'application/gzip, application/octet-stream' },
    });
  } catch (error) {
    if (error instanceof NLeaksFetchError) throw error;
    throw new NLeaksFetchError('Could not download that GitHub repository.', 'ENLEAKS_GITHUB');
  }
  if (response.status === 404) {
    throw new NLeaksFetchError('GitHub could not find that repository. Check the spelling, or use a .zip upload for private repos.', 'ENLEAKS_GITHUB_NOT_FOUND');
  }
  if (response.status === 403 || response.status === 429) {
    throw new NLeaksFetchError('GitHub is rate-limiting downloads right now. Wait a minute or upload a .zip of the repo instead.', 'ENLEAKS_GITHUB_RATE');
  }
  if (!response.ok) {
    throw new NLeaksFetchError(`GitHub returned ${response.status} when downloading that repository.`, 'ENLEAKS_GITHUB');
  }
  if (response.truncated) {
    throw new NLeaksFetchError('That repository is too large for NLeaks (the download limit is 55 MB). Try uploading a .zip without node_modules or build output.', 'ENLEAKS_TOO_LARGE');
  }
  if (!response.buffer || response.buffer.length === 0) {
    throw new NLeaksFetchError('GitHub returned an empty repository download.', 'ENLEAKS_GITHUB');
  }

  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nleaks-repo-'));
  try {
    onProgress(`GitHub sent ${owner}/${repo} (${Math.max(1, Math.round(response.buffer.length / 1024))} KB). Unpacking (skipping node_modules and build folders)…`);
    const archivePath = path.join(tempDir, 'repo.tar.gz');
    const extractDir = path.join(tempDir, 'repo');
    await fs.mkdir(extractDir, { recursive: true });
    await fs.writeFile(archivePath, response.buffer);
    await tar.x({
      file: archivePath,
      cwd: extractDir,
      strip: 1,
      preservePaths: false,
      noMtime: true,
      filter: (entryPath, entry) => {
        // Only regular files and directories: never extract symlinks, hardlinks, or devices.
        if (entry?.type && !['File', 'OldFile', 'Directory'].includes(entry.type)) return false;
        const parts = normalizePath(entryPath).split('/');
        // First segment is the GitHub-generated top-level folder; strip: 1 removes it.
        return parts.length > 1 && !parts.slice(1).some((part) => shouldIgnoreDir(part));
      },
    });
    const repoData = await loadRepoFromDirectory(extractDir);
    repoData.meta.source = 'github';
    repoData.meta.repo = `${owner}/${repo}`;
    repoData.meta.ref = ref || 'default branch';
    return repoData;
  } catch (error) {
    if (error instanceof NLeaksFetchError) throw error;
    throw new NLeaksFetchError('Could not unpack that GitHub repository archive.', 'ENLEAKS_GITHUB');
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
  }
}

/** Build an in-memory repo object (used by tests and the local fixtures). */
export function createRepo(files, meta = {}) {
  const normalized = files.map((file) => ({
    path: normalizePath(file.path),
    buffer: Buffer.isBuffer(file.buffer) ? file.buffer : Buffer.from(file.text ?? file.content ?? file.buffer ?? '', 'utf8'),
  }));
  const result = finalizeFiles(normalized);
  return { ...result, meta: { ...result.meta, ...meta } };
}

