import { scanSecretsForFiles } from './secrets.js';
import { findingBase, hashValue, normalizePath } from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

const GIT_OBJECT_PATH = /^\.git\/objects\/([0-9a-f]{2})\/([0-9a-f]{38})$/i;
const GIT_SCAN_PATH = /^\.git\/(?:logs\/|COMMIT_EDITMSG$|ORIG_HEAD$)/i;

function parseGitObjectText(text) {
  const match = /^GITOBJ:([a-z]+)\r?\n([\s\S]*)$/.exec(text);
  if (!match) return null;
  return { type: match[1], content: match[2] };
}

/**
 * Scan Git history carried in an uploaded .git directory: loose objects
 * (decoded by the repo loader), reflogs, and commit messages.
 * Packed objects cannot be read without running git, so that limit is stated.
 */
export function scanGitHistory(files) {
  const usable = (files ?? []).filter((file) => !file.isTest);
  const findings = [];
  const stats = {
    gitObjects: 0,
    commits: 0,
    blobs: 0,
    reflogFiles: 0,
    packedHistory: false,
    historicalSecrets: 0,
  };
  const seenSecrets = new Set();

  const scanContent = (sourcePath, content, kindLabel, lineOffset = 0) => {
    if (!content || content.length < 8) return;
    if (content.includes('\u0000')) return;
    const secretFindings = scanSecretsForFiles([{
      path: sourcePath,
      text: content,
      kind: 'code',
      isTest: false,
      live: false,
    }]);
    for (const secret of secretFindings) {
      if (findings.length >= 8) break;
      const dedupeKey = `${secret.title}:${secret.evidence?.snippet ?? ''}`;
      if (seenSecrets.has(dedupeKey)) continue;
      seenSecrets.add(dedupeKey);
      stats.historicalSecrets += 1;
      const line = secret.evidence?.line ? secret.evidence.line + lineOffset : undefined;
      findings.push(
        findingBase({
          id: `history-${shortHash(`${sourcePath}:${secret.id}`)}`,
          category: 'keys',
          severity: secret.severity,
          title: secret.title,
          what: `${secret.what} This copy is in Git history (${kindLabel}), not only in the current files.`,
          why: `${secret.why} Deleting the line in a new commit does not remove it from history, existing clones, forks, or cached views.`,
          fix: 'Revoke and rotate the credential with its provider first. Then remove the secret from every commit that contains it using git filter-repo or BFG, force-push, and ask collaborators to re-clone. Assume any existing clone still has it.',
          fixCode: `# 1) Rotate the exposed credential with its provider first.\n# 2) Install git-filter-repo, then remove the file or string from all history:\ngit filter-repo --path path/to/leaking-file --invert-paths\n#    or replace a literal secret across history:\n#    git filter-repo --replace-text replacements.txt\n\n# 3) Force-push the rewritten history and have collaborators re-clone:\ngit push --force --all\ngit push --force --tags`,
          fixLanguage: 'bash',
          evidence: {
            file: sourcePath,
            ...(line ? { line } : {}),
            snippet: secret.evidence?.snippet ?? `${secret.title} found in Git history`,
          },
          confidence: secret.confidence ?? 'high',
          blastRadius: `Anyone with a clone, fork, or cached copy of the repository can recover this credential from history (${kindLabel}) even after it is removed from the current code. Rotate it first.`,
          playbook: [
            'Revoke and rotate the credential at the provider; history rewriting alone does not make it safe.',
            'Remove the secret from every commit with git filter-repo or BFG, then force-push all branches and tags.',
            'Tell collaborators to re-clone and re-run NLeaks on a fresh archive that includes .git.',
          ],
        }),
      );
    }
  };

  for (const file of usable) {
    const path = normalizePath(file.path);
    if (!path.startsWith('.git/')) continue;

    if (/^\.git\/objects\/pack\//.test(path)) {
      stats.packedHistory = true;
      continue;
    }

    const objectMatch = path.match(GIT_OBJECT_PATH);
    if (objectMatch) {
      stats.gitObjects += 1;
      const parsed = parseGitObjectText(file.text);
      if (!parsed) continue;
      if (parsed.type === 'commit') stats.commits += 1;
      if (parsed.type === 'blob') stats.blobs += 1;
      if (parsed.type === 'tree') continue;
      if (parsed.type === 'blob' && parsed.content.length > 512 * 1024) continue;
      const label = parsed.type === 'commit' ? 'an old commit / commit message' : 'a historical file version';
      scanContent(path, parsed.content, label);
      continue;
    }

    if (GIT_SCAN_PATH.test(path)) {
      if (/\/logs\//.test(path) || /ORIG_HEAD$/.test(path)) stats.reflogFiles += 1;
      let content = file.text;
      // Reflog lines begin with `<old> <new> Name <email> <time>\t<message>`; keep the message part.
      if (/\/logs\//.test(path)) {
        content = content
          .split(/\r?\n/)
          .map((line) => line.split('\t').slice(1).join('\t'))
          .join('\n');
      }
      scanContent(path, content, 'a reflog or commit message');
    }
  }

  const checks = [];
  if (stats.gitObjects + stats.reflogFiles === 0) {
    checks.push('No .git history was supplied (GitHub archives and default zips omit it), so the Git-history secret scan had no history to read.');
  } else {
    checks.push(`Read ${stats.gitObjects} loose Git object${stats.gitObjects === 1 ? '' : 's'} (${stats.commits} commit${stats.commits === 1 ? '' : 's'}, ${stats.blobs} blob${stats.blobs === 1 ? '' : 's'}) and ${stats.reflogFiles} reflog file${stats.reflogFiles === 1 ? '' : 's'} from .git.`);
    if (stats.packedHistory) {
      checks.push('Found packed Git history (.git/objects/pack), which NLeaks does not unpack; only loose objects and reflogs were scanned. Use git log -p or gitleaks locally for full history.');
    } else if (stats.gitObjects > 0) {
      checks.push('Scanned loose historical versions for secrets. History with no loose objects cannot be read by NLeaks.');
    }
  }

  return { findings, checks, stats };
}
