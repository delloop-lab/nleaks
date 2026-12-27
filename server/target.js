import path from 'node:path';
import { parseGitHubTarget } from './scanner/repo.js';

/** An error caused by the request, with an HTTP status the API can return as-is. */
export class InputError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'InputError';
    this.status = status;
  }
}

/**
 * Decide whether the pasted target is a live URL or a GitHub repository, and
 * normalize it. Throws InputError with a plain-English message when it is neither.
 */
export function classifyTarget(input) {
  const raw = String(input ?? '').trim();
  if (!raw) throw new InputError('Paste your live URL or a GitHub repo link to start.');
  if (raw.length > 500) throw new InputError('That input is too long to be a URL. Paste just your site or repo address.');

  const withProtocol = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url;
  try {
    url = new URL(withProtocol);
  } catch {
    throw new InputError('That does not look like a URL. Try something like yourdomain.com or github.com/you/yourapp.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new InputError('Only http and https addresses can be scanned.');
  }
  if (url.username || url.password) {
    throw new InputError('Remove the username or password from the URL before scanning.');
  }
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) throw new InputError('That URL is missing a domain name.');
  if (!hostname.includes('.') && hostname !== 'localhost' && !/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    throw new InputError('Use the full domain name, like yourdomain.com.');
  }

  if (hostname === 'github.com' || hostname === 'www.github.com') {
    const parsed = parseGitHubTarget(url.href);
    if (!parsed || parsed.error) throw new InputError(parsed?.error ?? 'Paste a GitHub repository link like github.com/you/yourapp.');
    if (/\/blob\//i.test(url.pathname)) {
      throw new InputError('That link points at a single file. Paste the main GitHub repository link (github.com/you/yourapp) so NLeaks can scan the whole repo.');
    }
    const clean = `https://github.com/${parsed.owner}/${parsed.repo}${parsed.ref ? `/tree/${parsed.ref}` : ''}`;
    return { kind: 'repo', target: clean, source: 'github' };
  }
  if (hostname.endsWith('.github.com') || hostname === 'githubusercontent.com' || hostname.endsWith('.githubusercontent.com')) {
    throw new InputError('Paste the main GitHub repository link instead (github.com/owner/repo), or upload a .zip of the code.');
  }

  url.hash = '';
  return { kind: 'site', target: url.href, source: 'url' };
}

/** Reduce an uploaded multipart filename to a safe, readable base name. */
export function cleanUploadName(name) {
  let decoded = String(name ?? '');
  try {
    // Multer decodes multipart filenames as latin1; recover UTF-8 names.
    const recovered = Buffer.from(decoded, 'latin1').toString('utf8');
    if (!recovered.includes('\uFFFD')) decoded = recovered;
  } catch {
    // keep the original name
  }
  const base = path.basename(decoded.replace(/\\/g, '/')).replace(/[\u0000-\u001f<>:"|?*]/g, '').trim();
  return (base || 'uploaded-repo.zip').slice(0, 140);
}

/** True when the buffer starts with a ZIP local-file, empty-archive, or spanned marker. */
export function looksLikeZip(buffer) {
  return Buffer.isBuffer(buffer) && buffer.length > 4 && buffer[0] === 0x50 && buffer[1] === 0x4b
    && ((buffer[2] === 0x03 && buffer[3] === 0x04) || (buffer[2] === 0x05 && buffer[3] === 0x06) || (buffer[2] === 0x07 && buffer[3] === 0x08));
}
