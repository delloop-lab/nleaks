import dns from 'node:dns';
import net from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';

const BLOCKED_HOSTNAMES = new Set(['localhost', 'metadata.google.internal', 'instance-data']);
const DEFAULT_USER_AGENT = 'NLeaksAudit/1.0 (+pre-launch audit; read-only)';

export class NLeaksFetchError extends Error {
  constructor(message, code, cause) {
    super(message);
    this.name = 'NLeaksFetchError';
    this.code = code;
    if (cause) this.cause = cause;
  }
}

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, part) => ((acc << 8) | Number(part)) >>> 0, 0);
}

function isBlockedIpv4(ip) {
  const value = ipv4ToInt(ip);
  const ranges = [
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.0.2.0', 24],
    ['192.88.99.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['198.51.100.0', 24],
    ['203.0.113.0', 24],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
  ];
  return ranges.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (value & mask) === (ipv4ToInt(base) & mask);
  });
}

/** True when an IP address is safe to fetch from the public internet. */
export function isPublicAddress(address) {
  const raw = String(address ?? '').replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (net.isIPv4(raw)) return !isBlockedIpv4(raw);
  if (!net.isIPv6(raw)) return false;

  // IPv4-mapped addresses (::ffff:127.0.0.1 or ::ffff:7f00:1)
  const dotted = raw.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) return !isBlockedIpv4(dotted[1]);
  const hexMapped = raw.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMapped) {
    const high = parseInt(hexMapped[1], 16);
    const low = parseInt(hexMapped[2], 16);
    const ipv4 = `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`;
    return !isBlockedIpv4(ipv4);
  }
  // Anything else starting with "::" is unspecified, loopback, IPv4-compatible, or a
  // non-canonical mapped form; none of those should be fetched.
  if (raw.startsWith('::')) return false;
  if (/^(fc|fd)/.test(raw)) return false; // unique local
  if (/^fe[89ab]/.test(raw)) return false; // link local
  if (/^ff/.test(raw)) return false; // multicast
  if (/^fec[0-9a-f]/.test(raw)) return false; // deprecated site local
  if (/^2001:db8:/.test(raw)) return false; // documentation
  if (/^2001:10:/.test(raw) || raw === '2001::') return false; // ORCHID
  if (/^2002:/.test(raw)) return false; // 6to4 can embed private v4
  if (/^64:ff9b:/.test(raw)) return false; // NAT64
  return true;
}

function validateUrl(input, allowPrivate = false) {
  let url;
  try {
    url = input instanceof URL ? new URL(input.href) : new URL(String(input));
  } catch {
    throw new NLeaksFetchError('That does not look like a valid URL.', 'ENLEAKS_BAD_URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new NLeaksFetchError('Only http and https URLs can be scanned.', 'ENLEAKS_BAD_URL');
  }
  if (url.username || url.password) {
    throw new NLeaksFetchError('URLs with embedded usernames or passwords are not supported.', 'ENLEAKS_BAD_URL');
  }
  if (!allowPrivate) {
    // Literal IPs and obvious local hostnames never hit the DNS lookup hook, so
    // they have to be rejected here before a connection is even attempted.
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '').split('%')[0];
    if (host && (net.isIP(host) || net.isIPv4(host) || net.isIPv6(host)) && !isPublicAddress(host)) {
      throw new NLeaksFetchError('That URL points at a private or local network address, so NLeaks will not fetch it.', 'ENLEAKS_BLOCKED');
    }
    if (host && hostnameIsBlocked(host)) {
      throw new NLeaksFetchError('That URL points at a private or local network address, so NLeaks will not fetch it.', 'ENLEAKS_BLOCKED');
    }
  }
  return url;
}

function hostnameIsBlocked(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  return (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa')
  );
}

function lookupWithGuard(allowPrivate) {
  return (hostname, options, callback) => {
    const opts = typeof options === 'function' ? {} : options ?? {};
    const cb = typeof options === 'function' ? options : callback;
    const host = String(hostname).toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];

    if (!allowPrivate && hostnameIsBlocked(host)) {
      cb(Object.assign(new Error('Private or local network addresses are blocked.'), { code: 'ENLEAKS_BLOCKED' }));
      return;
    }

    dns.lookup(hostname, { all: true, verbatim: true, family: opts.family || 0 }, (error, addresses) => {
      if (error) {
        cb(Object.assign(new Error(`Could not resolve ${hostname}.`), { code: 'ENLEAKS_DNS' }));
        return;
      }
      const list = Array.isArray(addresses) ? addresses : [addresses];
      const allowed = allowPrivate ? list : list.filter((entry) => isPublicAddress(entry.address));
      if (allowed.length === 0) {
        cb(Object.assign(new Error('Private or local network addresses are blocked.'), { code: 'ENLEAKS_BLOCKED' }));
        return;
      }
      if (opts.all) cb(null, allowed);
      else cb(null, allowed[0].address, allowed[0].family);
    });
  };
}

function translateFetchError(error) {
  if (error instanceof NLeaksFetchError) return error;
  const code = error?.code ?? error?.cause?.code ?? '';
  const nestedCode = error?.cause?.code ?? '';
  if (code === 'ENLEAKS_BLOCKED' || nestedCode === 'ENLEAKS_BLOCKED' || error?.cause?.code === 'ENLEAKS_BLOCKED') {
    return new NLeaksFetchError('That URL points at a private or local network address, so NLeaks will not fetch it.', 'ENLEAKS_BLOCKED', error);
  }
  if (code === 'ENLEAKS_DNS') {
    return new NLeaksFetchError('That hostname could not be resolved. Check the spelling and try again.', 'ENLEAKS_DNS', error);
  }
  if (error?.name === 'TimeoutError' || error?.name === 'AbortError' || code === 'UND_ERR_CONNECT_TIMEOUT' || code === 'UND_ERR_HEADERS_TIMEOUT' || code === 'UND_ERR_BODY_TIMEOUT') {
    return new NLeaksFetchError('The site took too long to respond.', 'ENLEAKS_TIMEOUT', error);
  }
  if (error instanceof TypeError && /fetch failed/i.test(error.message)) {
    const detail = error?.cause?.code ? ` (${error.cause.code})` : '';
    return new NLeaksFetchError(`Could not reach that site${detail}.`, 'ENLEAKS_FETCH', error);
  }
  return new NLeaksFetchError(`Could not fetch that URL: ${error?.message ?? 'unknown network error'}`, 'ENLEAKS_FETCH', error);
}

/**
 * A small, guarded fetch: GET/HEAD/OPTIONS only, SSRF-protected, size-limited,
 * with manual redirect validation.
 */
export async function nleaksFetch(input, options = {}) {
  const {
    method = 'GET',
    headers = {},
    maxBytes = 2 * 1024 * 1024,
    timeoutMs = 9000,
    maxRedirects = 3,
    readBody = true,
    allowPrivate = process.env.NLEAKS_ALLOW_PRIVATE === 'true',
    userAgent = DEFAULT_USER_AGENT,
  } = options;

  const safeMethod = String(method).toUpperCase();
  if (!['GET', 'HEAD', 'OPTIONS'].includes(safeMethod)) {
    throw new NLeaksFetchError('NLeaks only makes read-only requests.', 'ENLEAKS_METHOD');
  }

  let current = validateUrl(input, allowPrivate);
  const redirectChain = [];

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const agent = new Agent({
      connect: {
        timeout: Math.min(timeoutMs, 6000),
        lookup: lookupWithGuard(allowPrivate),
      },
      headersTimeout: timeoutMs,
      bodyTimeout: timeoutMs,
    });

    let response;
    try {
      response = await undiciFetch(current, {
        method: safeMethod,
        headers: {
          'user-agent': userAgent,
          accept: '*/*',
          ...headers,
        },
        redirect: 'manual',
        dispatcher: agent,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      await agent.close().catch(() => {});
      throw translateFetchError(error);
    }

    const location = response.headers.get('location');
    if ([301, 302, 303, 307, 308].includes(response.status) && location && hop < maxRedirects) {
      await response.body?.cancel().catch(() => {});
      await agent.close().catch(() => {});
      let next;
      try {
        next = validateUrl(new URL(location, current), allowPrivate);
      } catch (error) {
        throw error instanceof NLeaksFetchError ? error : new NLeaksFetchError('That site redirected to an invalid URL.', 'ENLEAKS_BAD_URL');
      }
      redirectChain.push({ from: current.href, to: next.href, status: response.status });
      current = next;
      continue;
    }

    const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
    const result = {
      status: response.status,
      ok: response.ok,
      headers: response.headers,
      setCookies,
      finalUrl: current.href,
      redirected: redirectChain.length > 0,
      redirectChain,
      body: '',
      bytes: 0,
      truncated: false,
      contentType: response.headers.get('content-type') ?? '',
    };

    if (!readBody || safeMethod === 'HEAD' || !response.body) {
      await response.body?.cancel().catch(() => {});
      await agent.close().catch(() => {});
      return result;
    }

    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (total < maxBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        const remaining = maxBytes - total;
        if (value.byteLength > remaining) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
          result.truncated = true;
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    } catch (error) {
      await reader.cancel().catch(() => {});
      await agent.close().catch(() => {});
      throw translateFetchError(error);
    }
    await agent.close().catch(() => {});

    const buffer = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)), total);
    result.bytes = total;
    result.buffer = buffer;
    result.body = new TextDecoder('utf-8', { fatal: false }).decode(buffer);
    return result;
  }

  throw new NLeaksFetchError('That site redirected too many times.', 'ENLEAKS_REDIRECTS');
}

export function isPrivateHostnameAllowed() {
  return process.env.NLEAKS_ALLOW_PRIVATE === 'true';
}
