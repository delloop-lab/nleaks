import * as dnsPromises from 'node:dns/promises';
import { clampText, findingBase, hashValue } from './utils.js';

function shortHash(value) {
  return hashValue(value).slice(0, 12);
}

// ---------------------------------------------------------------------------
// Hostname -> email domain
// ---------------------------------------------------------------------------

const SECOND_LEVEL_SUFFIXES = new Set([
  'ac.uk', 'co.uk', 'gov.uk', 'ltd.uk', 'me.uk', 'mod.uk', 'net.uk', 'nhs.uk', 'org.uk', 'plc.uk', 'sch.uk',
  'asn.au', 'com.au', 'edu.au', 'gov.au', 'id.au', 'net.au', 'org.au',
  'com.br', 'edu.br', 'gov.br', 'net.br', 'org.br',
  'ac.jp', 'co.jp', 'go.jp', 'ne.jp', 'or.jp',
  'ac.nz', 'co.nz', 'geek.nz', 'govt.nz', 'net.nz', 'org.nz',
  'co.za', 'net.za', 'org.za', 'web.za',
  'co.in', 'firm.in', 'gen.in', 'ind.in', 'net.in', 'org.in',
  'co.kr', 'ne.kr', 'or.kr', 're.kr',
  'com.cn', 'edu.cn', 'gov.cn', 'net.cn', 'org.cn',
  'com.hk', 'edu.hk', 'gov.hk', 'org.hk',
  'com.sg', 'edu.sg', 'gov.sg', 'net.sg', 'org.sg',
  'com.tw', 'edu.tw', 'gov.tw', 'org.tw',
  'co.id', 'or.id', 'ac.id', 'web.id',
  'com.my', 'net.my', 'org.my', 'edu.my',
  'com.ph', 'net.ph', 'org.ph',
  'com.vn', 'net.vn', 'org.vn',
  'co.th', 'in.th', 'or.th', 'ac.th',
  'com.tr', 'net.tr', 'org.tr', 'edu.tr',
  'com.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'com.ar', 'net.ar', 'org.ar',
  'com.co', 'net.co', 'org.co',
  'com.pe', 'net.pe', 'org.pe',
  'com.uy', 'net.uy', 'org.uy',
  'co.il', 'org.il', 'ac.il',
  'com.eg', 'net.eg', 'org.eg',
  'com.ng', 'net.ng', 'org.ng',
  'com.pk', 'net.pk', 'org.pk',
  'co.ke', 'or.ke', 'ac.ke',
  'com.ua', 'net.ua', 'org.ua',
  'co.ve', 'com.ve',
  'co.cr', 'co.ec',
  'com.sa', 'com.qa', 'com.kw', 'com.bh', 'com.om',
]);

const SHARED_HOST_SUFFIXES = [
  'vercel.app', 'netlify.app', 'pages.dev', 'web.app', 'firebaseapp.com',
  'github.io', 'gitlab.io', 'herokuapp.com', 'onrender.com', 'fly.dev',
  'railway.app', 'supabase.co', 'appspot.com', 'azurewebsites.net', 'cloudfront.net',
  'workers.dev', 'glitch.me', 'surge.sh', 'netlify.com', 'webflow.io',
  'framer.website', 'framer.app', 'lovable.app', 'lovableproject.com', 'bolt.host',
  'replit.app', 'repl.co', 'vercel.sh', 'now.sh',
];

const RESERVED_TARGET_SUFFIXES = ['.local', '.internal', '.test', '.example', '.invalid', '.localhost', '.home.arpa'];

export function normalizeHostname(hostname) {
  let host = String(hostname ?? '').trim().toLowerCase();
  if (!host) return '';
  if (host.startsWith('[') && host.includes(']')) return host; // bracketed IPv6
  // Strip port when present.
  if (/^[^:]+:\d+$/.test(host)) host = host.replace(/:\d+$/, '');
  return host.replace(/\.+$/, '');
}

export function isIpLiteral(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) return false;
  if (host.startsWith('[') && host.endsWith(']')) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true;
  return host.includes(':');
}

/** Why we cannot run email DNS checks for this host, or null when we can. */
export function dnsSkipReason(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) return 'The site address could not be read, so email DNS checks were skipped.';
  if (isIpLiteral(host)) {
    return 'This site is addressed by an IP, not a domain, so there is no email domain to check SPF, DMARC, or MX records for.';
  }
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return 'Localhost is not a public domain, so email DNS checks were skipped.';
  }
  if (!host.includes('.')) {
    return `\`${host}\` is a single-label hostname with no public domain, so email DNS checks were skipped.`;
  }
  if (RESERVED_TARGET_SUFFIXES.some((suffix) => host.endsWith(suffix))) {
    return `\`${host}\` is an internal or reserved domain, so email DNS checks were skipped.`;
  }
  if (SHARED_HOST_SUFFIXES.some((suffix) => host === suffix || host.endsWith(`.${suffix}`))) {
    return `\`${host}\` is a shared hosting subdomain, so its email records belong to the host — not to you. Point a custom domain at it to check SPF, DMARC, and MX.`;
  }
  return null;
}

/**
 * Reduce a site hostname to the domain that email records actually live on:
 * `www.shop.example.co.uk` -> `example.co.uk`.
 */
export function emailDomainFor(hostname) {
  let host = normalizeHostname(hostname);
  if (!host || isIpLiteral(host) || dnsSkipReason(host)) return null;
  host = host.replace(/^www\./, '');
  const labels = host.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  const suffixLength = SECOND_LEVEL_SUFFIXES.has(lastTwo) ? 3 : 2;
  return labels.slice(-suffixLength).join('.');
}

// ---------------------------------------------------------------------------
// Pure record classifiers
// ---------------------------------------------------------------------------

function flattenTxt(records) {
  if (!Array.isArray(records)) return [];
  const flattened = [];
  for (const record of records) {
    if (Array.isArray(record)) {
      const joined = record.map((chunk) => String(chunk ?? '')).join('');
      if (joined.trim()) flattened.push(joined);
    } else if (typeof record === 'string' && record.trim()) {
      flattened.push(record);
    }
  }
  return flattened;
}

export function classifySpf(txtRecords) {
  const records = flattenTxt(txtRecords);
  const spfRecords = records.filter((record) => /^v=spf1(?:\s|$)/i.test(record.trim()));
  if (spfRecords.length === 0) return { status: 'missing', records: [] };
  if (spfRecords.length > 1) return { status: 'multiple', records: spfRecords, record: spfRecords[0] };
  const record = spfRecords[0].trim();
  const terms = record.split(/\s+/).slice(1);
  const allTerm = terms.find((term) => /^[+\-~?]?all$/i.test(term));
  if (!allTerm) return { status: 'weak', reason: 'no-all', record, records: spfRecords };
  const qualifier = allTerm.startsWith('+') || allTerm.toLowerCase() === 'all' ? '+' : allTerm[0];
  if (qualifier === '+') return { status: 'permissive', record, records: spfRecords };
  if (qualifier === '?') return { status: 'weak', reason: 'neutral-all', record, records: spfRecords };
  return { status: 'ok', record, records: spfRecords };
}

export function classifyDmarc(txtRecords) {
  const records = flattenTxt(txtRecords);
  const dmarcRecords = records.filter((record) => /^\s*v=DMARC1\s*(?:;|$)/i.test(record));
  if (dmarcRecords.length === 0) return { status: 'missing', records: [] };
  const record = dmarcRecords[0].trim();
  const tags = {};
  for (const part of record.split(';').slice(1)) {
    const [rawKey, ...rest] = part.split('=');
    const key = rawKey.trim().toLowerCase();
    if (!key) continue;
    tags[key] = rest.join('=').trim();
  }
  const policy = (tags.p ?? '').toLowerCase();
  if (policy === 'none') return { status: 'none', record, tags, records: dmarcRecords };
  if (policy === 'quarantine' || policy === 'reject') return { status: 'ok', record, tags, records: dmarcRecords };
  return { status: 'invalid', record, tags, records: dmarcRecords };
}

export function classifyMx(mxRecords) {
  if (!Array.isArray(mxRecords)) return { status: 'missing', records: [] };
  const parsed = mxRecords
    .map((entry) => {
      if (typeof entry === 'string') return { exchange: entry.trim(), priority: 0 };
      if (entry && typeof entry === 'object') {
        return { exchange: String(entry.exchange ?? '').trim(), priority: Number(entry.priority ?? 0) };
      }
      return { exchange: '', priority: 0 };
    })
    .filter((entry) => entry.exchange !== '');
  const real = parsed.filter((entry) => entry.exchange !== '.' && entry.exchange !== '""');
  if (real.length > 0) {
    return { status: 'ok', records: real.sort((a, b) => a.priority - b.priority) };
  }
  if (parsed.length > 0) return { status: 'null', records: [] };
  return { status: 'missing', records: [] };
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

function evidenceText(record) {
  return clampText(record, 200);
}

function spfFixCode(domain) {
  return `# At your DNS provider — exactly ONE SPF TXT record on the root domain\nType: TXT\nName: @    (${domain})\nValue: v=spf1 include:_spf.google.com include:amazonses.com -all\n\n# Replace the include: entries with the services that actually send your mail\n# (Google Workspace, Resend, Postmark, Stripe, your host's mail server, ...).\n# If this domain never sends mail, publish: v=spf1 -all`;
}

function dmarcFixCode(domain) {
  return `# At your DNS provider\nType: TXT\nName: _dmarc\nValue: v=DMARC1; p=none; rua=mailto:dmarc@${domain}\n\n# Watch the reports for a week or two, then tighten the policy:\nValue: v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}\n# ...and finally p=reject once legitimate mail passes.`;
}

function buildDnsFindings(domain, hostname, spf, dmarc, mx, lookups) {
  const findings = [];
  const where = hostname && hostname !== domain ? ` (the email domain behind \`${hostname}\`)` : '';
  const idBase = `${domain}:${shortHash(domain)}`;

  if (!lookups.spfError) {
    if (spf.status === 'missing') {
      findings.push(findingBase({
        id: `dns-spf-missing-${shortHash(idBase)}`,
        category: 'forms',
        severity: 'medium',
        title: `Your domain ${domain} has no SPF record`,
        what: `We looked up the TXT records for \`${domain}\`${where} and found no \`v=spf1\` record.`,
        why: 'Without SPF, mailbox providers cannot tell which servers are allowed to send mail as your domain. Anyone can spoof it, so password resets, receipts, and replies from you are more likely to be marked as spam or land in junk.',
        fix: 'Publish one SPF TXT record on the root domain listing only the services that send email for you, ending in `-all`. If the domain never sends mail, publish `v=spf1 -all`.',
        fixCode: spfFixCode(domain),
        fixLanguage: 'dns',
        evidence: { file: `TXT ${domain}`, snippet: `TXT ${domain} → no v=spf1 record found`, additionalLocations: [] },
        confidence: 'high',
      }));
    } else if (spf.status === 'multiple') {
      findings.push(findingBase({
        id: `dns-spf-multiple-${shortHash(idBase)}`,
        category: 'forms',
        severity: 'high',
        title: `Your domain ${domain} has ${spf.records.length} SPF records`,
        what: `\`${domain}\`${where} publishes ${spf.records.length} separate \`v=spf1\` TXT records. The SPF standard allows exactly one.`,
        why: 'When a domain has more than one SPF record, receivers treat it as a permanent error and stop checking SPF at all. Forged mail passes more easily and your real mail loses protection.',
        fix: 'Merge every mechanism into a single SPF record (well under 10 DNS lookups) and delete the extra `v=spf1` TXT records.',
        fixCode: `# Keep ONE TXT record on ${domain} that combines your senders, e.g.\nType: TXT\nName: @\nValue: v=spf1 include:_spf.google.com include:amazonses.com -all\n\n# Delete the other v=spf1 TXT records on the same name.`,
        fixLanguage: 'dns',
        evidence: { file: `TXT ${domain}`, snippet: `TXT ${domain} → ${spf.records.map(evidenceText).join(' | ')}`, additionalLocations: [] },
        confidence: 'high',
      }));
    } else if (spf.status === 'permissive') {
      findings.push(findingBase({
        id: `dns-spf-permissive-${shortHash(idBase)}`,
        category: 'forms',
        severity: 'high',
        title: `Your SPF record lets anyone send email as ${domain}`,
        what: `The SPF record for \`${domain}\`${where} ends in \`+all\`, which authorises every server on the internet to send mail as your domain.`,
        why: 'This is the same as having no SPF record at all, except it looks configured. Phishing mail that pretends to be from your domain passes SPF checks.',
        fix: 'Change `+all` to `-all` (hard fail) so only the servers listed in the record can send mail as your domain.',
        fixCode: `# Replace the +all at the end of your TXT record on ${domain}\nValue: v=spf1 include:_spf.google.com -all`,
        fixLanguage: 'dns',
        evidence: { file: `TXT ${domain}`, snippet: `TXT ${domain} → ${evidenceText(spf.record)}`, additionalLocations: [] },
        confidence: 'high',
      }));
    } else if (spf.status === 'weak') {
      findings.push(findingBase({
        id: `dns-spf-weak-${shortHash(idBase)}`,
        category: 'forms',
        severity: 'medium',
        title: `Your SPF record at ${domain} doesn't reject forged mail`,
        what: spf.reason === 'neutral-all'
          ? `The SPF record for \`${domain}\`${where} ends in \`?all\` (neutral), which tells receivers to keep going as if nothing was checked.`
          : `The SPF record for \`${domain}\`${where} has no \`all\` mechanism, so unlisted senders are not rejected.`,
        why: 'Forged mail that fails SPF still gets the benefit of the doubt. DMARC cannot quarantine or reject spoofed messages when a missing or neutral `all` keeps SPF neutral.',
        fix: 'Finish the SPF record with `-all` (or `~all` while you are still tuning) so receivers know what to do with unlisted senders.',
        fixCode: `# Edit the TXT record on ${domain}\nValue: v=spf1 include:_spf.google.com -all`,
        fixLanguage: 'dns',
        evidence: { file: `TXT ${domain}`, snippet: `TXT ${domain} → ${evidenceText(spf.record)}`, additionalLocations: [] },
        confidence: 'high',
      }));
    }
  }

  if (!lookups.dmarcError) {
    if (dmarc.status === 'missing') {
      findings.push(findingBase({
        id: `dns-dmarc-missing-${shortHash(idBase)}`,
        category: 'forms',
        severity: 'medium',
        title: `Your domain ${domain} has no DMARC record`,
        what: `We looked up TXT records at \`_dmarc.${domain}\`${where} and found no \`v=DMARC1\` record.`,
        why: 'DMARC tells mailbox providers what to do when mail claiming to be from your domain fails SPF and DKIM, and sends you reports. Without it, spoofed invoices and password-reset emails can land in inboxes and you have no visibility.',
        fix: 'Publish a DMARC TXT record at `_dmarc` on your domain. Start with `p=none` to collect reports, then move to `p=quarantine` and `p=reject`.',
        fixCode: dmarcFixCode(domain),
        fixLanguage: 'dns',
        evidence: { file: `TXT _dmarc.${domain}`, snippet: `TXT _dmarc.${domain} → no v=DMARC1 record found`, additionalLocations: [] },
        confidence: 'high',
      }));
    } else if (dmarc.status === 'none') {
      findings.push(findingBase({
        id: `dns-dmarc-none-${shortHash(idBase)}`,
        category: 'forms',
        severity: 'medium',
        title: `Your DMARC policy at ${domain} only watches — it doesn't stop spoofing`,
        what: `\`_dmarc.${domain}\`${where} publishes \`p=none\`, which asks mailbox providers to deliver mail even when it fails DMARC.`,
        why: 'A monitoring policy is a fine first step, but leaving it on `p=none` means forged mail from your domain is still delivered. The reports show the problem; they do not stop it.',
        fix: 'Once legitimate mail passes SPF and DKIM, raise the policy to `p=quarantine`, then `p=reject`.',
        fixCode: `# Update the TXT record at _dmarc.${domain}\nValue: v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}\n\n# After asking receivers to reject failures outright:\nValue: v=DMARC1; p=reject; rua=mailto:dmarc@${domain}`,
        fixLanguage: 'dns',
        evidence: { file: `TXT _dmarc.${domain}`, snippet: `TXT _dmarc.${domain} → ${evidenceText(dmarc.record)}`, additionalLocations: [] },
        confidence: 'high',
      }));
    } else if (dmarc.status === 'invalid') {
      findings.push(findingBase({
        id: `dns-dmarc-invalid-${shortHash(idBase)}`,
        category: 'forms',
        severity: 'medium',
        title: `Your DMARC record at ${domain} has no valid policy`,
        what: `\`_dmarc.${domain}\`${where} has a \`v=DMARC1\` record, but its policy tag is missing or is not \`none\`, \`quarantine\`, or \`reject\`. Mailbox providers will ignore it.`,
        why: 'An invalid DMARC record gives you none of the protection: receivers discard it and can still deliver spoofed mail as your domain.',
        fix: 'Fix the record so it starts with `v=DMARC1;` and includes a valid `p=` policy, for example `v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com`.',
        fixCode: `# Replace the TXT record at _dmarc.${domain}\nValue: v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}`,
        fixLanguage: 'dns',
        evidence: { file: `TXT _dmarc.${domain}`, snippet: `TXT _dmarc.${domain} → ${evidenceText(dmarc.record)}`, additionalLocations: [] },
        confidence: 'high',
      }));
    }
  }

  if (!lookups.mxError && mx.status === 'missing') {
    findings.push(findingBase({
      id: `dns-mx-missing-${shortHash(idBase)}`,
      category: 'forms',
      severity: 'medium',
      title: `Your domain ${domain} cannot receive email`,
      what: `We looked up MX records for \`${domain}\`${where} and found none.`,
      why: 'Mail servers have nowhere to deliver messages addressed to your domain. Contact-form notifications, password resets, support replies, and anything a customer sends back will bounce.',
      fix: 'Add the MX records your mailbox provider gives you (or the ones for your host’s mail service). If the domain truly should not receive mail, publish a null MX record (`0 .`) and make sure your app never asks people to reply to it.',
      fixCode: `# Receiving mail through your provider, e.g.\nType: MX   Name: @   Value: 10 mx1.yourmailprovider.com\nType: MX   Name: @   Value: 20 mx2.yourmailprovider.com\n\n# Intentionally no mail:\nType: MX   Name: @   Value: 0 .`,
      fixLanguage: 'dns',
      evidence: { file: `MX ${domain}`, snippet: `MX ${domain} → no MX records found`, additionalLocations: [] },
      confidence: 'high',
    }));
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const error = new Error('DNS lookup timed out');
      error.code = 'ETIMEOUT';
      reject(error);
    }, ms);
    if (typeof timer.unref === 'function') timer.unref();
  });
  return Promise.race([Promise.resolve(promise), timeout]).finally(() => clearTimeout(timer));
}

const EMPTY_CODES = new Set(['ENODATA', 'ENOTFOUND', 'NXDOMAIN', 'ENONAME']);

async function lookup(kind, promise, timeoutMs, onSettled = () => {}) {
  let result;
  try {
    const value = await withTimeout(promise, timeoutMs);
    result = { kind, records: value ?? [], error: null };
  } catch (error) {
    const code = error?.code ?? 'ERROR';
    result = EMPTY_CODES.has(code)
      ? { kind, records: [], error: null }
      : { kind, records: [], error: code };
  }
  onSettled(result);
  return result;
}

function describeSpf(result) {
  if (result.status === 'ok') return `SPF passes with a hard/soft fail (\`${evidenceText(result.record)}\`).`;
  if (result.status === 'missing') return 'SPF: no record found.';
  if (result.status === 'multiple') return `SPF: ${result.records.length} records found — should be one.`;
  if (result.status === 'permissive') return 'SPF: record ends in `+all`.';
  return `SPF: record does not reject unlisted senders (\`${evidenceText(result.record)}\`).`;
}

function describeDmarc(result) {
  if (result.status === 'ok') return `DMARC enforces a policy (\`${evidenceText(result.record)}\`).`;
  if (result.status === 'missing') return 'DMARC: no record found.';
  if (result.status === 'none') return 'DMARC: policy is `p=none` (monitor only).';
  return `DMARC: record has no valid policy (\`${evidenceText(result.record)}\`).`;
}

function mxEventLabel(result) {
  if (result.status === 'ok') return `${countLabel(result.records.length, 'mail server')}`;
  if (result.status === 'null') return 'null MX (no mail)';
  return 'no MX records';
}

function countLabel(count, singular, plural = `${singular}s`) {
  return `${count} ${count === 1 ? singular : plural}`;
}

function spfEventLabel(result) {
  if (result.status === 'ok') return 'SPF ok';
  if (result.status === 'missing') return 'no SPF record';
  if (result.status === 'multiple') return `${result.records.length} SPF records (should be 1)`;
  if (result.status === 'permissive') return 'SPF +all (anyone can send)';
  return 'SPF weak (does not reject unlisted senders)';
}

function dmarcEventLabel(result) {
  if (result.status === 'ok') return 'DMARC ok';
  if (result.status === 'missing') return 'no DMARC record';
  if (result.status === 'none') return 'DMARC p=none (monitor only)';
  return 'DMARC invalid';
}

function describeMx(result) {
  if (result.status === 'ok') {
    const hosts = result.records.slice(0, 3).map((entry) => entry.exchange).join(', ');
    return `MX: ${result.records.length} mail server${result.records.length === 1 ? '' : 's'} (${hosts}${result.records.length > 3 ? ', …' : ''}).`;
  }
  if (result.status === 'null') return 'MX: null MX (0 .) — the domain explicitly does not receive mail.';
  return 'MX: no mail servers found.';
}

/**
 * Check SPF, DMARC, and MX records for the email domain behind a site host.
 * Never throws: lookup failures become check notes instead of findings.
 *
 * @param {string} hostname
 * @param {{ resolveTxt?: Function, resolveMx?: Function }} [options] injectable for tests
 */
export async function runDnsChecks(hostname, options = {}) {
  const emit = typeof options.onEvent === 'function' ? options.onEvent : () => {};
  const host = normalizeHostname(hostname);
  const skip = dnsSkipReason(host);
  if (skip) {
    emit(`Email DNS checks skipped — ${skip}`);
    return {
      skipped: true,
      skipReason: skip,
      findings: [],
      checks: [`Email DNS checks skipped. ${skip}`],
      stats: { dnsChecked: false, dnsSkippedReason: skip },
      statuses: null,
    };
  }
  const domain = emailDomainFor(host);
  if (!domain) {
    const reason = 'No public email domain could be derived from this host, so email DNS checks were skipped.';
    emit(`Email DNS checks skipped — ${reason}`);
    return {
      skipped: true,
      skipReason: reason,
      findings: [],
      checks: [reason],
      stats: { dnsChecked: false, dnsSkippedReason: reason },
      statuses: null,
    };
  }

  const resolveTxt = typeof options.resolveTxt === 'function' ? options.resolveTxt : dnsPromises.resolveTxt;
  const resolveMx = typeof options.resolveMx === 'function' ? options.resolveMx : dnsPromises.resolveMx;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Math.min(Number(options.timeoutMs), 15000) : 4000;

  const emitLookup = (result) => {
    if (result.kind === 'spf') {
      emit(
        result.error
          ? `DNS TXT ${domain} → no answer (${result.error}) · SPF not checked`
          : `DNS TXT ${domain} → ${spfEventLabel(classifySpf(result.records))}`,
      );
    } else if (result.kind === 'dmarc') {
      emit(
        result.error
          ? `DNS TXT _dmarc.${domain} → no answer (${result.error}) · DMARC not checked`
          : `DNS TXT _dmarc.${domain} → ${dmarcEventLabel(classifyDmarc(result.records))}`,
      );
    } else {
      emit(
        result.error
          ? `DNS MX ${domain} → no answer (${result.error}) · mail delivery not checked`
          : `DNS MX ${domain} → ${mxEventLabel(classifyMx(result.records))}`,
      );
    }
  };

  const [rootTxt, dmarcTxt, mxResolved] = await Promise.all([
    lookup('spf', Promise.resolve().then(() => resolveTxt(domain)), timeoutMs, emitLookup),
    lookup('dmarc', Promise.resolve().then(() => resolveTxt(`_dmarc.${domain}`)), timeoutMs, emitLookup),
    lookup('mx', Promise.resolve().then(() => resolveMx(domain)), timeoutMs, emitLookup),
  ]);

  const lookups = { spfError: rootTxt.error, dmarcError: dmarcTxt.error, mxError: mxResolved.error };
  const spf = classifySpf(rootTxt.records);
  const dmarc = classifyDmarc(dmarcTxt.records);
  const mx = classifyMx(mxResolved.records);

  const findings = buildDnsFindings(domain, host, spf, dmarc, mx, lookups);

  const checks = [
    `Checked SPF, DMARC, and MX email DNS records for \`${domain}\`${host !== domain ? ` (the email domain behind \`${host}\`)` : ''}.`,
  ];
  if (lookups.spfError) checks.push(`TXT lookup for \`${domain}\` did not answer (${lookups.spfError}), so SPF could not be checked.`);
  else checks.push(describeSpf(spf));
  if (lookups.dmarcError) checks.push(`TXT lookup for \`_dmarc.${domain}\` did not answer (${lookups.dmarcError}), so DMARC could not be checked.`);
  else checks.push(describeDmarc(dmarc));
  if (lookups.mxError) checks.push(`MX lookup for \`${domain}\` did not answer (${lookups.mxError}), so mail delivery could not be checked.`);
  else checks.push(describeMx(mx));

  return {
    skipped: false,
    findings,
    checks,
    stats: {
      dnsChecked: true,
      dnsDomain: domain,
      dnsFindings: findings.length,
    },
    statuses: { spf: spf.status, dmarc: dmarc.status, mx: mx.status },
  };
}
