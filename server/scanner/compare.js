import { normalizeFinding } from './utils.js';

function fingerprintOf(finding) {
  return normalizeFinding(finding).fingerprint;
}

/**
 * Compare current findings against the previous completed scan for the same
 * target. Fingerprints are based on category + title + evidence file so moved
 * line numbers still match.
 */
export function compareWithPrevious(currentFindings, previousReport) {
  const current = Array.isArray(currentFindings) ? currentFindings : [];
  if (!previousReport || !Array.isArray(previousReport.findings)) {
    return {
      available: false,
      previousScanId: null,
      previousCreatedAt: null,
      newCount: 0,
      existingCount: 0,
      resolvedCount: 0,
      resolved: [],
      statusByFingerprint: new Map(),
    };
  }

  const previous = previousReport.findings;
  const previousByFingerprint = new Map();
  for (const finding of previous) {
    if (!finding) continue;
    const fp = fingerprintOf(finding);
    if (!previousByFingerprint.has(fp)) previousByFingerprint.set(fp, finding);
  }
  const currentFingerprints = new Set(current.map((finding) => fingerprintOf(finding)));

  const statusByFingerprint = new Map();
  let newCount = 0;
  let existingCount = 0;
  for (const finding of current) {
    const fp = fingerprintOf(finding);
    if (statusByFingerprint.has(fp)) continue;
    if (previousByFingerprint.has(fp)) {
      statusByFingerprint.set(fp, 'existing');
      existingCount += 1;
    } else {
      statusByFingerprint.set(fp, 'new');
      newCount += 1;
    }
  }

  const resolved = previous
    .filter((finding) => finding && !currentFingerprints.has(fingerprintOf(finding)))
    .map((finding) => ({
      fingerprint: fingerprintOf(finding),
      id: finding.id,
      category: finding.category,
      severity: finding.severity,
      title: finding.title,
    }));
  // Dedupe resolved list by fingerprint.
  const seenResolved = new Set();
  const uniqueResolved = resolved.filter((item) => {
    if (seenResolved.has(item.fingerprint)) return false;
    seenResolved.add(item.fingerprint);
    return true;
  });

  return {
    available: true,
    previousScanId: previousReport.id ?? null,
    previousCreatedAt: previousReport.createdAt ?? null,
    newCount,
    existingCount,
    resolvedCount: uniqueResolved.length,
    resolved: uniqueResolved.slice(0, 30),
    statusByFingerprint,
  };
}
