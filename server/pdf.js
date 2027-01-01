import PDFDocument from 'pdfkit';
import { buildCoverage } from './scanner/index.js';

// ---------------------------------------------------------------------------
// PDF handoff report
//
// A polished, plain-English document that can be handed to a developer or an
// AI coding assistant. The Markdown export stays available for plain text;
// this file is the designed, share-ready version.
// ---------------------------------------------------------------------------

const PAGE = { width: 595.28, height: 841.89 };
const MARGIN = 48;
const CONTENT_W = PAGE.width - MARGIN * 2;
const CONTENT_TOP = 76;
const PAGE_BOTTOM = PAGE.height - 62;
const CARD_PAD_X = 16;
const CARD_PAD_TOP = 14;
const CARD_PAD_BOTTOM = 13;
const CONTINUED_H = 22;
const INNER_W = CONTENT_W - CARD_PAD_X * 2;
const CODE_CHUNK_MAX_H = 500;

const COLORS = {
  ink: '#1a1814',
  inkSoft: '#2e2a23',
  ink2: '#4b4438',
  muted: '#6f6657',
  muted2: '#8b8272',
  page: '#fffdf9',
  paper: '#f4efe4',
  card: '#fcf9f2',
  cardAlt: '#f7f1e6',
  code: '#f6f1e7',
  line: '#e3dacb',
  lineStrong: '#cfc4b2',
  teal: '#12b5b0',
  tealBright: '#37d6cf',
  tealDeep: '#0a6f6c',
  tealSoft: '#e7f4f2',
  tealLine: '#b9dcd8',
  green: '#12805f',
  greenSoft: '#e8f2ed',
  dark: '#101411',
  dark2: '#171c18',
  darkLine: '#2b332d',
  cream: '#f4efe4',
  creamMuted: '#c7c1b5',
  creamFaint: '#979185',
};

const SEVERITY = {
  critical: { label: 'CRITICAL', color: '#b3261e', soft: '#f8e6e3', cover: '#ff8a80' },
  high: { label: 'HIGH', color: '#b7521a', soft: '#faeadf', cover: '#f2ad74' },
  medium: { label: 'MEDIUM', color: '#8a6a12', soft: '#f7f0dc', cover: '#e5c15c' },
  low: { label: 'LOW', color: '#4b6475', soft: '#eaf0f3', cover: '#9fb8c7' },
};

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];

const VERDICT = {
  ready: { color: '#12805f', soft: '#e8f2ed' },
  almost: { color: '#8a6a12', soft: '#f7f0dc' },
  partial: { color: '#8a6a12', soft: '#f7f0dc' },
  'not-ready': { color: '#b3261e', soft: '#f8e6e3' },
};

const CONFIDENCE_NOTE = {
  high: 'High confidence - this is a direct, observable problem.',
  medium: 'Medium confidence - static analysis found no guard here. Double-check before changing anything, and treat it as a real risk until you have.',
  low: 'Low confidence - worth a look, but confirm it by hand.',
};

function cleanText(value) {
  return String(value ?? '')
    .replace(/\r\n?/g, '\n')
    .replace(/\t/g, '  ')
    .replace(/\u00a0/g, ' ')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/\u2013/g, '-')
    .replace(/\u2014/g, ' - ')
    .replace(/\u2026/g, '...')
    .replace(/\u2022/g, '-')
    .replace(/\u2192/g, '->')
    .replace(/\u2190/g, '<-')
    .replace(/\u2713/g, 'OK')
    .replace(/[^\x09\x0A\x0D\x20-\x7E\xA1-\xFF]/g, '');
}

function plainText(value) {
  return cleanText(value)
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1');
}

function truncate(value, maxChars) {
  const text = cleanText(value);
  if (text.length <= maxChars) return text;
  const cut = text.slice(0, Math.max(1, maxChars - 1));
  const atWord = cut.lastIndexOf(' ');
  return `${(atWord > maxChars * 0.55 ? cut.slice(0, atWord) : cut).trimEnd()}...`;
}

function truncateWords(value, maxChars) {
  const text = plainText(value);
  if (text.length <= maxChars) return text;
  const cut = text.slice(0, maxChars);
  const atWord = cut.lastIndexOf(' ');
  const atSentence = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('! '), cut.lastIndexOf('? '));
  if (atSentence > maxChars * 0.5) return cut.slice(0, atSentence + 1).trim();
  return `${(atWord > maxChars * 0.55 ? cut.slice(0, atWord) : cut).trimEnd()}...`;
}

function formatDate(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

function formatDuration(ms) {
  if (!Number.isFinite(ms)) return '';
  if (ms < 1000) return `${Math.max(1, Math.round(ms))} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

function kindLabel(report) {
  if (report.kind === 'site') return 'Live site scan';
  if (report.source === 'github') return 'GitHub repository scan';
  if (report.source === 'zip') return 'Uploaded .zip repository scan';
  return 'Repository scan';
}

function scopeText(report) {
  if (report.kind === 'site') {
    const pages = report.meta?.pagesChecked ?? 1;
    return `${pages} page${pages === 1 ? '' : 's'} checked`;
  }
  const files = report.meta?.fileCount ?? 0;
  return `${files} file${files === 1 ? '' : 's'} read`;
}

function severityCountText(counts) {
  const parts = SEVERITY_ORDER
    .filter((severity) => (counts?.[severity] ?? 0) > 0)
    .map((severity) => `${counts[severity]} ${severity}`);
  return parts.join(', ');
}

function findingLocation(evidence) {
  if (!evidence) return '';
  const base = evidence.file
    ? (evidence.line ? `${evidence.file}:${evidence.line}` : evidence.file)
    : '';
  const extra = evidence.additionalLocations?.length
    ? ` (also at ${evidence.additionalLocations.map((loc) => (loc.line ? `${loc.file}:${loc.line}` : loc.file)).join(', ')})`
    : '';
  return `${base}${extra}`;
}

function allFindings(report) {
  if (Array.isArray(report.findings) && report.findings.length > 0) return report.findings;
  return (report.categories ?? []).flatMap((category) => category.findings ?? []);
}

function sortBySeverity(findings) {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => {
      const rank = (SEVERITY[a.finding.severity] ? SEVERITY_ORDER.indexOf(a.finding.severity) : 99)
        - (SEVERITY[b.finding.severity] ? SEVERITY_ORDER.indexOf(b.finding.severity) : 99);
      return rank || a.index - b.index;
    })
    .map(({ finding }) => finding);
}

function categoryName(report, id) {
  return (report.categories ?? []).find((category) => category.id === id)?.name ?? id;
}

function isHygieneCategory(id) {
  return id === 'database';
}

export function reportToPdf(report, options = {}) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margin: 0,
      autoFirstPage: false,
      bufferPages: true,
      info: {
        Title: `NLeaks pre-launch audit - ${truncate(report.target, 70)}`,
        Author: 'NLeaks',
        Subject: 'Plain-English pre-launch security and hygiene handoff',
        Creator: 'NLeaks',
      },
    });

    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('error', reject);
    doc.on('end', () => resolve(Buffer.concat(chunks)));

    try {
      renderReport(doc, report, options);
      doc.end();
    } catch (error) {
      reject(error);
    }
  });
}

function renderReport(doc, report, options) {
  const origin = options.origin ? String(options.origin).replace(/\/+$/, '') : '';
  const reportUrl = origin && report.id ? `${origin}/scan/${report.id}` : '';
  const verdict = report.verdict ?? {};
  const counts = report.counts ?? {};
  const categories = report.categories ?? [];
  const coverage = verdict.coverage ?? buildCoverage(categories);
  const verdictStyle = VERDICT[verdict.status] ?? VERDICT['not-ready'];
  const total = Number.isFinite(Number(counts.total))
    ? Number(counts.total)
    : allFindings(report).length;
  const findings = sortBySeverity(allFindings(report));

  // -----------------------------------------------------------------------
  // Low-level drawing helpers
  // -----------------------------------------------------------------------

  function measure(text, { font = 'Helvetica', size = 9.2, width = CONTENT_W, lineGap = 2.2, characterSpacing = 0 } = {}) {
    doc.font(font).fontSize(size);
    return doc.heightOfString(text || ' ', { width, lineGap, characterSpacing });
  }

  function drawText(text, x, y, { font = 'Helvetica', size = 9.2, color = COLORS.inkSoft, width = CONTENT_W, lineGap = 2.2, align = 'left', characterSpacing = 0, link = undefined } = {}) {
    doc.font(font).fontSize(size).fillColor(color);
    doc.text(text, x, y, {
      width,
      lineGap,
      align,
      characterSpacing,
      ...(link ? { link } : {}),
    });
  }

  function currentPageIndex() {
    const range = doc.bufferedPageRange();
    return range.start + range.count - 1;
  }

  function drawPageHeader() {
    doc.save();
    doc.roundedRect(MARGIN, 21, 19, 19, 5).fill(COLORS.tealDeep);
    doc.font('Helvetica-Bold').fontSize(11).fillColor('#ffffff');
    doc.text('N', MARGIN, 25.2, { width: 19, align: 'center', lineBreak: false });
    doc.font('Helvetica-Bold').fontSize(9.5).fillColor(COLORS.ink);
    doc.text('NLeaks', MARGIN + 26, 25, { lineBreak: false });
    doc.font('Helvetica').fontSize(6.8).fillColor(COLORS.muted);
    doc.text('PRE-LAUNCH AUDIT HANDOFF', MARGIN + 75, 26.5, { lineBreak: false, characterSpacing: 1.1 });
    const target = truncate(report.target, 42);
    doc.font('Helvetica').fontSize(6.8).fillColor(COLORS.muted);
    const targetWidth = doc.widthOfString(target);
    doc.text(target, PAGE.width - MARGIN - targetWidth, 26.5, { lineBreak: false });
    doc.moveTo(MARGIN, 49).lineTo(PAGE.width - MARGIN, 49).lineWidth(0.6).strokeColor(COLORS.line).stroke();
    doc.restore();
  }

  function addContentPage() {
    doc.addPage();
    doc.save();
    doc.rect(0, 0, PAGE.width, PAGE.height).fill(COLORS.page);
    doc.restore();
    drawPageHeader();
    doc.y = CONTENT_TOP;
  }

  function ensureSpace(height) {
    if (doc.y + height > PAGE_BOTTOM) addContentPage();
  }

  function drawEyebrow(text, y) {
    doc.save();
    doc.circle(MARGIN + 3.4, y + 4.1, 2.7).fill(COLORS.tealDeep);
    doc.font('Helvetica-Bold').fontSize(7.2).fillColor(COLORS.tealDeep);
    doc.text(text.toUpperCase(), MARGIN + 12, y, { lineBreak: false, characterSpacing: 1.25 });
    doc.restore();
  }

  function drawSectionTitle(text, y, size = 25) {
    doc.font('Times-Bold').fontSize(size).fillColor(COLORS.ink);
    const height = doc.heightOfString(text, { width: CONTENT_W, lineGap: 0 });
    doc.text(text, MARGIN, y, { width: CONTENT_W, lineGap: 0 });
    return { y: y + height, height };
  }

  function drawPill(text, x, y, { bg, fg = '#ffffff', font = 'Helvetica-Bold', size = 6.7, height = 15, padX = 7, radius = 4 } = {}) {
    const label = cleanText(text);
    doc.font(font).fontSize(size);
    const textWidth = doc.widthOfString(label);
    const width = textWidth + padX * 2;
    doc.save();
    doc.roundedRect(x, y, width, height, radius).fill(bg);
    doc.font(font).fontSize(size).fillColor(fg);
    doc.text(label, x + padX, y + (height - size) / 2 - 0.9, { lineBreak: false });
    doc.restore();
    return width;
  }

  function drawMetaRow(label, value, y, { link = undefined, valueColor = COLORS.ink } = {}) {
    doc.save();
    doc.font('Helvetica-Bold').fontSize(6.4).fillColor(COLORS.muted);
    doc.text(label.toUpperCase(), MARGIN, y + 2, { lineBreak: false, characterSpacing: 1.1 });
    drawText(truncate(value, 72), MARGIN + 78, y, {
      font: 'Helvetica',
      size: 9.4,
      color: valueColor,
      width: CONTENT_W - 78,
      lineGap: 0,
      link,
    });
    doc.restore();
  }

  // -----------------------------------------------------------------------
  // Cover page
  // -----------------------------------------------------------------------

  function drawCover() {
    doc.addPage();
    doc.save();
    doc.rect(0, 0, PAGE.width, PAGE.height).fill('#ffffff');
    doc.fillOpacity(0.06).circle(PAGE.width - 20, 72, 185).fill(COLORS.teal);
    doc.fillOpacity(0.04).circle(PAGE.width - 135, 285, 108).fill(COLORS.tealBright);
    doc.fillOpacity(0.04).circle(10, PAGE.height - 10, 135).fill(COLORS.teal);
    doc.restore();

    // Brand
    doc.save();
    doc.roundedRect(MARGIN, 42, 30, 30, 8).fill(COLORS.teal);
    doc.font('Helvetica-Bold').fontSize(18).fillColor(COLORS.dark);
    doc.text('N', MARGIN, 47.2, { width: 30, align: 'center', lineBreak: false });
    doc.font('Helvetica-Bold').fontSize(15).fillColor(COLORS.ink);
    doc.text('NLeaks', MARGIN + 40, 49.2, { lineBreak: false });
    doc.font('Helvetica').fontSize(7.1).fillColor(COLORS.muted);
    const topRight = 'SECURITY & HYGIENE AUDITOR';
    const topRightW = doc.widthOfString(topRight) + topRight.length * 1.2;
    doc.text(topRight, PAGE.width - MARGIN - topRightW, 52.5, { lineBreak: false, characterSpacing: 1.2 });
    doc.restore();

    // Eyebrow + sample badge
    doc.font('Helvetica-Bold').fontSize(7.8).fillColor(COLORS.tealDeep);
    doc.text('PLAIN-ENGLISH HANDOFF', MARGIN, 137, { lineBreak: false, characterSpacing: 1.8 });
    if (report.demo) {
      const badge = 'SAMPLE REPORT - FICTIONAL DATA';
      doc.font('Helvetica-Bold').fontSize(6.6);
      const badgeW = doc.widthOfString(badge) + 18;
      doc.roundedRect(PAGE.width - MARGIN - badgeW, 132, badgeW, 19, 9.5).fill('#f7f0dc').strokeColor('#d9c48a').lineWidth(0.6).stroke();
      doc.font('Helvetica-Bold').fontSize(6.6).fillColor('#8a6a12');
      doc.text(badge, PAGE.width - MARGIN - badgeW, 138.3, { width: badgeW, align: 'center', lineBreak: false, characterSpacing: 0.8 });
    }

    // Verdict stamp
    const stampText = cleanText(verdict.stamp || 'DONE');
    const stampW = drawPill(stampText, MARGIN, 160, {
      bg: verdictStyle.color,
      fg: '#ffffff',
      size: 10,
      height: 26,
      padX: 14,
      radius: 13,
    });
    doc.font('Helvetica-Bold').fontSize(6.7).fillColor(COLORS.muted);
    doc.text(
      total > 0 ? `${total} ISSUE${total === 1 ? '' : 'S'} FOUND` : 'NO ISSUES FOUND',
      MARGIN + stampW + 12,
      169,
      { lineBreak: false, characterSpacing: 1.1 },
    );

    // Headline
    const headline = plainText(verdict.headline || 'Pre-launch audit');
    const headlineSize = headline.length <= 26 ? 43 : headline.length <= 52 ? 36 : 31;
    const headlineWidth = CONTENT_W - 30;
    const headlineTop = 203;
    const headlineH = measure(headline, { font: 'Times-Bold', size: headlineSize, width: headlineWidth, lineGap: 0 });
    drawText(headline, MARGIN, headlineTop, {
      font: 'Times-Bold',
      size: headlineSize,
      color: COLORS.ink,
      width: headlineWidth,
      lineGap: 0,
    });

    // Subline
    const subline = plainText(verdict.subline || '');
    let cursorY = headlineTop + headlineH;
    if (subline) {
      cursorY += 12;
      const subH = measure(subline, { font: 'Helvetica', size: 10.9, width: 430, lineGap: 3 });
      drawText(subline, MARGIN, cursorY, {
        font: 'Helvetica',
        size: 10.9,
        color: COLORS.ink2,
        width: 430,
        lineGap: 3,
      });
      cursorY += subH;
    }

    // Teal rule
    cursorY += 22;
    doc.save();
    doc.moveTo(MARGIN, cursorY).lineTo(MARGIN + 46, cursorY).lineWidth(2.4).strokeColor(COLORS.teal).stroke();
    doc.restore();
    cursorY += 20;

    // Metadata
    const metaRows = [
      ['Target', report.target],
      ['Scan', `${kindLabel(report)} - ${scopeText(report)}`],
    ];
    if (report.createdAt) {
      const when = formatDate(report.createdAt);
      const took = Number.isFinite(report.durationMs) ? ` - took ${formatDuration(report.durationMs)}` : '';
      metaRows.push(['Date', `${when}${took}`]);
    }
    if (reportUrl) metaRows.push(['Report', reportUrl]);
    for (const [label, value] of metaRows) {
      drawMetaRow(label, value, cursorY, {
        link: label === 'Report' ? reportUrl : undefined,
        valueColor: label === 'Report' ? COLORS.tealDeep : COLORS.ink,
      });
      cursorY += 17;
    }

    // Counts + how-to-share note, anchored toward the bottom for balance.
    const noteH = 68;
    const blockH = 64 + 16 + noteH;
    let countsY = Math.max(cursorY + 24, PAGE.height - 94 - blockH);
    let noteY = countsY + 64 + 16;
    if (noteY + noteH > PAGE.height - 60) {
      countsY = cursorY + 20;
      noteY = countsY + 64 + 14;
    }
    const gap = 10;
    const cellW = (CONTENT_W - gap * 3) / 4;
    SEVERITY_ORDER.forEach((severity, index) => {
      const value = counts[severity] ?? 0;
      const style = SEVERITY[severity];
      const x = MARGIN + index * (cellW + gap);
      doc.save();
      doc.lineWidth(0.7);
      doc.roundedRect(x, countsY, cellW, 64, 8).fillAndStroke(value > 0 ? style.soft : COLORS.card, COLORS.line);
      doc.font('Helvetica-Bold').fontSize(23).fillColor(value > 0 ? style.color : COLORS.muted2);
      doc.text(String(value), x + 12, countsY + 9, { lineBreak: false });
      doc.font('Helvetica-Bold').fontSize(6.6).fillColor(COLORS.muted);
      doc.text(severity.toUpperCase(), x + 12, countsY + 43, { lineBreak: false, characterSpacing: 1.2 });
      doc.restore();
    });

    if (noteY + noteH <= PAGE.height - 42) {
      doc.save();
      doc.lineWidth(0.7);
      doc.roundedRect(MARGIN, noteY, CONTENT_W, noteH, 10).fillAndStroke(COLORS.tealSoft, COLORS.tealLine);
      doc.rect(MARGIN, noteY + 8, 3, noteH - 16).fill(COLORS.teal);
      doc.font('Helvetica-Bold').fontSize(6.9).fillColor(COLORS.tealDeep);
      doc.text('FOR A DEVELOPER OR AN AI CODER', MARGIN + 18, noteY + 13, { lineBreak: false, characterSpacing: 1.1 });
      doc.font('Helvetica').fontSize(8.5).fillColor(COLORS.ink2);
      doc.text(
        'Every issue explains what is wrong, why it matters, and how to fix it - with a suggested code change and a copy-paste prompt for an AI coding tool where available.',
        MARGIN + 18,
        noteY + 27,
        { width: CONTENT_W - 36, lineGap: 2.2 },
      );
      doc.restore();
    }

    // Cover footer
    doc.save();
    doc.moveTo(MARGIN, PAGE.height - 43).lineTo(PAGE.width - MARGIN, PAGE.height - 43).lineWidth(0.6).strokeColor(COLORS.line).stroke();
    doc.font('Helvetica').fontSize(6.7).fillColor(COLORS.muted);
    doc.text('© 2026 The Novita Group Pty Ltd - Generated by NLeaks.', MARGIN, PAGE.height - 32, { lineBreak: false });
    const right = 'Secrets are masked in this document.';
    const rw = doc.widthOfString(right);
    doc.text(right, PAGE.width - MARGIN - rw, PAGE.height - 32, { lineBreak: false });
    doc.restore();
  }

  // -----------------------------------------------------------------------
  // Overview page
  // -----------------------------------------------------------------------

  function drawVerdictBanner() {
    const head = plainText(verdict.headline || 'Pre-launch audit');
    const sub = plainText(verdict.subline || '');
    const pad = 18;
    const innerW = CONTENT_W - pad * 2;
    const headH = measure(head, { font: 'Times-Bold', size: 18, width: innerW, lineGap: 0 });
    const subH = sub ? measure(sub, { font: 'Helvetica', size: 9.2, width: innerW, lineGap: 2.4 }) : 0;
    const boxH = 16 + 15 + 10 + headH + (sub ? 5 + subH : 0) + 16;
    ensureSpace(boxH + 4);
    const top = doc.y;
    doc.save();
    doc.lineWidth(0.6);
    doc.roundedRect(MARGIN, top, CONTENT_W, boxH, 11).fillAndStroke(verdictStyle.soft, verdictStyle.soft);
    doc.roundedRect(MARGIN, top + 8, 4, boxH - 16, 2).fill(verdictStyle.color);
    doc.restore();
    const px = MARGIN + pad;
    const tag = `${verdict.stamp || 'DONE'} - ${total} ${total === 1 ? 'ISSUE' : 'ISSUES'}`;
    const pillW = drawPill(tag, px, top + 16, {
      bg: verdictStyle.color,
      fg: '#ffffff',
      size: 6.9,
      height: 15,
      padX: 8,
    });
    doc.font('Helvetica-Bold').fontSize(6.8).fillColor(COLORS.muted);
    doc.text('VERDICT', px + pillW + 11, top + 20, { lineBreak: false, characterSpacing: 1.1 });
    let ty = top + 16 + 15 + 11;
    drawText(head, px, ty, { font: 'Times-Bold', size: 18, color: COLORS.ink, width: innerW, lineGap: 0 });
    ty += headH;
    if (sub) {
      ty += 5;
      drawText(sub, px, ty, { font: 'Helvetica', size: 9.2, color: COLORS.ink2, width: innerW, lineGap: 2.4 });
      ty += subH;
    }
    doc.y = top + boxH + 24;
  }

  function drawPriorities() {
    const topFindings = findings.slice(0, 3);
    if (topFindings.length === 0) return;
    ensureSpace(64);
    let title = drawSectionTitle('Do this first', doc.y, 18);
    doc.y = title.y + 6;
    const intro = 'Start with the most serious issues. Each one is explained in full later in this PDF, with a suggested fix and an AI-ready prompt.';
    const introH = measure(intro, { font: 'Helvetica', size: 8.6, width: CONTENT_W, lineGap: 2.2 });
    drawText(intro, MARGIN, doc.y, { font: 'Helvetica', size: 8.6, color: COLORS.muted, width: CONTENT_W, lineGap: 2.2 });
    doc.y += introH + 12;

    const innerW = CONTENT_W - 58;
    for (const [index, finding] of topFindings.entries()) {
      const sev = SEVERITY[finding.severity] ?? SEVERITY.low;
      const cat = categoryName(report, finding.category);
      const titleText = plainText(finding.title);
      const whatText = truncateWords(finding.what || finding.why || '', 230);
      const titleH = measure(titleText, { font: 'Helvetica-Bold', size: 9.8, width: innerW, lineGap: 1 });
      const whatH = whatText ? measure(whatText, { font: 'Helvetica', size: 8.5, width: innerW, lineGap: 2 }) : 0;
      const boxH = 12 + 10 + 4 + titleH + (whatText ? 4 + whatH : 0) + 12;
      ensureSpace(boxH);
      const top = doc.y;
      doc.save();
      doc.lineWidth(0.6);
      doc.roundedRect(MARGIN, top, CONTENT_W, boxH, 10).fillAndStroke(COLORS.card, COLORS.line);
      doc.circle(MARGIN + 26, top + 23, 10).fill(sev.color);
      doc.font('Helvetica-Bold').fontSize(9.4).fillColor('#ffffff');
      doc.text(String(index + 1), MARGIN + 16, top + 18.2, { width: 20, align: 'center', lineBreak: false });
      doc.restore();

      const tx = MARGIN + 47;
      const meta = `${sev.label} - ${isHygieneCategory(finding.category) ? 'HYGIENE: ' : ''}${cat.toUpperCase()}`;
      drawText(meta, tx, top + 12, {
        font: 'Helvetica-Bold',
        size: 6.5,
        color: sev.color,
        width: innerW,
        lineGap: 0,
        characterSpacing: 0.8,
      });
      drawText(titleText, tx, top + 25, {
        font: 'Helvetica-Bold',
        size: 9.8,
        color: COLORS.ink,
        width: innerW,
        lineGap: 1,
      });
      if (whatText) {
        drawText(whatText, tx, top + 25 + titleH + 4, {
          font: 'Helvetica',
          size: 8.5,
          color: COLORS.ink2,
          width: innerW,
          lineGap: 2,
        });
      }
      doc.y = top + boxH + 8;
    }
    doc.y += 14;
  }

  function drawHowToUse() {
    const steps = [
      {
        title: 'Send this PDF to your developer.',
        body: 'Every issue includes the file and line, what is wrong in plain English, why it matters, and a suggested fix.',
      },
      {
        title: 'Or paste each fix prompt into your AI coder.',
        body: 'Open the issue, copy the "AI fix prompt" block, and give it to Cursor, Claude Code, OpenCode, or a similar tool. Treat it as a scoped starting point, not an automatic fix. A trained professional will usually do a better job on complex or security-sensitive issues. Review the diff and run your tests.',
      },
      {
        title: 'Re-run NLeaks after the fixes.',
        body: 'Run the same scan again and check that the issue is gone before you launch. A fresh scan is the proof.',
      },
    ];
    const bodyW = CONTENT_W - 44;
    const measured = steps.map((step) => {
      const titleH = measure(step.title, { font: 'Helvetica-Bold', size: 9.3, width: bodyW, lineGap: 0 });
      const bodyH = measure(step.body, { font: 'Helvetica', size: 8.5, width: bodyW, lineGap: 2 });
      return { ...step, titleH, bodyH, rowH: titleH + 3 + bodyH };
    });
    const boxH = 16 + measured.reduce((sum, step) => sum + step.rowH + 11, 0) - 11 + 16;
    ensureSpace(32 + boxH);
    let title = drawSectionTitle('How to use this handoff', doc.y, 18);
    doc.y = title.y + 10;
    const top = doc.y;
    doc.save();
    doc.lineWidth(0.6);
    doc.roundedRect(MARGIN, top, CONTENT_W, boxH, 11).fillAndStroke(COLORS.cardAlt, COLORS.line);
    doc.restore();
    let rowY = top + 16;
    measured.forEach((step, index) => {
      doc.save();
      doc.circle(MARGIN + 20, rowY + 7, 8).fill(index === 2 ? COLORS.tealDeep : COLORS.ink);
      doc.font('Helvetica-Bold').fontSize(7.6).fillColor('#ffffff');
      doc.text(String(index + 1), MARGIN + 12, rowY + 3.2, { width: 16, align: 'center', lineBreak: false });
      doc.restore();
      drawText(step.title, MARGIN + 38, rowY, {
        font: 'Helvetica-Bold',
        size: 9.3,
        color: COLORS.ink,
        width: bodyW,
        lineGap: 0,
      });
      drawText(step.body, MARGIN + 38, rowY + step.titleH + 3, {
        font: 'Helvetica',
        size: 8.5,
        color: COLORS.ink2,
        width: bodyW,
        lineGap: 2,
      });
      rowY += step.rowH + 11;
    });
    doc.y = top + boxH + 24;
  }

  function statusForCategory(category) {
    const count = category.findings?.length ?? 0;
    if (category.status === 'skipped') return { label: 'SKIPPED', color: COLORS.muted };
    if (category.status === 'pass') {
      return category.partial
        ? { label: 'PARTIAL', color: SEVERITY.medium.color }
        : { label: 'ALL CLEAR', color: COLORS.green };
    }
    if (category.status === 'warn') return { label: 'REVIEW', color: SEVERITY.medium.color };
    return {
      label: `${count} ${count === 1 ? 'ISSUE' : 'ISSUES'}`,
      color: (category.counts?.critical ?? 0) + (category.counts?.high ?? 0) > 0
        ? SEVERITY.critical.color
        : SEVERITY.medium.color,
    };
  }

  function drawCoverageGrid() {
    const intro = 'Five security checks plus one database-hygiene check for missing indexes. A score of "all clear" only covers the checks that actually ran.';
    const introH = measure(intro, { font: 'Helvetica', size: 8.6, width: CONTENT_W, lineGap: 2.2 });
    const cols = 2;
    const gap = 10;
    const cellW = (CONTENT_W - gap) / cols;
    const cellH = 56;
    const rows = Math.ceil(categories.length / cols);
    const gridH = rows * cellH + Math.max(0, rows - 1) * gap;

    let coverageNote = '';
    if (!coverage.complete) {
      const parts = [];
      if (coverage.skipped.length > 0) parts.push(`Skipped: ${coverage.skipped.join(', ')}.`);
      if (coverage.partial.length > 0) parts.push(`Partly checked: ${coverage.partial.join(', ')}.`);
      coverageNote = `Partial coverage - ${coverage.ran}/${coverage.total} categories fully checked. ${parts.join(' ')} A clean result only covers the checks that ran.`;
    }
    const coverageNoteH = coverageNote
      ? measure(coverageNote, { font: 'Helvetica', size: 8.4, width: CONTENT_W - 30, lineGap: 2.1 }) + 20
      : 0;

    let comparisonText = '';
    if (report.comparison?.available) {
      const comparison = report.comparison;
      comparisonText = `Compared with the previous scan: ${comparison.newCount} new, ${comparison.existingCount} still open, ${comparison.resolvedCount} resolved.`;
      if (comparison.previousCreatedAt) comparisonText += ` Previous scan: ${formatDate(comparison.previousCreatedAt)}.`;
      if (comparison.archiveRenamed) {
        comparisonText += ` Archive name changed from ${comparison.archiveRenamed.from} to ${comparison.archiveRenamed.to}; matched by project fingerprint.`;
      }
    }
    const comparisonH = comparisonText
      ? measure(comparisonText, { font: 'Helvetica', size: 8.4, width: CONTENT_W, lineGap: 2.1 })
      : 0;

    // Keep the heading, grid, and any coverage/comparison notes together so a
    // lone caveat box never spills onto its own page.
    const needed = 52 + introH + 12 + gridH + 14
      + (coverageNoteH ? coverageNoteH + 14 : 0)
      + (comparisonH ? comparisonH + 12 : 0)
      + 8;
    ensureSpace(needed);

    let title = drawSectionTitle('What was checked', doc.y, 18);
    doc.y = title.y + 6;
    drawText(intro, MARGIN, doc.y, { font: 'Helvetica', size: 8.6, color: COLORS.muted, width: CONTENT_W, lineGap: 2.2 });
    doc.y += introH + 12;

    const gridTop = doc.y;
    categories.forEach((category, index) => {
      const col = index % cols;
      const row = Math.floor(index / cols);
      const x = MARGIN + col * (cellW + gap);
      const y = gridTop + row * (cellH + gap);
      const status = statusForCategory(category);
      doc.save();
      doc.lineWidth(0.6);
      doc.roundedRect(x, y, cellW, cellH, 8).fillAndStroke(COLORS.card, COLORS.line);
      doc.rect(x, y + 8, 3, cellH - 16).fill(status.color);
      doc.font('Helvetica-Bold').fontSize(6.6).fillColor(COLORS.tealDeep);
      doc.text(cleanText(category.number || ''), x + 14, y + 11, { lineBreak: false, characterSpacing: 0.8 });
      if (isHygieneCategory(category.id)) {
        const tag = 'HYGIENE';
        doc.font('Helvetica-Bold').fontSize(5.8).fillColor('#3f4b9a');
        const tagW = doc.widthOfString(tag) + tag.length * 0.6;
        doc.text(tag, x + cellW - 10 - tagW, y + 11, { lineBreak: false, characterSpacing: 0.6 });
      }
      doc.font('Helvetica-Bold').fontSize(9.2).fillColor(COLORS.ink);
      doc.text(cleanText(category.name), x + 14, y + 23, { width: cellW - 26, lineGap: 0 });
      doc.font('Helvetica-Bold').fontSize(6.4).fillColor(status.color);
      doc.text(status.label, x + 14, y + 41, { lineBreak: false, characterSpacing: 0.8 });
      doc.restore();
    });
    doc.y = gridTop + gridH + 14;

    if (coverageNote) {
      const top = doc.y;
      doc.save();
      doc.roundedRect(MARGIN, top, CONTENT_W, coverageNoteH, 8).fillAndStroke(SEVERITY.medium.soft, SEVERITY.medium.soft);
      doc.roundedRect(MARGIN, top + 7, 3, coverageNoteH - 14, 1.5).fill(SEVERITY.medium.color);
      doc.restore();
      drawText(coverageNote, MARGIN + 16, top + 10, {
        font: 'Helvetica',
        size: 8.4,
        color: COLORS.ink2,
        width: CONTENT_W - 30,
        lineGap: 2.1,
      });
      doc.y = top + coverageNoteH + 14;
    }

    if (comparisonText) {
      drawText(comparisonText, MARGIN, doc.y, {
        font: 'Helvetica',
        size: 8.4,
        color: COLORS.muted,
        width: CONTENT_W,
        lineGap: 2.1,
      });
      doc.y += comparisonH + 12;
    }
  }

  function drawOverview() {
    addContentPage();
    drawEyebrow('THE SHORT VERSION', CONTENT_TOP);
    let title = drawSectionTitle('What this report means', CONTENT_TOP + 15, 26);
    doc.y = title.y + 8;
    const intro = total > 0
      ? 'This is a plain-English handoff for whoever is helping you ship - a developer, a technical friend, or an AI coding assistant. It lists what is wrong, why it matters, and how to fix it.'
      : 'This is a plain-English handoff for whoever is helping you ship. NLeaks did not find anything to fix in the checks that ran.';
    const introH = measure(intro, { font: 'Helvetica', size: 9.2, width: CONTENT_W, lineGap: 2.4 });
    drawText(intro, MARGIN, doc.y, { font: 'Helvetica', size: 9.2, color: COLORS.ink2, width: CONTENT_W, lineGap: 2.4 });
    doc.y += introH + 18;
    drawVerdictBanner();
    drawPriorities();
    drawHowToUse();
    drawCoverageGrid();
    doc.y += 8;
  }

  // -----------------------------------------------------------------------
  // Finding blocks
  // -----------------------------------------------------------------------

  function textBlock(label, text, { labelColor = COLORS.muted, bodyFont = 'Helvetica', bodySize = 9.05, bodyColor = COLORS.inkSoft, lineGap = 2.3, gapBefore = 9 } = {}) {
    const value = plainText(text);
    if (!value) return null;
    const labelText = label.toUpperCase();
    const labelH = 10;
    const bodyH = measure(value, { font: bodyFont, size: bodySize, width: INNER_W, lineGap });
    const height = labelH + 3 + bodyH;
    return {
      gapBefore,
      height,
      draw(x, y, width) {
        doc.save();
        doc.font('Helvetica-Bold').fontSize(6.8).fillColor(labelColor);
        doc.text(labelText, x, y, { lineBreak: false, characterSpacing: 0.9 });
        doc.restore();
        drawText(value, x, y + labelH + 3, {
          font: bodyFont,
          size: bodySize,
          color: bodyColor,
          width,
          lineGap,
        });
      },
    };
  }

  function headerBlock(finding, category) {
    const sev = SEVERITY[finding.severity] ?? SEVERITY.low;
    const categoryId = category.id || finding.category;
    const title = plainText(finding.title);
    const titleH = measure(title, { font: 'Times-Bold', size: 18.5, width: INNER_W, lineGap: 1 });
    const height = 15 + 9 + titleH;
    return {
      gapBefore: 0,
      height,
      draw(x, y, width) {
        let cursorX = x;
        const chipW = drawPill(sev.label, cursorX, y, {
          bg: sev.color,
          fg: '#ffffff',
          size: 6.5,
          height: 15,
          padX: 7,
        });
        cursorX += chipW + 8;
        const categoryNameText = cleanText(category.name || finding.category || '');
        const cat = `${isHygieneCategory(categoryId) ? 'HYGIENE: ' : ''}${categoryNameText}`.toUpperCase();
        doc.font('Helvetica-Bold').fontSize(6.6);
        const catW = doc.widthOfString(cat) + cat.length * 0.8;
        doc.fillColor(COLORS.muted).text(cat, cursorX, y + 4.2, { lineBreak: false, characterSpacing: 0.8 });
        cursorX += catW + 8;
        if (finding.comparison === 'new') {
          drawPill('NEW', cursorX, y, { bg: SEVERITY.critical.soft, fg: SEVERITY.critical.color, size: 6.2, height: 15, padX: 6 });
        }
        drawText(title, x, y + 24, {
          font: 'Times-Bold',
          size: 18.5,
          color: COLORS.ink,
          width,
          lineGap: 1,
        });
      },
    };
  }

  function playbookBlock(finding) {
    const steps = Array.isArray(finding.playbook)
      ? finding.playbook.filter(Boolean).slice(0, 3).map((step) => plainText(step))
      : [];
    if (steps.length < 3) return null;
    const labelH = 10;
    const textW = INNER_W - 22;
    const stepHs = steps.map((step) => Math.max(14, measure(step, { font: 'Helvetica', size: 9.0, width: textW, lineGap: 2.2 })));
    const height = labelH + 3 + stepHs.reduce((sum, h) => sum + h, 0) + 5 * (steps.length - 1);
    return {
      gapBefore: 10,
      height,
      draw(x, y, width) {
        const textX = x + 22;
        const usableW = width - 22;
        doc.save();
        doc.font('Helvetica-Bold').fontSize(6.8).fillColor(COLORS.muted);
        doc.text('FIX IT IN 3 STEPS', x, y, { lineBreak: false, characterSpacing: 0.9 });
        doc.restore();
        let sy = y + labelH + 3;
        steps.forEach((step, index) => {
          doc.save();
          doc.circle(x + 7.5, sy + 6.6, 6.8).fill(COLORS.tealSoft);
          doc.font('Helvetica-Bold').fontSize(7.1).fillColor(COLORS.tealDeep);
          doc.text(String(index + 1), x + 0.7, sy + 3.1, { width: 13.6, align: 'center', lineBreak: false });
          doc.restore();
          drawText(step, textX, sy, {
            font: 'Helvetica',
            size: 9.0,
            color: COLORS.inkSoft,
            width: usableW,
            lineGap: 2.2,
          });
          sy += stepHs[index] + 5;
        });
      },
    };
  }

  function codeBlocks({ label, sublabel = '', code, gapBefore = 9 }) {
    const raw = cleanText(code).replace(/^\n+|\n+$/g, '');
    if (!raw.trim()) return [];
    const lines = raw.split('\n');
    const codeTextW = INNER_W - 20;
    const chunks = [];
    let current = [];
    const heightOfLines = (candidate) => {
      doc.font('Courier').fontSize(7.4);
      return doc.heightOfString(candidate.join('\n'), { width: codeTextW, lineGap: 1.5 });
    };
    for (const line of lines) {
      const candidate = [...current, line];
      if (current.length > 0 && heightOfLines(candidate) + 18 > CODE_CHUNK_MAX_H) {
        chunks.push(current);
        current = [line];
      } else {
        current = candidate;
      }
    }
    if (current.length > 0) chunks.push(current);

    return chunks.map((chunkLines, chunkIndex) => {
      const chunk = chunkLines.join('\n');
      const chunkLabel = chunkIndex === 0 ? label : `${label} (CONTINUED)`;
      const labelH = measure(chunkLabel.toUpperCase(), {
        font: 'Helvetica-Bold',
        size: 6.8,
        width: INNER_W,
        lineGap: 0,
        characterSpacing: 0.9,
      });
      const hasSub = Boolean(sublabel) && chunkIndex === 0;
      const subH = hasSub
        ? measure(sublabel, { font: 'Courier', size: 7.0, width: INNER_W, lineGap: 0 })
        : 0;
      const codeH = measure(chunk, { font: 'Courier', size: 7.4, width: codeTextW, lineGap: 1.5 });
      const panelH = codeH + 18;
      const height = labelH + (hasSub ? 3 + subH : 0) + 5 + panelH;
      return {
        gapBefore: chunkIndex === 0 ? gapBefore : 8,
        height,
        draw(x, y, width) {
          drawText(chunkLabel.toUpperCase(), x, y, {
            font: 'Helvetica-Bold',
            size: 6.8,
            color: COLORS.muted,
            width,
            lineGap: 0,
            characterSpacing: 0.9,
          });
          let cy = y + labelH;
          if (hasSub) {
            drawText(sublabel, x, cy + 3, {
              font: 'Courier',
              size: 7.0,
              color: COLORS.tealDeep,
              width,
              lineGap: 0,
            });
            cy += 3 + subH;
          }
          cy += 5;
          doc.save();
          doc.lineWidth(0.6);
          doc.roundedRect(x, cy, width, panelH, 5).fillAndStroke(COLORS.code, '#e2d9c8');
          doc.roundedRect(x, cy, 3, panelH, 1.5).fill(COLORS.teal);
          doc.restore();
          drawText(chunk, x + 10, cy + 8, {
            font: 'Courier',
            size: 7.4,
            color: '#2a2824',
            width: width - 20,
            lineGap: 1.5,
          });
        },
      };
    });
  }

  function confidenceBlock(finding) {
    const note = CONFIDENCE_NOTE[finding.confidence];
    if (!note) return null;
    const text = cleanText(note);
    const label = `CONFIDENCE: ${String(finding.confidence).toUpperCase()}`;
    const labelH = 10;
    const bodyH = measure(text, { font: 'Helvetica-Oblique', size: 8.0, width: INNER_W, lineGap: 2 });
    return {
      gapBefore: 8,
      height: labelH + 3 + bodyH,
      draw(x, y, width) {
        doc.save();
        doc.font('Helvetica-Bold').fontSize(6.6).fillColor(COLORS.muted);
        doc.text(label, x, y, { lineBreak: false, characterSpacing: 0.9 });
        doc.restore();
        drawText(text, x, y + labelH + 3, {
          font: 'Helvetica-Oblique',
          size: 8.0,
          color: COLORS.muted,
          width,
          lineGap: 2,
        });
      },
    };
  }

  function buildFindingBlocks(finding, category) {
    const blocks = [headerBlock(finding, category)];
    const sev = SEVERITY[finding.severity] ?? SEVERITY.low;
    if (finding.severityNote) {
      const note = textBlock('Severity note', finding.severityNote, { labelColor: sev.color, gapBefore: 9 });
      if (note) blocks.push(note);
    }
    const found = textBlock('What we found', finding.what, { gapBefore: 10 });
    if (found) blocks.push(found);
    const why = textBlock('Why it matters', finding.why);
    if (why) blocks.push(why);
    const blast = textBlock('What could happen', finding.blastRadius, { bodyColor: COLORS.ink2 });
    if (blast) blocks.push(blast);
    const fix = textBlock('How to fix it', finding.fix, { bodyColor: COLORS.ink });
    if (fix) blocks.push(fix);
    const playbook = playbookBlock(finding);
    if (playbook) blocks.push(playbook);
    if (finding.fixCode) {
      blocks.push(...codeBlocks({ label: 'Suggested code fix', code: finding.fixCode, gapBefore: 10 }));
    }
    if (finding.fixPrompt) {
      blocks.push(...codeBlocks({
        label: 'AI fix prompt, scoped starting point',
        sublabel: 'Paste into Cursor, Claude Code, OpenCode, or another AI coding tool. Starting point only: a trained professional will usually do a better job on complex or security-sensitive issues. Review the diff and run your tests.',
        code: finding.fixPrompt,
        gapBefore: 10,
      }));
    }
    if (finding.evidence?.snippet) {
      blocks.push(...codeBlocks({
        label: 'Evidence - secrets masked',
        sublabel: findingLocation(finding.evidence),
        code: finding.evidence.snippet,
        gapBefore: 10,
      }));
    }
    const confidence = confidenceBlock(finding);
    if (confidence) blocks.push(confidence);
    return blocks;
  }

  function drawFindingCard(blocks, finding) {
    const sev = SEVERITY[finding.severity] ?? SEVERITY.low;
    const firstBody = blocks[1];
    const bodyPreview = firstBody
      ? firstBody.gapBefore + Math.min(firstBody.height, 84)
      : 0;
    const minNeeded = CARD_PAD_TOP + blocks[0].height + bodyPreview + CARD_PAD_BOTTOM;
    if (doc.y + minNeeded > PAGE_BOTTOM) addContentPage();

    const segments = [];
    let page = currentPageIndex();
    let segTop = doc.y;
    let cursor = segTop + CARD_PAD_TOP;
    let entries = [];
    let first = true;
    let continued = false;

    const closeSegment = (bottom) => {
      segments.push({ page, top: segTop, bottom, continued, entries });
    };

    for (const block of blocks) {
      let gap = first ? 0 : (block.gapBefore ?? 9);
      if (cursor + gap + block.height + CARD_PAD_BOTTOM > PAGE_BOTTOM) {
        closeSegment(cursor + CARD_PAD_BOTTOM);
        addContentPage();
        page = currentPageIndex();
        segTop = doc.y;
        cursor = segTop + CONTINUED_H;
        entries = [];
        continued = true;
        first = false;
        gap = 0;
      }
      entries.push({ block, y: cursor + gap });
      cursor += gap + block.height;
      first = false;
    }
    closeSegment(cursor + CARD_PAD_BOTTOM);

    const continuedTitle = truncate(plainText(finding.title).toUpperCase(), 58);
    for (const segment of segments) {
      doc.switchToPage(segment.page);
      const height = segment.bottom - segment.top;
      doc.save();
      doc.lineWidth(0.65);
      doc.roundedRect(MARGIN, segment.top, CONTENT_W, height, 10).fillAndStroke(COLORS.card, COLORS.line);
      doc.roundedRect(MARGIN, segment.top, 4, height, 2).fill(sev.color);
      doc.restore();
      if (segment.continued) {
        doc.save();
        doc.font('Helvetica-Bold').fontSize(6.6).fillColor(COLORS.muted);
        doc.text(`CONTINUED - ${continuedTitle}`, MARGIN + CARD_PAD_X, segment.top + 10, {
          lineBreak: false,
          characterSpacing: 0.8,
        });
        doc.restore();
      }
      for (const entry of segment.entries) {
        entry.block.draw(MARGIN + CARD_PAD_X, entry.y, INNER_W);
      }
    }

    const last = segments[segments.length - 1];
    doc.switchToPage(last.page);
    doc.y = last.bottom + 16;
  }

  function drawCategoryHeader(category) {
    const name = plainText(category.name);
    const hygiene = isHygieneCategory(category.id);
    const baseSummary = plainText(category.summary || '');
    const summary = hygiene
      ? [baseSummary, 'Hygiene check, not a leak or security issue.'].filter(Boolean).join(' ')
      : baseSummary;
    const nameW = CONTENT_W - 120;
    const nameH = measure(name, { font: 'Times-Bold', size: 19, width: nameW, lineGap: 0 });
    const sumH = summary ? measure(summary, { font: 'Helvetica', size: 8.6, width: CONTENT_W, lineGap: 2 }) : 0;
    const height = Math.max(22, nameH) + (summary ? 6 + sumH : 0) + 10;
    ensureSpace(height + 100);
    const top = doc.y;
    doc.save();
    doc.font('Helvetica-Bold').fontSize(8.4).fillColor(COLORS.tealDeep);
    doc.text(cleanText(category.number || ''), MARGIN, top + 5.5, { lineBreak: false, characterSpacing: 0.5 });
    doc.restore();
    drawText(name, MARGIN + 30, top, {
      font: 'Times-Bold',
      size: 19,
      color: COLORS.ink,
      width: nameW,
      lineGap: 0,
    });
    const count = category.findings?.length ?? 0;
    const status = `${hygiene ? 'HYGIENE: ' : ''}${count} ${count === 1 ? 'ISSUE' : 'ISSUES'}`;
    doc.save();
    doc.font('Helvetica-Bold').fontSize(6.6);
    const statusW = doc.widthOfString(status) + status.length * 0.8;
    doc.fillColor(COLORS.muted);
    doc.text(status, PAGE.width - MARGIN - statusW, top + 6, { lineBreak: false, characterSpacing: 0.8 });
    doc.restore();
    let yy = top + Math.max(22, nameH);
    if (summary) {
      yy += 6;
      drawText(summary, MARGIN, yy, {
        font: 'Helvetica',
        size: 8.6,
        color: COLORS.muted,
        width: CONTENT_W,
        lineGap: 2,
      });
      yy += sumH;
    }
    yy += 9;
    doc.save();
    doc.moveTo(MARGIN, yy).lineTo(PAGE.width - MARGIN, yy).lineWidth(0.6).strokeColor(COLORS.line).stroke();
    doc.restore();
    doc.y = yy + 12;
  }

  function drawNoFindingsPanel() {
    const message = coverage.complete
      ? 'Nothing to fix from this scan. Every automated check in this report passed.'
      : 'Nothing to fix in the categories that ran. Some checks did not run - see the coverage notes below before treating this as a full clear.';
    const boxH = 82;
    ensureSpace(boxH + 10);
    const top = doc.y;
    doc.save();
    doc.lineWidth(0.6);
    doc.roundedRect(MARGIN, top, CONTENT_W, boxH, 10).fillAndStroke(COLORS.greenSoft, '#c4ded3');
    doc.circle(MARGIN + 30, top + 30, 12).fill(COLORS.green);
    doc.font('Helvetica-Bold').fontSize(13).fillColor('#ffffff');
    doc.text('OK', MARGIN + 18, top + 25.2, { width: 24, align: 'center', lineBreak: false });
    doc.restore();
    drawText('No issues to fix', MARGIN + 54, top + 18, {
      font: 'Times-Bold',
      size: 17,
      color: COLORS.ink,
      width: CONTENT_W - 70,
      lineGap: 0,
    });
    drawText(message, MARGIN + 54, top + 41, {
      font: 'Helvetica',
      size: 8.8,
      color: COLORS.ink2,
      width: CONTENT_W - 72,
      lineGap: 2.2,
    });
    doc.y = top + boxH + 18;
  }

  function drawFindingsSection() {
    addContentPage();
    drawEyebrow('ALL ISSUES & FIXES', CONTENT_TOP);
    const heading = total > 0 ? 'What to fix, issue by issue' : 'Nothing to fix from this scan';
    let title = drawSectionTitle(heading, CONTENT_TOP + 15, 26);
    doc.y = title.y + 8;
    const intro = total > 0
      ? 'Each issue below is written in plain English first, followed by the technical detail, a suggested code fix, and a scoped AI fix prompt where available. A prompt is a starting point, not an automatic fix. A trained professional will usually do a better job on complex or security-sensitive issues, so review the diff and run your tests.'
      : 'The findings section is empty because this scan did not find any issues in the checks that ran.';
    const introH = measure(intro, { font: 'Helvetica', size: 9.2, width: CONTENT_W, lineGap: 2.4 });
    drawText(intro, MARGIN, doc.y, { font: 'Helvetica', size: 9.2, color: COLORS.ink2, width: CONTENT_W, lineGap: 2.4 });
    doc.y += introH + 22;

    if (total === 0) {
      drawNoFindingsPanel();
      return;
    }

    for (const category of categories) {
      const categoryFindings = category.findings ?? [];
      if (categoryFindings.length === 0) continue;
      drawCategoryHeader(category);
      for (const finding of sortBySeverity(categoryFindings)) {
        const blocks = buildFindingBlocks(finding, category);
        drawFindingCard(blocks, finding);
      }
      doc.y += 4;
    }
  }

  // -----------------------------------------------------------------------
  // Limits & safety
  // -----------------------------------------------------------------------

  function drawLimitsAndNextSteps() {
    const limits = [
      'NLeaks only makes read-only requests: GET, HEAD, and OPTIONS. It never submits forms, logs in, or changes your data. It is not a penetration test and does not try to exploit findings.',
      'Missing indexes is a database-hygiene check, not a leak or security issue.',
      'A live-URL scan only sees what is public: headers, API docs, debug paths, backups, and health endpoints. A repository scan covers access rules, secrets, risky code, dependencies, database indexes, and webhook/form handlers, and skips the live public-exposure checks.',
      'A clean result is not a guarantee. It means the specific checks listed in this report did not find anything.',
      'Static code checks are heuristics. A finding means "we did not see this guarded", confirm it in your code before acting.',
      'Secrets are masked. NLeaks never stores raw secret values.',
    ];

    const bulletHeights = limits.map((text) => measure(text, { font: 'Helvetica', size: 8.8, width: CONTENT_W - 16, lineGap: 2.2 }));
    const totalNeeded = 54 + bulletHeights.reduce((sum, h) => sum + h + 7, 0) + 170;
    if (doc.y + totalNeeded > PAGE_BOTTOM) addContentPage();

    drawEyebrow('LIMITS, SAFETY & NEXT STEPS', doc.y);
    doc.y += 15;
    let title = drawSectionTitle('What this report does not cover', doc.y, 21);
    doc.y = title.y + 16;

    limits.forEach((text, index) => {
      const h = bulletHeights[index];
      ensureSpace(h + 7);
      const y = doc.y;
      doc.save();
      doc.circle(MARGIN + 4, y + 4.6, 2.1).fill(COLORS.tealDeep);
      doc.restore();
      drawText(text, MARGIN + 16, y, {
        font: 'Helvetica',
        size: 8.8,
        color: COLORS.ink2,
        width: CONTENT_W - 16,
        lineGap: 2.2,
      });
      doc.y = y + h + 7;
    });
    doc.y += 8;

    if (!coverage.complete) {
      const gaps = [];
      if (coverage.skipped.length > 0) gaps.push(`Skipped categories: ${coverage.skipped.join(', ')}.`);
      if (coverage.partial.length > 0) gaps.push(`Partially checked categories: ${coverage.partial.join(', ')}.`);
      const gapText = gaps.join(' ');
      const bodyH = measure(gapText, { font: 'Helvetica', size: 8.6, width: CONTENT_W - 34, lineGap: 2.2 });
      const boxH = 16 + 11 + 6 + bodyH + 14;
      ensureSpace(boxH + 14);
      const top = doc.y;
      doc.save();
      doc.roundedRect(MARGIN, top, CONTENT_W, boxH, 8).fillAndStroke(SEVERITY.medium.soft, SEVERITY.medium.soft);
      doc.roundedRect(MARGIN, top + 8, 3, boxH - 16, 1.5).fill(SEVERITY.medium.color);
      doc.restore();
      drawText('COVERAGE GAPS', MARGIN + 16, top + 13, {
        font: 'Helvetica-Bold',
        size: 6.8,
        color: SEVERITY.medium.color,
        width: CONTENT_W - 34,
        lineGap: 0,
        characterSpacing: 0.9,
      });
      drawText(gapText, MARGIN + 16, top + 29, {
        font: 'Helvetica',
        size: 8.6,
        color: COLORS.ink2,
        width: CONTENT_W - 34,
        lineGap: 2.2,
      });
      doc.y = top + boxH + 16;
    }

    const nextHead = 'After the fixes, run the same scan again.';
    const nextBody = 'Re-scanning is how you check the issue is really gone. Share this PDF with anyone helping you ship - it contains masked evidence only, never raw secrets.';
    const nextHeadH = measure(nextHead, { font: 'Times-Bold', size: 16, width: CONTENT_W - 40, lineGap: 0 });
    const nextBodyH = measure(nextBody, { font: 'Helvetica', size: 8.7, width: CONTENT_W - 40, lineGap: 2.2 });
    const nextBoxH = 16 + nextHeadH + 5 + nextBodyH + 16;
    ensureSpace(nextBoxH + 10);
    const nextTop = doc.y;
    doc.save();
    doc.lineWidth(0.6);
    doc.roundedRect(MARGIN, nextTop, CONTENT_W, nextBoxH, 10).fillAndStroke(COLORS.tealSoft, COLORS.tealLine);
    doc.roundedRect(MARGIN, nextTop + 8, 4, nextBoxH - 16, 2).fill(COLORS.tealDeep);
    doc.restore();
    drawText(nextHead, MARGIN + 20, nextTop + 16, {
      font: 'Times-Bold',
      size: 16,
      color: COLORS.ink,
      width: CONTENT_W - 40,
      lineGap: 0,
    });
    drawText(nextBody, MARGIN + 20, nextTop + 16 + nextHeadH + 5, {
      font: 'Helvetica',
      size: 8.7,
      color: COLORS.ink2,
      width: CONTENT_W - 40,
      lineGap: 2.2,
    });
    doc.y = nextTop + nextBoxH + 14;

    if (reportUrl) {
      const linkText = `View the live report: ${reportUrl}`;
      const linkH = measure(linkText, { font: 'Helvetica', size: 8.2, width: CONTENT_W, lineGap: 0 });
      ensureSpace(linkH + 8);
      drawText(linkText, MARGIN, doc.y, {
        font: 'Helvetica',
        size: 8.2,
        color: COLORS.tealDeep,
        width: CONTENT_W,
        lineGap: 0,
        link: reportUrl,
      });
      doc.y += linkH + 8;
    }
  }

  // -----------------------------------------------------------------------
  // Footers
  // -----------------------------------------------------------------------

  function drawFooters() {
    const range = doc.bufferedPageRange();
    const contentPages = range.count - 1;
    for (let index = range.start + 1; index < range.start + range.count; index += 1) {
      doc.switchToPage(index);
      doc.save();
      doc.moveTo(MARGIN, PAGE.height - 43).lineTo(PAGE.width - MARGIN, PAGE.height - 43)
        .lineWidth(0.55).strokeColor(COLORS.line).stroke();
      doc.font('Helvetica').fontSize(6.8).fillColor(COLORS.muted2);
      doc.text('NLeaks - © 2026 The Novita Group Pty Ltd - Find what\'s leaking before launch day.', MARGIN, PAGE.height - 32, { lineBreak: false });
      const pageLabel = `Page ${index - range.start} of ${contentPages}`;
      const pageLabelW = doc.widthOfString(pageLabel);
      doc.text(pageLabel, PAGE.width - MARGIN - pageLabelW, PAGE.height - 32, { lineBreak: false });
      doc.restore();
    }
  }

  // -----------------------------------------------------------------------
  // Compose
  // -----------------------------------------------------------------------

  drawCover();
  drawOverview();
  drawFindingsSection();
  drawLimitsAndNextSteps();
  drawFooters();
}
