import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { buildDemoReport } from '../server/demo.js';
import { reportToPdf } from '../server/pdf.js';

function firstPageStream(pdf) {
  const text = pdf.toString('latin1');
  const match = text.match(/stream\r?\n([\s\S]*?)\r?\nendstream/);
  assert.ok(match, 'PDF should contain at least one content stream');
  const raw = Buffer.from(match[1], 'latin1');
  try {
    return zlib.inflateSync(raw).toString('latin1');
  } catch {
    return raw.toString('latin1');
  }
}

test('PDF cover page paints a full white background', async () => {
  const pdf = await reportToPdf(buildDemoReport(), { origin: 'https://nleaks.example' });
  const cover = firstPageStream(pdf);
  assert.match(cover, /0 0 595\.28 841\.89 re[\s\S]{0,80}1 1 1 scn\s*f/, 'cover should start with a white full-page fill');
});
