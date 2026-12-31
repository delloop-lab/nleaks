export const ADMIN_PAGE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>NLeaks — Beta stats</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0d0c12;
    --panel: #15131d;
    --line: #2b2738;
    --text: #f1eef7;
    --muted: #9d97ac;
    --teal: #6ee7c8;
    --red: #ff8f8f;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, "Segoe UI", sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    background: radial-gradient(1100px 500px at 80% -10%, #1a2b2a 0%, transparent 60%), var(--bg);
    color: var(--text);
    font: 15px/1.55 var(--sans);
  }
  .shell { width: min(1040px, 100%); margin: 0 auto; padding: 40px 22px 64px; }
  .top { display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; margin-bottom: 26px; }
  .eyebrow { margin: 0 0 8px; color: var(--teal); font: 600 11px/1.3 var(--mono); letter-spacing: 0.12em; text-transform: uppercase; }
  h1 { margin: 0 0 8px; font-size: clamp(28px, 5vw, 42px); line-height: 1.05; letter-spacing: -0.02em; }
  .sub { margin: 0; color: var(--muted); max-width: 58ch; }
  .back { color: var(--muted); text-decoration: none; white-space: nowrap; font-size: 13px; padding-top: 4px; }
  .back:hover { color: var(--text); }
  .panel { background: var(--panel); border: 1px solid var(--line); border-radius: 14px; padding: 18px; }
  .token-panel { margin-bottom: 18px; }
  label { display: block; margin-bottom: 8px; font: 600 11px/1.3 var(--mono); letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
  .row { display: flex; gap: 10px; }
  input {
    flex: 1; min-width: 0; background: #0e0d14; color: var(--text);
    border: 1px solid var(--line); border-radius: 9px; padding: 11px 12px;
    font: 14px/1.3 var(--mono); outline: none;
  }
  input:focus { border-color: var(--teal); box-shadow: 0 0 0 3px rgba(110, 231, 200, 0.12); }
  button {
    border: 0; border-radius: 9px; padding: 11px 18px; cursor: pointer;
    background: var(--teal); color: #0a211d; font: 700 14px/1.2 var(--sans);
    white-space: nowrap;
  }
  button:hover { filter: brightness(1.06); }
  button:disabled { opacity: 0.55; cursor: default; }
  .hint { margin: 10px 0 0; color: var(--muted); font-size: 12.5px; }
  code { font-family: var(--mono); color: var(--teal); }
  .status { margin: 12px 0 0; min-height: 21px; font-size: 13.5px; color: var(--muted); }
  .status.error { color: var(--red); }
  .results[hidden] { display: none; }
  .cards { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; margin-bottom: 14px; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 14px; padding: 18px; }
  .card span { display: block; color: var(--muted); font-size: 12.5px; margin-bottom: 6px; }
  .card strong { display: block; font: 700 clamp(28px, 5vw, 40px)/1.05 var(--mono); letter-spacing: -0.04em; color: var(--teal); }
  .card small { display: block; margin-top: 8px; color: var(--muted); font-size: 11.5px; }
  .grid { display: grid; grid-template-columns: 1.25fr 1fr; gap: 14px; }
  h2 { margin: 0 0 12px; font-size: 15px; letter-spacing: 0.01em; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
  th { text-align: left; color: var(--muted); font: 600 10.5px/1.3 var(--mono); letter-spacing: 0.08em; text-transform: uppercase; padding: 0 0 9px; border-bottom: 1px solid var(--line); }
  td { padding: 10px 0; border-bottom: 1px solid #211e2c; }
  tr:last-child td { border-bottom: 0; }
  th.num, td.num { text-align: right; padding-left: 12px; font-family: var(--mono); }
  .empty { margin: 8px 0 0; color: var(--muted); font-size: 13px; }
  .updated { margin: 14px 2px 0; color: var(--muted); font: 11.5px/1.4 var(--mono); }
  @media (max-width: 760px) {
    .shell { padding: 28px 16px 48px; }
    .cards { grid-template-columns: 1fr; }
    .grid { grid-template-columns: 1fr; }
    .top { flex-direction: column; gap: 8px; }
    .row { flex-direction: column; }
  }
</style>
</head>
<body>
<main class="shell">
  <header class="top">
    <div>
      <p class="eyebrow">NLeaks · Hosted beta</p>
      <h1>Visits &amp; scans</h1>
      <p class="sub">Aggregate counts from this server’s SQLite database. No raw IPs, tokens, targets, or report data are shown.</p>
    </div>
    <a class="back" href="/">← Back to app</a>
  </header>

  <section class="panel token-panel">
    <form id="token-form" autocomplete="off">
      <label for="token">Stats token</label>
      <div class="row">
        <input id="token" name="token" type="password" placeholder="NLEAKS_STATS_TOKEN" required autocomplete="off">
        <button id="load-button" type="submit">Load stats</button>
      </div>
      <p class="hint">Kept only in this browser tab’s session and sent as a Bearer token to <code>/api/stats</code>.</p>
    </form>
    <p id="status" class="status" role="status"></p>
  </section>

  <section id="results" class="results" hidden>
    <div class="cards">
      <article class="card">
        <span>Page views</span>
        <strong id="views">—</strong>
        <small>app + waitlist pixel loads</small>
      </article>
      <article class="card">
        <span>Approx. unique visitors</span>
        <strong id="unique">—</strong>
        <small>hashed IPs, not cookies</small>
      </article>
      <article class="card">
        <span>Scans made</span>
        <strong id="scans">—</strong>
        <small>all scan statuses</small>
      </article>
    </div>

    <div class="grid">
      <section class="panel">
        <h2>Visits by source</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Source</th><th>Page</th><th class="num">Views</th><th class="num">Unique</th></tr></thead>
            <tbody id="visit-rows"></tbody>
          </table>
        </div>
        <p id="visit-empty" class="empty" hidden>No page views recorded yet.</p>
      </section>

      <section class="panel">
        <h2>Scans by status</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Status</th><th class="num">Count</th></tr></thead>
            <tbody id="scan-rows"></tbody>
          </table>
        </div>
        <p id="scan-empty" class="empty" hidden>No scans recorded yet.</p>
      </section>
    </div>

    <p id="updated" class="updated"></p>
  </section>
</main>
<script src="/admin.js" defer></script>
</body>
</html>
`;

export const ADMIN_PAGE_JS = `(function () {
  'use strict';
  var TOKEN_KEY = 'nleaks_stats_token';
  var form = document.getElementById('token-form');
  var input = document.getElementById('token');
  var button = document.getElementById('load-button');
  var status = document.getElementById('status');
  var results = document.getElementById('results');

  function formatCount(value) {
    return Number(value || 0).toLocaleString();
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setStatus(message, isError) {
    status.textContent = message || '';
    status.className = isError ? 'status error' : 'status';
  }

  function appendCell(row, value, className) {
    var cell = document.createElement('td');
    if (className) cell.className = className;
    cell.textContent = String(value);
    row.appendChild(cell);
  }

  function render(data) {
    var visits = data.visits || {};
    var scans = data.scans || {};
    document.getElementById('views').textContent = formatCount(visits.views);
    document.getElementById('unique').textContent = formatCount(visits.uniqueVisitors);
    document.getElementById('scans').textContent = formatCount(scans.total);

    var visitRows = document.getElementById('visit-rows');
    clear(visitRows);
    var bySource = Array.isArray(visits.bySource) ? visits.bySource : [];
    for (var i = 0; i < bySource.length; i += 1) {
      var item = bySource[i];
      var row = document.createElement('tr');
      appendCell(row, item.source || 'other');
      appendCell(row, item.page || 'other');
      appendCell(row, formatCount(item.views), 'num');
      appendCell(row, formatCount(item.uniqueVisitors), 'num');
      visitRows.appendChild(row);
    }
    document.getElementById('visit-empty').hidden = bySource.length > 0;

    var scanRows = document.getElementById('scan-rows');
    clear(scanRows);
    var byStatus = Array.isArray(scans.byStatus) ? scans.byStatus : [];
    for (var j = 0; j < byStatus.length; j += 1) {
      var statusItem = byStatus[j];
      var statusRow = document.createElement('tr');
      appendCell(statusRow, statusItem.status || 'unknown');
      appendCell(statusRow, formatCount(statusItem.count), 'num');
      scanRows.appendChild(statusRow);
    }
    document.getElementById('scan-empty').hidden = byStatus.length > 0;

    var updated = data.generatedAt ? new Date(data.generatedAt).toLocaleString() : '';
    document.getElementById('updated').textContent = updated ? 'Updated ' + updated : '';
    results.hidden = false;
  }

  async function loadStats(token) {
    button.disabled = true;
    setStatus('Loading stats…', false);
    try {
      var response = await fetch('/api/stats', {
        method: 'GET',
        headers: { Authorization: 'Bearer ' + token },
        cache: 'no-store',
      });
      var data = null;
      try {
        data = await response.json();
      } catch (error) {
        data = null;
      }
      if (!response.ok) {
        if (response.status === 401) {
          try { sessionStorage.removeItem(TOKEN_KEY); } catch (error) {}
        }
        throw new Error((data && data.error) || 'Could not load stats.');
      }
      try { sessionStorage.setItem(TOKEN_KEY, token); } catch (error) {}
      render(data);
      setStatus('', false);
    } catch (error) {
      results.hidden = true;
      setStatus(error && error.message ? error.message : 'Could not load stats.', true);
    } finally {
      button.disabled = false;
    }
  }

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    var token = input.value.trim();
    if (!token) return;
    loadStats(token);
  });

  var saved = '';
  try { saved = sessionStorage.getItem(TOKEN_KEY) || ''; } catch (error) {}
  if (saved) {
    input.value = saved;
    loadStats(saved);
  }
})();
`;
