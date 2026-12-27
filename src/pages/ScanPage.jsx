import { useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  AlertTriangle, ArrowRight, Check, CheckCircle2, CircleSlash, Database, Eye, FileCode2, FileText, Globe, KeyRound, Lock,
  RefreshCw, ShieldCheck, Webhook,
} from 'lucide-react';
import { getScan } from '../lib/api.js';
import { formatTarget } from '../lib/format.js';
import ReportView from '../components/ReportView.jsx';

const POLL_MS = 650;
/** How long the finished live log lingers (with its result notice) before the report opens. */
const FINISH_HOLD_MS = 10_000;

const STEPS = [
  { id: 'prepare', label: 'Load the target', liveLabel: 'Load your public pages', icon: Globe },
  { id: 'auth', label: 'Access & auth', icon: ShieldCheck },
  { id: 'keys', label: 'Secrets & history', icon: KeyRound },
  { id: 'exposure', label: 'Public exposure', icon: Eye },
  { id: 'code', label: 'Risky code & dependencies', icon: FileCode2 },
  { id: 'database', label: 'Missing indexes', icon: Database },
  { id: 'forms', label: 'Forms, webhooks & email', icon: Webhook },
  { id: 'report', label: 'Write the report in plain English', icon: FileText },
];

const STAGE_INDEX = {
  prepare: 0,
  auth: 1,
  keys: 2,
  exposure: 3,
  code: 4,
  database: 5,
  forms: 6,
  report: 7,
  done: 8,
};

const RUNNING_REVEAL_MS = 130;
const QUEUE_REVEAL_MS = 70;
const FAST_REVEAL_MS = 35;
const FINAL_REVEAL_MS = 65;

function appendLog(log, data) {
  const detail = String(data?.detail ?? '').trim();
  if (!detail) return log;
  const last = log[log.length - 1];
  if (last && last.detail === detail) return log;
  return [...log, { detail, percent: data?.percent ?? 0 }];
}

/**
 * The server keeps an ordered event log for every scan, so polling never drops
 * interactions that happened between two requests. Older payloads fall back to
 * the single latest detail line.
 */
function normalizeEvents(data, previous) {
  if (Array.isArray(data?.events) && data.events.length > 0) {
    return data.events
      .filter((event) => event && String(event.detail ?? '').trim())
      .map((event) => ({
        stage: event.stage ?? '',
        detail: String(event.detail).trim(),
        percent: Number(event.percent) || 0,
      }));
  }
  return appendLog(previous, data);
}

function revealDelay(backlog, terminal) {
  if (terminal) {
    if (backlog > 12) return FAST_REVEAL_MS;
    return FINAL_REVEAL_MS;
  }
  if (backlog > 20) return 45;
  if (backlog > 10) return QUEUE_REVEAL_MS;
  if (backlog > 4) return 95;
  return RUNNING_REVEAL_MS;
}

export default function ScanPage({ demo = false }) {
  const params = useParams();
  const id = demo ? 'demo' : params.id;
  const [state, setState] = useState({ phase: 'loading', data: null, error: null, events: [], revealed: 0, terminal: null });
  // Hold after completion: the log stays visible for FINISH_HOLD_MS before the report opens.
  const [hold, setHold] = useState({ until: 0, done: false, seconds: Math.ceil(FINISH_HOLD_MS / 1000) });

  useEffect(() => {
    let cancelled = false;
    let timer = null;
    let failures = 0;
    // The 10-second finish hold is only for scans that finish while this page is
    // watching. Opening an already-completed report link goes straight to it.
    let sawProgress = false;
    setState({ phase: 'loading', data: null, error: null, events: [], revealed: 0, terminal: null });
    setHold({ until: 0, done: false, seconds: Math.ceil(FINISH_HOLD_MS / 1000) });

    async function poll() {
      try {
        const data = await getScan(id);
        if (cancelled) return;
        failures = 0;

        if (data.status === 'complete' && data.report) {
          if (demo || !sawProgress) {
            setState((prev) => ({ ...prev, phase: 'complete', data }));
            return;
          }
          setState((prev) => {
            const events = normalizeEvents(data, prev.events);
            return {
              ...prev,
              phase: 'pending',
              data,
              events: events.length > 0 ? events : prev.events,
              terminal: { status: 'complete', data },
            };
          });
          return;
        }
        if (data.status === 'error') {
          const error = data.error || data.detail || 'The scan stopped before it finished.';
          setState((prev) => {
            const events = normalizeEvents(data, prev.events);
            return {
              ...prev,
              data,
              events: events.length > 0 ? events : prev.events,
              terminal: { status: 'error', data, error },
            };
          });
          return;
        }
        sawProgress = true;
        setState((prev) => {
          const events = normalizeEvents(data, prev.events);
          return {
            ...prev,
            phase: 'pending',
            data,
            events: events.length > 0 ? events : prev.events,
            terminal: null,
          };
        });
        timer = setTimeout(poll, POLL_MS);
      } catch (error) {
        if (cancelled) return;
        if (error?.status === 404) {
          setState({ phase: 'missing', data: null, error: error.message, events: [], revealed: 0, terminal: null });
          return;
        }
        failures += 1;
        if (failures >= 6) {
          setState((prev) => ({
            ...prev,
            phase: 'offline',
            error: error?.message || 'Could not reach the NLeaks server.',
          }));
          return;
        }
        timer = setTimeout(poll, 700 * failures);
      }
    }

    poll();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [id, demo]);

  // Reveal buffered interactions one at a time so a burst (16 API probes, several
  // redirects, script downloads) still reads as a sequence instead of a wall of text.
  useEffect(() => {
    if (state.phase === 'missing' || state.phase === 'offline' || state.phase === 'complete') return undefined;
    const backlog = state.events.length - state.revealed;
    if (backlog <= 0) return undefined;
    const delay = state.revealed === 0
      ? Math.min(revealDelay(backlog, state.terminal), 80)
      : revealDelay(backlog, state.terminal);
    const timer = setTimeout(() => {
      setState((prev) => (
        prev.revealed >= prev.events.length
          ? prev
          : { ...prev, revealed: prev.revealed + 1 }
      ));
    }, delay);
    return () => clearTimeout(timer);
  }, [state.phase, state.revealed, state.events.length, state.terminal]);

  const terminal = state.terminal;
  const drained = state.revealed >= state.events.length;
  const holding = terminal?.status === 'complete' && !demo && drained && !hold.done;

  // Start the 10-second hold once the log has finished replaying. Navigating away
  // unmounts this page (and clears the timer); a new scan remounts it with fresh state.
  useEffect(() => {
    if (!holding) return undefined;
    const deadline = hold.until || Date.now() + FINISH_HOLD_MS;
    if (!hold.until) setHold({ until: deadline, done: false, seconds: Math.ceil(FINISH_HOLD_MS / 1000) });
    const tick = setInterval(() => {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        clearInterval(tick);
        setHold((prev) => ({ ...prev, done: true, seconds: 0 }));
        return;
      }
      const seconds = Math.ceil(remaining / 1000);
      setHold((prev) => (prev.seconds === seconds ? prev : { ...prev, seconds }));
    }, 200);
    return () => clearInterval(tick);
  }, [holding, hold.until]);

  let phase = state.phase;
  if (terminal && drained) {
    if (terminal.status === 'complete') {
      phase = demo || hold.done ? 'complete' : 'finishing';
    } else {
      phase = 'failed';
    }
  }
  const displayData = terminal?.data ?? state.data;
  const displayError = terminal?.error ?? state.error;

  useEffect(() => {
    if (phase === 'loading' || phase === 'pending') {
      document.title = 'Auditing… — NLeaks';
    } else if (phase === 'finishing') {
      document.title = 'Audit complete — NLeaks';
    } else if (phase === 'missing') {
      document.title = 'Report not found — NLeaks';
    } else if (phase === 'failed' || phase === 'offline') {
      document.title = 'Scan unavailable — NLeaks';
    }
  }, [phase]);

  if (phase === 'complete' && displayData?.report) {
    return <ReportView report={displayData.report} id={id} demo={demo} />;
  }

  if (phase === 'loading' || phase === 'pending' || phase === 'finishing') {
    return (
      <ScanProgress
        data={displayData}
        events={state.events.slice(0, state.revealed)}
        wrapping={terminal?.status === 'complete'}
        finishing={phase === 'finishing'}
        report={phase === 'finishing' ? displayData?.report ?? null : null}
        seconds={hold.seconds}
        onViewReport={() => setHold((prev) => ({ ...prev, done: true }))}
      />
    );
  }

  if (phase === 'missing') {
    return (
      <StatePage
        eyebrow="Report not found"
        title={<>That report <em>isn’t here.</em></>}
        tone="muted"
        actions={(
          <>
            <Link to="/#scan" className="btn btn-ink">Run a scan <ArrowRight size={16} aria-hidden="true" /></Link>
            <Link to="/demo" className="btn btn-outline">See a sample report</Link>
          </>
        )}
      >
        <p>
          The link may be mistyped, or that scan never started. Reports live on this server behind their private link —
          if you scanned on a different machine, you’ll need to run it again here.
        </p>
      </StatePage>
    );
  }

  if (phase === 'offline') {
    return (
      <StatePage
        eyebrow="Connection lost"
        title={<>We lost touch with <em>the server.</em></>}
        tone="error"
        actions={(
          <>
            <button type="button" className="btn btn-ink" onClick={() => window.location.reload()}>
              <RefreshCw size={16} aria-hidden="true" /> Reconnect
            </button>
            <Link to="/" className="btn btn-outline">Back home</Link>
          </>
        )}
      >
        <p>{displayError}</p>
        <p className="state-tip">Your scan may still be running on the server. Reconnect to pick it back up.</p>
      </StatePage>
    );
  }

  return (
    <StatePage
      eyebrow="Scan stopped"
      title={<>We couldn’t finish <em>that one.</em></>}
      tone="error"
      actions={(
        <>
          <Link to="/#scan" className="btn btn-ink">Try another scan <ArrowRight size={16} aria-hidden="true" /></Link>
          <Link to="/demo" className="btn btn-outline">See a sample report</Link>
        </>
      )}
    >
      <p>{displayError}</p>
      <p className="state-tip">
        If the site blocks automated visitors, upload a <strong>.zip</strong> of your repo instead — that scan reads your
        code directly and checks more.
      </p>
    </StatePage>
  );
}

function StatePage({ eyebrow, title, tone = 'muted', children, actions }) {
  return (
    <main className="state-page">
      <div className="container">
        <div className="state-card">
          <p className="eyebrow">
            <span className={`eyebrow-dot${tone === 'error' ? ' is-error' : ' is-muted'}`} aria-hidden="true" />
            {eyebrow}
          </p>
          <h1 className="display">{title}</h1>
          <div className="state-body">{children}</div>
          <div className="state-actions">{actions}</div>
        </div>
      </div>
    </main>
  );
}

function ScanProgress({
  data, events, wrapping = false, finishing = false, report = null, seconds = 0, onViewReport,
}) {
  const [now, setNow] = useState(() => Date.now());
  const logRef = useRef(null);

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [events.length]);

  const percent = Math.max(0, Math.min(100, Number(data?.percent) || 0));
  const stage = data?.stage ?? 'queued';
  const stageIndex = stage === 'queued' ? -1 : stage === 'error' ? 8 : (STAGE_INDEX[stage] ?? 0);
  const isLive = data?.kind === 'site';
  const target = data?.target ? formatTarget(data.target) : '';
  const created = data?.createdAt ? new Date(data.createdAt).getTime() : NaN;
  const elapsed = Number.isFinite(created) ? Math.max(0, Math.floor((now - created) / 1000)) : 0;
  const displayedLog = events.length > 0 ? events : [{ detail: 'Opening a read-only connection…', percent: 0 }];
  const counts = report?.counts ?? {};
  const totalFindings = Number(counts.total ?? report?.findings?.length ?? 0) || 0;
  const needsAttention = totalFindings > 0;

  return (
    <main className="scan-page">
      <div className="container scan-grid">
        <div className="scan-main">
          <p className="eyebrow">
            <span
              className={`eyebrow-dot${finishing ? (needsAttention ? ' is-error' : ' is-clear') : ' is-pulsing'}`}
              aria-hidden="true"
            />
            {finishing ? 'Audit complete' : wrapping ? 'Wrapping up' : stage === 'queued' ? 'Queued' : 'Audit in progress'}
          </p>
          <h1 className="display scan-title">
            {finishing
              ? <>Audit complete: <em>{target || 'your scan'}</em></>
              : target
                ? <>Looking for leaks in <em>{target}</em>…</>
                : <>Starting your <em>audit</em>…</>}
          </h1>
          <p className="scan-sub" aria-live="polite">
            {finishing
              ? (needsAttention
                ? `The live log is done — ${totalFindings} ${totalFindings === 1 ? 'issue needs' : 'issues need'} your attention before launch.`
                : 'The live log is done — these checks came back clean.')
              : wrapping
                ? `Reading back the last interactions — ${displayedLog.length} shown…`
                : data?.detail || 'Warming up the scanner…'}
          </p>

          <div className="progress-wrap">
            <div
              className="progress"
              role="progressbar"
              aria-label="Audit progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={percent}
            >
              <div className="progress-fill" style={{ width: `${Math.max(percent, 2)}%` }} />
            </div>
            <div className="progress-meta">
              <span className="progress-percent">{percent}%</span>
              <span>
                {data ? (elapsed > 0 ? `${elapsed}s elapsed` : 'Just started') : 'Starting'} · usually under a minute
              </span>
            </div>
          </div>

          <ol className="scan-steps">
            {STEPS.map((step, index) => {
              const stateName = stage === 'done' || index < stageIndex ? 'done' : index === stageIndex ? 'active' : 'pending';
              const liveSkipped = isLive && (step.id === 'code' || step.id === 'database');
              const repoExposureSkipped = !isLive && step.id === 'exposure';
              const unavailable = liveSkipped || repoExposureSkipped;
              const skipped = unavailable && stateName === 'done';
              const skipNote = liveSkipped ? 'needs source code' : 'needs a live URL';
              const label = isLive && step.id === 'prepare' ? step.liveLabel : step.label;
              return (
                <li key={step.id} className={`scan-step is-${skipped ? 'skipped' : stateName}`}>
                  <span className="scan-step-mark" aria-hidden="true">
                    {skipped ? <CircleSlash size={15} />
                      : stateName === 'done' ? <Check size={15} />
                        : stateName === 'active' ? <span className="step-pulse" />
                          : <span className="step-idx">{index + 1}</span>}
                  </span>
                  <span className="scan-step-label">{label}</span>
                  {skipped ? <span className="scan-step-note">{skipNote}</span> : null}
                  {!skipped && stateName === 'active' ? (
                    <span className="scan-step-note is-active">
                      {liveSkipped ? 'not on live scans' : repoExposureSkipped ? 'live URL only' : 'checking now'}
                    </span>
                  ) : null}
                </li>
              );
            })}
          </ol>
        </div>

        <aside className="scan-aside">
          <div className={`log-card${finishing ? ' is-finished' : ''}`}>
            <div className="log-head">
              <span className="log-dots" aria-hidden="true"><i /><i /><i /></span>
              <span className="log-title">live audit log</span>
              <span className="log-count" aria-label={`${displayedLog.length} interactions shown`}>{displayedLog.length}</span>
              <span className="log-readonly"><Lock size={11} aria-hidden="true" /> read-only</span>
            </div>
            <div className="log-body" ref={logRef}>
              {displayedLog.map((entry, index) => (
                <p key={index} className={`log-line${index === displayedLog.length - 1 ? ' is-latest' : ''}`}>
                  <span className="log-caret" aria-hidden="true">›</span>
                  <span className="log-text">{entry.detail}</span>
                </p>
              ))}
              <span className="log-cursor" aria-hidden="true" />
            </div>
          </div>

          {finishing && report ? (
            <FinishNotice report={report} seconds={seconds} onViewReport={onViewReport} />
          ) : null}

          <div className="scan-note">
            <ShieldCheck size={18} aria-hidden="true" />
            <p>
              NLeaks only sends <strong>GET</strong>, <strong>HEAD</strong>, and <strong>OPTIONS</strong> requests. It never
              logs in, never submits a form, and never changes your data.
            </p>
          </div>
        </aside>
      </div>
    </main>
  );
}

/**
 * Shown once the log has finished, while it lingers for a few seconds before the
 * report opens. Scans with findings get a gentle red heads-up; clean ones get a calm note.
 */
function FinishNotice({ report, seconds, onViewReport }) {
  const counts = report?.counts ?? {};
  const total = Number(counts.total ?? report?.findings?.length ?? 0) || 0;
  const critical = Number(counts.critical ?? 0) || 0;
  const high = Number(counts.high ?? 0) || 0;
  const partial = report?.verdict?.status === 'partial';
  const needsAttention = total > 0 || partial;
  const tone = total > 0 ? 'is-warn' : partial ? 'is-partial' : 'is-clear';
  const Icon = needsAttention ? AlertTriangle : CheckCircle2;
  const kicker = total > 0
    ? `Audit complete · ${total} ${total === 1 ? 'thing' : 'things'} to attend to`
    : partial
      ? 'Audit complete · partial coverage'
      : 'Audit complete · all clear';
  const headline = needsAttention
    ? (report?.verdict?.headline || `We found ${total} ${total === 1 ? 'issue' : 'issues'} to look at.`)
    : (report?.verdict?.headline || 'You’re clear to launch.');
  const detail = report?.verdict?.subline
    || (total > 0
      ? `${total} ${total === 1 ? 'issue was' : 'issues were'} found in this audit.`
      : partial
        ? 'Some categories did not run, so this is not a full clear.'
        : 'These checks came back clean.');

  return (
    <section
      className={`finish-notice ${tone}`}
      role="status"
      aria-label={total > 0 ? 'Scan finished with findings to attend to' : partial ? 'Scan finished with partial coverage' : 'Scan finished with no findings'}
    >
      <span className="finish-notice-icon" aria-hidden="true">
        <Icon size={18} />
      </span>
      <div className="finish-notice-body">
        <p className="finish-notice-kicker">{kicker}</p>
        <p className="finish-notice-title">{headline}</p>
        <p className="finish-notice-text">{detail}</p>
        {needsAttention && (critical > 0 || high > 0) ? (
          <p className="finish-notice-priority">
            {critical > 0 ? `${critical} critical` : null}
            {critical > 0 && high > 0 ? ' · ' : null}
            {high > 0 ? `${high} high priority` : null}
            <span> — start with these.</span>
          </p>
        ) : null}
        <div className="finish-notice-foot">
          <span className="finish-notice-countdown" aria-hidden="true">
            Report opens in {Math.max(0, Number(seconds) || 0)}s
          </span>
          <button type="button" className="btn finish-notice-btn" onClick={onViewReport}>
            View report now <ArrowRight size={14} aria-hidden="true" />
          </button>
        </div>
      </div>
    </section>
  );
}
