import { useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertCircle, ArrowRight, FileArchive, Github, Globe, Loader2, ShieldCheck, UploadCloud, X,
} from 'lucide-react';
import { startScan, uploadScan } from '../lib/api.js';
import { formatBytes } from '../lib/format.js';

const MAX_ZIP_BYTES = 55 * 1024 * 1024;

const MODES = [
  {
    id: 'url',
    label: 'Live URL',
    icon: Globe,
    placeholder: 'yourdomain.com',
    hint: 'We load your homepage from the outside. Read-only.',
  },
  {
    id: 'github',
    label: 'GitHub repo',
    icon: Github,
    placeholder: 'github.com/you/yourapp',
    hint: 'Public repos only. The repo is downloaded and read, never run.',
  },
  {
    id: 'zip',
    label: 'Upload .zip',
    icon: FileArchive,
    placeholder: '',
    hint: '',
  },
];

export default function Scanner() {
  const navigate = useNavigate();
  const [mode, setMode] = useState('url');
  const [values, setValues] = useState({ url: '', github: '' });
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const fileInput = useRef(null);

  const active = MODES.find((item) => item.id === mode) ?? MODES[0];
  const ActiveIcon = active.icon;

  function switchMode(next) {
    if (submitting || next === mode) return;
    setMode(next);
    setError('');
  }

  function pickFile(candidate) {
    if (!candidate) return;
    if (!/\.zip$/i.test(candidate.name)) {
      setError('That doesn’t look like a .zip file. Zip your repo folder (skip node_modules) and upload the .zip here.');
      return;
    }
    if (candidate.size > MAX_ZIP_BYTES) {
      setError('That .zip is over 55 MB. Remove node_modules and build folders, then try again.');
      return;
    }
    setError('');
    setFile(candidate);
  }

  async function handleSubmit(event) {
    event.preventDefault();
    if (submitting) return;
    setError('');

    if (mode === 'zip') {
      if (!file) {
        setError('Choose a .zip of your repo first.');
        return;
      }
    } else if (!values[mode].trim()) {
      setError(mode === 'url'
        ? 'Paste your live site’s address to start — for example yourdomain.com.'
        : 'Paste a GitHub repo link, like github.com/you/yourapp.');
      return;
    }

    setSubmitting(true);
    try {
      const result = mode === 'zip'
        ? await uploadScan(file)
        : await startScan(values[mode].trim());
      navigate(`/scan/${result.id}`);
    } catch (err) {
      setError(err?.message || 'Could not start that scan. Try again.');
      setSubmitting(false);
    }
  }

  const submitLabel = mode === 'zip' ? 'Audit this .zip' : 'Run the audit';

  return (
    <div className="scanner-wrap">
      <form className="scanner" onSubmit={handleSubmit} noValidate aria-label="Run a pre-launch audit">
        <div className="scanner-tabs" role="tablist" aria-label="What should NLeaks scan?">
          {MODES.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              role="tab"
              id={`scan-tab-${id}`}
              aria-selected={mode === id}
              aria-controls="scan-panel"
              className={`scanner-tab${mode === id ? ' is-active' : ''}`}
              onClick={() => switchMode(id)}
              disabled={submitting}
            >
              <Icon size={15} aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
        </div>

        <div className="scanner-panel" id="scan-panel" role="tabpanel" aria-labelledby={`scan-tab-${mode}`}>
          {mode === 'zip' ? (
            <div
              className={`dropzone${dragging ? ' is-dragging' : ''}${file ? ' has-file' : ''}`}
              role="button"
              tabIndex={submitting ? -1 : 0}
              aria-label={file ? `Selected file ${file.name}. Click to choose a different .zip.` : 'Upload a .zip of your repository'}
              onClick={() => { if (!submitting) fileInput.current?.click(); }}
              onKeyDown={(event) => {
                if (submitting) return;
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault();
                  fileInput.current?.click();
                }
              }}
              onDragOver={(event) => { event.preventDefault(); setDragging(true); }}
              onDragLeave={() => setDragging(false)}
              onDrop={(event) => {
                event.preventDefault();
                setDragging(false);
                if (!submitting) pickFile(event.dataTransfer.files?.[0]);
              }}
            >
              <input
                ref={fileInput}
                type="file"
                accept=".zip,application/zip,application/x-zip-compressed"
                className="sr-only"
                tabIndex={-1}
                onChange={(event) => {
                  pickFile(event.target.files?.[0]);
                  event.target.value = '';
                }}
              />
              {file ? (
                <>
                  <span className="dropzone-icon is-file"><FileArchive size={22} aria-hidden="true" /></span>
                  <span className="dropzone-title">{file.name}</span>
                  <span className="dropzone-hint">{formatBytes(file.size)} · click to pick a different file</span>
                  <span className="dropzone-compare">Renamed the .zip? We still compare by project name or structure.</span>
                  <button
                    type="button"
                    className="dropzone-clear"
                    onClick={(event) => {
                      event.stopPropagation();
                      setFile(null);
                      setError('');
                    }}
                  >
                    <X size={13} aria-hidden="true" /> Remove
                  </button>
                </>
              ) : (
                <>
                  <span className="dropzone-icon"><UploadCloud size={22} aria-hidden="true" /></span>
                  <span className="dropzone-title">Drop your repo .zip here</span>
                  <span className="dropzone-hint">or click to browse · up to 55 MB · skip node_modules and build folders</span>
                  <span className="dropzone-compare">Renamed the .zip? We still compare by project name or structure.</span>
                </>
              )}
            </div>
          ) : (
            <div className="scanner-field">
              <ActiveIcon size={18} aria-hidden="true" className="scanner-field-icon" />
              <label htmlFor="scan-target" className="sr-only">{active.label}</label>
              <input
                id="scan-target"
                name="target"
                type="text"
                inputMode="url"
                autoComplete="url"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck="false"
                placeholder={active.placeholder}
                value={values[mode]}
                onChange={(event) => setValues((prev) => ({ ...prev, [mode]: event.target.value }))}
                aria-describedby="scan-hint"
                aria-invalid={error ? 'true' : undefined}
                disabled={submitting}
              />
            </div>
          )}

          {error ? (
            <p className="scanner-error" role="alert">
              <AlertCircle size={16} aria-hidden="true" />
              <span>{error}</span>
            </p>
          ) : null}

          <div className="scanner-actions">
            <button type="submit" className="btn btn-ink scanner-submit" disabled={submitting}>
              {submitting ? <Loader2 size={17} className="spin" aria-hidden="true" /> : null}
              {submitting ? 'Starting the audit…' : submitLabel}
              {!submitting ? <ArrowRight size={17} aria-hidden="true" /> : null}
            </button>
            <p className="scanner-hint" id="scan-hint">
              {mode === 'zip' ? 'Only the source inside the .zip is read. Nothing is executed.' : active.hint}
            </p>
          </div>
        </div>
      </form>

      <div className="scanner-meta">
        <span className="scanner-promise"><ShieldCheck size={15} aria-hidden="true" /> Free · No signup · Read-only checks</span>
        <Link to="/demo" className="scanner-sample">
          No URL handy? See a sample report <ArrowRight size={14} aria-hidden="true" />
        </Link>
      </div>
    </div>
  );
}
