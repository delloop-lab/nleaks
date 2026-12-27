import { Terminal } from 'lucide-react';
import CopyButton from './CopyButton.jsx';

/**
 * A dark, scrollable code/evidence panel with a copy button.
 * Used both for "here is what we saw" evidence and for suggested fixes.
 */
export default function CodePanel({ code, language, label, icon: Icon = Terminal, copyLabel = 'Copy', className = '' }) {
  return (
    <div className={`code-panel${className ? ` ${className}` : ''}`}>
      <div className="code-head">
        <span className="code-file">
          <Icon size={14} aria-hidden="true" />
          <span className="code-label" title={label}>{label}</span>
          {language ? <span className="lang-tag">{language}</span> : null}
        </span>
        <CopyButton text={code} label={copyLabel} />
      </div>
      <pre tabIndex={0}><code>{code}</code></pre>
    </div>
  );
}
