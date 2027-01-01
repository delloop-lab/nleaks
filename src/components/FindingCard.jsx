import { FileCode2, Info, ListChecks, ShieldAlert, Sparkles, Terminal, Wrench } from 'lucide-react';
import CodePanel from './CodePanel.jsx';
import { SEVERITY_LABEL } from '../lib/format.js';
import { renderInline } from '../lib/inline.jsx';

const CONFIDENCE_NOTE = {
  medium: 'Medium confidence: this comes from reading your code, not from seeing it happen live. Confirm it in the file above, and treat it as real until you do.',
  low: 'Low confidence: a heuristic flagged this. Worth a quick look, but confirm it by hand before changing anything.',
};

/**
 * One finding, told the same way every time:
 * what we found → why it matters → blast radius → evidence → a 3-step fix → a Fix Prompt.
 */
export default function FindingCard({ finding, category }) {
  const severity = finding.severity || 'low';
  const isHygiene = finding.category === 'database' || category?.id === 'database';
  const confidence = finding.confidence;
  const evidence = finding.evidence;
  const extraLocations = evidence?.additionalLocations ?? [];
  const showConfidenceNote = confidence && confidence !== 'high' && CONFIDENCE_NOTE[confidence];
  const playbook = Array.isArray(finding.playbook) ? finding.playbook.filter(Boolean).slice(0, 3) : [];
  const hasPlaybook = playbook.length === 3;
  const comparison = finding.comparison;

  return (
    <article className={`finding sev-${severity}`}>
      <div className="finding-rail" aria-hidden="true" />
      <div className="finding-body">
        <div className="finding-top">
          <span className={`sev-chip sev-${severity}`}>{SEVERITY_LABEL[severity] ?? severity}</span>
          {category ? <span className="finding-cat">{category.number} · {category.name}</span> : null}
          {isHygiene ? (
            <span className="hygiene-chip" title="Database hygiene, not a leak or security issue">Hygiene</span>
          ) : null}
          {comparison === 'new' ? <span className="compare-chip is-new">New since last scan</span> : null}
          {comparison === 'existing' ? <span className="compare-chip">Seen in last scan</span> : null}
          {confidence && confidence !== 'high' ? (
            <span className="confidence-chip" title={CONFIDENCE_NOTE[confidence] ?? ''}>
              {confidence === 'medium' ? 'Medium confidence' : 'Low confidence'} · verify in code
            </span>
          ) : null}
        </div>

        <h3 className="finding-title">{finding.title}</h3>
        {finding.severityNote ? <p className="severity-note">{finding.severityNote}</p> : null}

        <div className="finding-block">
          <h4>What we found</h4>
          <p>{renderInline(finding.what)}</p>
        </div>

        <div className="finding-block">
          <h4>Why it matters</h4>
          <p>{renderInline(finding.why)}</p>
        </div>

        {finding.blastRadius ? (
          <div className="finding-block blast">
            <h4><ShieldAlert size={13} aria-hidden="true" /> Blast radius</h4>
            <p>{renderInline(finding.blastRadius)}</p>
          </div>
        ) : null}

        {evidence ? (
          <div className="evidence-wrap">
            <CodePanel
              className="evidence-panel"
              icon={FileCode2}
              label={evidence.line ? `${evidence.file}:${evidence.line}` : evidence.file}
              code={evidence.snippet || ''}
              copyLabel="Copy evidence"
            />
            {extraLocations.length > 0 ? (
              <p className="evidence-more">
                <Info size={14} aria-hidden="true" />
                <span>
                  Also seen at{' '}
                  {extraLocations.map((loc, index) => (
                    <span key={`${loc.file}-${loc.line ?? index}`}>
                      {index > 0 ? ', ' : ''}
                      <code>{loc.line ? `${loc.file}:${loc.line}` : loc.file}</code>
                    </span>
                  ))}
                </span>
              </p>
            ) : null}
          </div>
        ) : null}

        <div className="fix-panel">
          {hasPlaybook ? (
            <div className="finding-block playbook">
              <h4><ListChecks size={13} aria-hidden="true" /> Fix it in 3 steps</h4>
              <ol>
                {playbook.map((step, index) => (
                  <li key={index}>{renderInline(step)}</li>
                ))}
              </ol>
            </div>
          ) : null}

          <div className="finding-block fix">
            <h4><Wrench size={13} aria-hidden="true" /> How to fix it</h4>
            <p>{renderInline(finding.fix)}</p>
          </div>
          {finding.fixCode ? (
            <CodePanel
              icon={Terminal}
              label="Suggested fix"
              language={finding.fixLanguage}
              code={finding.fixCode}
              copyLabel="Copy code"
            />
          ) : null}
          {finding.fixPrompt ? (
            <>
              <CodePanel
                className="prompt-panel"
                icon={Sparkles}
                label="Fix Prompt · scoped starting point, review and test"
                code={finding.fixPrompt}
                copyLabel="Copy Fix Prompt"
              />
              <p className="prompt-caveat">
                <Info size={14} aria-hidden="true" />
                <span>Starting point only, not an automatic fix. A trained professional will usually do a better job on complex or security-sensitive issues. Review the diff and run your tests before shipping.</span>
              </p>
            </>
          ) : null}
        </div>

        {showConfidenceNote ? (
          <p className="confidence-note">
            <Info size={15} aria-hidden="true" />
            {CONFIDENCE_NOTE[confidence]}
          </p>
        ) : null}
      </div>
    </article>
  );
}
