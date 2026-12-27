/** The dark "specimen" sheet in the hero: a peek at what a real report looks like. */
export default function SpecimenCard() {
  return (
    <aside className="specimen" aria-label="Specimen of an NLeaks finding">
      <div className="specimen-sheet">
        <div className="specimen-top">
          <div>
            <p className="specimen-kicker">Specimen report</p>
            <p className="specimen-target">github.com/acme/notes-app</p>
          </div>
          <span className="stamp stamp-hold" aria-label="Verdict: hold">Hold</span>
        </div>

        <p className="specimen-headline">Don’t launch <em>yet.</em></p>
        <p className="specimen-sub">16 issues found, including 4 critical.</p>

        <div className="specimen-rule" aria-hidden="true" />

        <div className="specimen-finding">
          <div className="specimen-tags">
            <span className="sev-chip sev-critical">Critical</span>
            <span className="specimen-cat">Secrets &amp; history</span>
          </div>
          <h2 className="specimen-title">Your browser code exposes a Stripe live secret key</h2>
          <pre className="specimen-code" tabIndex={0}><code>NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_••••••••4xQp</code></pre>
          <p className="specimen-fix">
            <span className="fix-tag">Fix</span>
            Revoke the key, then move it to a server-only env var.
          </p>
        </div>

        <div className="specimen-rule" aria-hidden="true" />

        <p className="specimen-foot">
          <span className="specimen-foot-mark" aria-hidden="true" />
          Every finding: what we found, why it matters, how to fix it.
        </p>
      </div>
    </aside>
  );
}
