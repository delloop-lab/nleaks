import { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight } from 'lucide-react';

export default function NotFound() {
  useEffect(() => {
    document.title = 'Page not found — NLeaks';
  }, []);

  return (
    <main className="state-page">
      <div className="container">
        <div className="state-card">
          <p className="eyebrow">
            <span className="eyebrow-dot is-muted" aria-hidden="true" />
            404 — nothing leaked here
          </p>
          <h1 className="display">This page took a <em>wrong turn.</em></h1>
          <div className="state-body">
            <p>The address doesn’t match a page on NLeaks. The scan you’re after might still be behind its report link.</p>
          </div>
          <div className="state-actions">
            <Link to="/" className="btn btn-ink">Back to the auditor <ArrowRight size={16} aria-hidden="true" /></Link>
            <Link to="/demo" className="btn btn-outline">See a sample report</Link>
          </div>
        </div>
      </div>
    </main>
  );
}
