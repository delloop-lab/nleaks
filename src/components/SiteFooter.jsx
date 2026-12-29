import { Link } from 'react-router-dom';
import { ArrowRight, ArrowUpRight } from 'lucide-react';

const AUDIT_LINKS = [
  { label: 'What we check', to: '/#checks' },
  { label: 'How it works', to: '/#how' },
  { label: 'What we don’t do', to: '/#trust' },
  { label: 'Sample report', to: '/demo' },
];

const CHECK_LINKS = [
  { label: 'Access & auth', to: '/#check-auth' },
  { label: 'Secrets & history', to: '/#check-keys' },
  { label: 'Public exposure', to: '/#check-exposure' },
  { label: 'Risky code & dependencies', to: '/#check-code' },
  { label: 'Missing indexes', to: '/#check-database' },
  { label: 'Forms, webhooks & email', to: '/#check-forms' },
];

export default function SiteFooter() {
  const year = new Date().getFullYear();

  return (
    <footer className="site-footer" id="footer">
      <div className="container">
        <div className="footer-cta">
          <div className="footer-cta-copy">
            <p className="eyebrow eyebrow-onDark"><span className="eyebrow-dot" aria-hidden="true" />Ready when you are</p>
            <h2 className="display">Launch day is stressful enough.<br /><em>Know what’s leaking first.</em></h2>
          </div>
          <div className="footer-cta-actions">
            <Link to="/#scan" className="btn btn-light">
              Run a scan
              <ArrowUpRight size={16} aria-hidden="true" />
            </Link>
            <Link to="/demo" className="btn btn-ghost-light">
              See the sample report
              <ArrowRight size={15} aria-hidden="true" />
            </Link>
          </div>
        </div>

        <div className="footer-bottom">
          <div className="footer-brand">
            <img src="/long_logo.png" alt="NLeaks — pre-launch auditor" className="footer-logo" width="1728" height="576" />
            <p>Read-only checks for solo builders. No signup, no sales call — just the list of what to fix before launch.</p>
          </div>

          <nav className="footer-cols" aria-label="Footer">
            <div>
              <h4>The audit</h4>
              {AUDIT_LINKS.map((link) => (
                <Link key={link.to} to={link.to}>{link.label}</Link>
              ))}
            </div>
            <div>
              <h4>The checks</h4>
              {CHECK_LINKS.map((link) => (
                <Link key={link.to} to={link.to}>{link.label}</Link>
              ))}
            </div>
          </nav>
        </div>

        <div className="footer-legal">
          <span>© {year} The Novita Group Pty Ltd. Built for solo builders.</span>
          <span>Secrets are masked and never stored raw. Reports live behind a private link.</span>
        </div>
      </div>
    </footer>
  );
}
