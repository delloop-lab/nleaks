import { Link, useLocation } from 'react-router-dom';
import { ArrowUpRight } from 'lucide-react';

const NAV = [
  { label: 'What we check', to: '/#checks' },
  { label: 'How it works', to: '/#how' },
  { label: 'Limits', to: '/#trust' },
  { label: 'Sample report', to: '/demo' },
];

export default function SiteHeader() {
  const { pathname } = useLocation();

  return (
    <header className="site-header">
      <div className="container header-inner">
        <Link to="/" className="brand" aria-label="NLeaks home — beta">
          <img
            src="/logo.png"
            alt=""
            className="brand-logo"
            width="1655"
            height="608"
          />
          <span className="beta-badge">BETA</span>
        </Link>

        <nav className="site-nav" aria-label="Primary">
          {NAV.map((item) => (
            <Link
              key={item.to}
              to={item.to}
              className={`nav-link${item.to === '/demo' && pathname === '/demo' ? ' is-active' : ''}`}
            >
              {item.label}
            </Link>
          ))}
        </nav>

        <Link to="/#scan" className="btn btn-ink btn-sm header-cta">
          Run a scan
          <ArrowUpRight size={15} aria-hidden="true" />
        </Link>
      </div>
    </header>
  );
}
