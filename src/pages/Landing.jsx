import { useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight, CircleCheck, CircleX, Database, Eye, FileCode2, Info, KeyRound, LockKeyhole, Scale, ShieldCheck, Webhook,
} from 'lucide-react';
import Scanner from '../components/Scanner.jsx';
import SpecimenCard from '../components/SpecimenCard.jsx';
import FindingCard from '../components/FindingCard.jsx';

const CHECKS = [
  {
    id: 'auth',
    number: '01',
    tone: 'teal',
    icon: LockKeyhole,
    name: 'Access & auth',
    lead: 'Open routes, missing checks, and access rules that let the wrong person in, or let the right person reach someone else’s data.',
    items: [
      'Open account, user, order, and admin API paths (live)',
      'CORS that reflects any website while allowing credentials (live)',
      'Auth cookies missing HttpOnly, Secure, or SameSite (live)',
      'Missing rate-limit headers on API responses (live)',
      'Route handlers with no session or token check (repo)',
      'Server Actions and Server Component loaders with no auth check (repo)',
      'Cron and job routes that don’t verify CRON_SECRET or a Bearer token (repo)',
      'IDOR: authenticated handlers keyed by a request id with no owner or tenant scope (repo)',
      'Supabase tables missing Row Level Security, always-true policies, and public storage buckets (repo)',
      'Firestore and Storage rules left open, in test mode, sign-in-only, or missing ownership checks (repo)',
      'Handlers that trust role, price, credits, or owner ids from the request body (repo)',
    ],
    scope: 'Live URL + Repo',
  },
  {
    id: 'keys',
    number: '02',
    tone: 'amber',
    icon: KeyRound,
    name: 'Secrets & history',
    lead: 'Secrets committed in your code, hiding in Git history, or baked into the JavaScript you ship to every visitor, plus weak secret fallbacks and leftover local files.',
    items: [
      'Stripe, OpenAI, Anthropic, AWS, Supabase, GitHub, Slack, Google, and more key formats',
      'Database and Redis connection strings with passwords',
      'Private keys, JWTs, and hardcoded passwords in source',
      'Hardcoded fallbacks like process.env.JWT_SECRET || "dev-secret"',
      'Server secrets behind public env prefixes like NEXT_PUBLIC_ or VITE_, and committed .env files',
      'Live keys in page code, JS and CSS bundles, public source maps, plus open .env and .git files (live)',
      'Secrets in Git history, leftover .DS_Store / SQLite dumps, leaked agent & MCP editor configs, and a weak .gitignore (repo)',
    ],
    scope: 'Live URL + Repo',
  },
  {
    id: 'exposure',
    number: '03',
    tone: 'sky',
    icon: Eye,
    name: 'Public exposure',
    lead: 'What your live site tells strangers for free: missing security headers, open API docs, an introspectable GraphQL schema, debug paths, backups, and chatty health endpoints.',
    items: [
      'Missing or weak CSP, HSTS, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy',
      'Public OpenAPI/Swagger specs and API documentation pages',
      'GraphQL introspection left open in production (read-only GET query)',
      'Debug, profiler, and actuator endpoints leaking config or env',
      'Downloadable SQL dumps, backup archives, and old .env files',
      'Health/status endpoints that reveal versions, config, or host details',
      'Honest “skipped” note on repo scans, as these checks need a live URL',
    ],
    scope: 'Live URL only',
  },
  {
    id: 'code',
    number: '04',
    tone: 'plum',
    icon: FileCode2,
    name: 'Risky code & dependencies',
    lead: 'Patterns that turn a small bug into a breach, such as raw SQL built from strings, unsafe execution, unvalidated uploads, weakened builds, plus known CVEs and typosquats in your lockfile.',
    items: [
      'Raw SQL built by string interpolation, concatenation, or $queryRawUnsafe',
      'eval, new Function, string timers, and interpolated shell commands',
      'Server-side fetches of request-supplied URLs (SSRF) and weak password hashing',
      'Unbounded DELETE/UPDATE without WHERE, TRUNCATE, and Prisma/Mongoose empty-filter deletes',
      'Upload handlers with no size cap, type allowlist, or magic-byte check; uploads written to public folders',
      'dangerouslySetInnerHTML and DOM XSS sinks fed by request, DB, LLM, or message content',
      'Build configs ignoring type/lint errors, wildcard image hosts, SVG allowed, or public source maps',
      'Open redirects from unvalidated redirect parameters',
      'Lockfile CVEs from OSV, typosquat package names, and packages the registry cannot resolve (repo)',
    ],
    scope: 'Repo only',
  },
  {
    id: 'database',
    number: '05',
    tone: 'indigo',
    icon: Database,
    name: 'Missing indexes',
    kind: 'Hygiene',
    lead: 'Database hygiene, not a leak or security issue. Foreign keys with no covering index are fine with fifty rows and a full table scan when launch traffic arrives.',
    items: [
      'Prisma schema models and relations',
      'CREATE TABLE and ALTER TABLE … REFERENCES in SQL migrations',
      'Drizzle pgTable definitions',
      'Single-column, composite, and prefix index coverage',
      'An honest “skipped” note when no schema is found',
      'Raw SQL findings now live under Risky code & dependencies',
    ],
    scope: 'Repo only',
  },
  {
    id: 'forms',
    number: '06',
    tone: 'rust',
    icon: Webhook,
    name: 'Forms, webhooks & email',
    lead: 'Silent form failures, missing API routes, leftover dev URLs, unverified or non-idempotent webhooks, and email DNS records that let anyone spoof your domain.',
    items: [
      'fetch requests that show success without checking response.ok',
      'Unchecked Supabase and Resend error objects, and empty catch blocks',
      'Webhook handlers with no signature check, JSON parsed before verifying, or no replay/idempotency guard',
      'Webhook event tables without a unique constraint on the provider event id (Prisma, SQL, Drizzle)',
      'Form actions and fetch calls that target an /api route that does not exist (repo)',
      'Leftover localhost, 127.0.0.1, and 0.0.0.0 URLs in production code (repo)',
      'Live submit targets that 404, refuse the method, or throw (read-only probe)',
      'Missing or permissive SPF, DMARC, and MX email DNS records (live)',
    ],
    scope: 'Live URL + Repo',
  },
];

const SAMPLE_FINDING = {
  id: 'sample-forms-ok',
  category: 'forms',
  severity: 'high',
  title: 'Your form says “sent” even when the request fails',
  what: 'In `components/WaitlistForm.tsx:14`, the form sends a POST request and then shows a success state without ever checking `response.ok`. A 400, 401, 422, or 500 all look like success to this code.',
  why: 'A failed save, an expired token, or a rejected validation still tells the visitor “you’re in.” They never hear from you, and you never see the lead.',
  fix: 'Check `response.ok` before showing success, and show an error state when the request fails.',
  fixCode: `const res = await fetch("/api/waitlist", {\n  method: "POST",\n  headers: { "Content-Type": "application/json" },\n  body: JSON.stringify({ email }),\n});\n\nif (!res.ok) {\n  setError("Something went wrong. Please try again.");\n  return;\n}\n\nsetSent(true);`,
  fixLanguage: 'tsx',
  evidence: {
    file: 'components/WaitlistForm.tsx',
    line: 14,
    snippet: 'await fetch("/api/waitlist", { method: "POST", body: JSON.stringify({ email }) });\nsetSent(true);',
  },
  confidence: 'high',
  severityNote: 'High severity: a serious breach or outage is likely if this ships. Fix it before launch.',
  blastRadius: 'Real signups or messages can fail silently. Visitors believe they succeeded, and you never receive their details, so the loss is invisible until someone complains.',
  playbook: [
    'Check response.ok before showing the success state.',
    'Show a clear error message when the request fails or throws, and reset the button for another try.',
    'Submit a fake email while the API is down and confirm the form shows an error instead of “You’re in.”',
  ],
  fixPrompt: 'Fix only this NLeaks finding in components/WaitlistForm.tsx around line 14. Check response.ok after the fetch and show an error message when the request fails; keep the existing markup and styles. Do not refactor unrelated code. Verify by blocking /api/waitlist and confirming the form shows an error instead of the success message.',
};

const SAFE_POINTS = [
  {
    title: 'Read-only, always.',
    text: 'We send GET, HEAD, and OPTIONS only: never a login, never a form submission, never a write, and never an exploit attempt. GraphQL introspection is a read-only GET query.',
  },
  {
    title: 'Kept off your private network.',
    text: 'Local and private IP ranges are refused before we connect, including after redirects.',
  },
  {
    title: 'Secrets stay masked.',
    text: 'Reports keep a short prefix and suffix so you can recognise a key, never the whole value.',
  },
  {
    title: 'Private by link.',
    text: 'No account, no email. Your report lives behind an unguessable URL you can share or export.',
  },
];

const LIMITS = [
  {
    title: 'Not a penetration test.',
    text: 'A clean report means these specific checks found nothing, not that your app can’t be broken. NLeaks runs read-only checks and does not try to exploit findings.',
  },
  {
    title: 'Each scan has a different view.',
    text: 'Live scans only see what’s public: headers, docs, GraphQL, debug paths, bundles, forms, and DNS. Repo scans read code and lockfiles: handlers, RLS, indexes, uploads, and webhooks. Run both for the full picture.',
  },
  {
    title: 'History and dependencies have limits.',
    text: 'Git-history checks read loose objects and reflogs from a .zip containing .git; packed history is reported, not unpacked. Dependency lookups use the npm registry and OSV.',
  },
  {
    title: 'Static code checks are heuristics.',
    text: 'A “no auth check here” finding means we didn’t see one. Firestore and Storage rules are read from the files in your repo, not from the Firebase emulator or live deployed rules. Confirm findings in the file, the way you would a good code review comment.',
  },
  {
    title: 'Some sites block robots.',
    text: 'If NLeaks can’t load your pages, the report says the check didn’t run instead of pretending it passed.',
  },
];

export default function Landing() {
  useEffect(() => {
    document.title = 'NLeaks, self-hosted v0.1.0 available now, hosted beta waitlist open';
  }, []);

  return (
    <>
      <Hero />
      <ChecksSection />
      <HowSection />
      <AnatomySection />
      <TrustSection />
    </>
  );
}

function Hero() {
  return (
    <section className="hero" id="top">
      <div className="container hero-grid">
        <div className="hero-copy">
          <p className="eyebrow"><span className="eyebrow-dot" aria-hidden="true" />Pre-launch auditor for solo builders</p>
          <h1>Find what’s leaking <em>before</em> launch day.</h1>
          <p className="hero-lede">
            Point NLeaks at your live site or repo. It runs five read-only security checks: broken auth and access rules,
            leaked keys and history secrets, public exposure like missing headers or open docs, risky code and dependencies,
            and forms or webhooks that fail in silence. Plus one database-hygiene check for missing indexes. Every finding
            is explained in plain English with a suggested fix. It is not a penetration test; live checks send GET, HEAD,
            and OPTIONS only and never try to exploit findings.
          </p>
          <p className="hero-status">
            Self-hosted v0.1.0 is available now. The hosted beta is coming soon, and the waitlist is open.{' '}
            <a href="https://tally.so/r/Z9l96v" target="_blank" rel="noopener noreferrer">Join the hosted beta waitlist</a>
            {' '}or{' '}
            <a href="https://github.com/delloop-lab/nleaks/releases/tag/v0.1.0" target="_blank" rel="noopener noreferrer">get v0.1.0 on GitHub</a>.
          </p>
          <p className="hero-contact">
            Prefer email? Want an early hosted-beta invite? Write to{' '}
            <a href="mailto:lou@novitagroup.com">lou@novitagroup.com</a>.
          </p>
          <div id="scan" className="scan-anchor">
            <Scanner />
          </div>
        </div>
        <SpecimenCard />
      </div>
    </section>
  );
}

function ChecksSection() {
  return (
    <section className="section checks" id="checks">
      <div className="container">
        <div className="section-head">
          <div className="section-head-copy">
            <p className="eyebrow"><span className="eyebrow-dot" aria-hidden="true" />01 · What we check</p>
            <h2 className="display">Five security checks.<br /><em>One database-hygiene check.</em></h2>
          </div>
          <p className="section-lede">
            No dashboard to learn, no 80-page PDF. NLeaks runs focused, read-only checks and only flags what it can back
            up with evidence: the file, the line, or the live response. Five checks are security checks; missing indexes
            is database hygiene, not a leak or security issue, just a query that gets painful as data grows.
          </p>
        </div>

        <p className="section-note">
          Live checks only send GET, HEAD, and OPTIONS. They never log in, submit forms, or exploit findings, and NLeaks
          is not a penetration test.
        </p>

        <div className="checks-grid">
          {CHECKS.map((check) => {
            const Icon = check.icon;
            return (
              <article key={check.id} id={`check-${check.id}`} className={`check-card tone-${check.tone}`}>
                <div className="check-top">
                  <span className="check-icon"><Icon size={22} aria-hidden="true" /></span>
                  <span className="check-number" aria-hidden="true">{check.number}</span>
                </div>
                <h3>
                  {check.name}
                  {check.kind ? <span className="check-kind">{check.kind}</span> : null}
                </h3>
                <p className="check-lead">{check.lead}</p>
                <ul className="check-list">
                  {check.items.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
                <div className="check-foot">
                  <span className="check-scope-label">Checked in</span>
                  <span className="check-scope">{check.scope}</span>
                </div>
              </article>
            );
          })}
        </div>
      </div>
    </section>
  );
}

function HowSection() {
  return (
    <section className="how" id="how">
      <div className="container">
        <div className="how-head">
          <div>
            <p className="eyebrow eyebrow-onDark"><span className="eyebrow-dot" aria-hidden="true" />02 · How it works</p>
            <h2 className="display">Point. Wait. <em>Fix.</em></h2>
          </div>
          <img src="/long_logo.png" alt="NLeaks pre-launch auditor" className="how-logo" width="1728" height="576" />
        </div>

        <ol className="how-steps">
          <li className="how-step">
            <span className="how-num" aria-hidden="true">01</span>
            <h3>Point it at your launch</h3>
            <p>
              Paste your live URL or a public GitHub repo link, or drop in a .zip of your code. No account, no install,
              no SDK to add to your app.
            </p>
          </li>
          <li className="how-step">
            <span className="how-num" aria-hidden="true">02</span>
            <h3>It looks without touching a thing</h3>
            <p>
              From the outside, NLeaks sends plain <code className="inline-chip">GET</code>, <code className="inline-chip">HEAD</code>, and{' '}
              <code className="inline-chip">OPTIONS</code> requests and reads your public pages and bundles. From a repo, it reads the
              code. It never logs in, never submits a form, and never writes.
            </p>
          </li>
          <li className="how-step">
            <span className="how-num" aria-hidden="true">03</span>
            <h3>You get a fix list, not a lecture</h3>
            <p>
              One verdict, then findings sorted by severity. Each one tells you what we found, why it matters, and a
              suggested fix, with the file, the line, and code you can review and test.
            </p>
          </li>
        </ol>

        <p className="how-foot">
          <span className="how-foot-mark" aria-hidden="true">※</span>
          <span>
            Live URL scans cover the outside: auth probes, unsafe CORS, cookie flags, rate-limit headers, security headers,
            public API docs, GraphQL introspection, exposed debug and backup paths, chatty health endpoints, keys in public
            bundles, source maps, and live forms with email DNS. Repo scans go deeper: handlers, Server Actions and RSC
            loaders, ownership/IDOR, cron routes, Supabase RLS and storage policies, Firebase Firestore and Storage rules, request-body trust, Git history, lockfile CVEs,
            raw SQL and unsafe code patterns, uploads, XSS sinks, build configs, database indexes, webhook idempotency, and
            forms. Either way, the whole report reads in about a minute.
          </span>
        </p>
      </div>
    </section>
  );
}

function AnatomySection() {
  return (
    <section className="section anatomy" id="report">
      <div className="container anatomy-grid">
        <div className="anatomy-copy">
          <p className="eyebrow"><span className="eyebrow-dot" aria-hidden="true" />03 · The report</p>
          <h2 className="display">Every finding tells you <em>what to fix.</em></h2>
          <p className="anatomy-lede">
            No severity scores to decode, no “could be an issue” hedging. Each finding explains the risk in plain English:
            what breaks, who is affected, and suggested steps to address it.
          </p>

          <ol className="anatomy-points">
            <li>
              <span className="anatomy-idx" aria-hidden="true">1</span>
              <div>
                <h3>Severity and blast radius</h3>
                <p>What the severity means in practice, and who gets hurt if this ships: customers, money, or every account.</p>
              </div>
            </li>
            <li>
              <span className="anatomy-idx" aria-hidden="true">2</span>
              <div>
                <h3>What we found and why it matters</h3>
                <p>The file, the line, and the exact code or response that gave it away. Secrets arrive masked.</p>
              </div>
            </li>
            <li>
              <span className="anatomy-idx" aria-hidden="true">3</span>
              <div>
                <h3>Fix it in 3 steps, with a starting prompt for your AI editor</h3>
                <p>
                  A short playbook, a code snippet for your stack, and a scoped Fix Prompt for Cursor, Claude Code, or
                  OpenCode. The prompt is a starting point, not a guarantee: review the diff and test it, because the
                  same agent that wrote the bug can repeat it.
                </p>
              </div>
            </li>
          </ol>

          <div className="anatomy-actions">
            <Link to="/demo" className="btn btn-ink">
              Open the full sample report
              <ArrowRight size={16} aria-hidden="true" />
            </Link>
            <p>16 findings across five security checks plus one database-hygiene check. Export the whole report as a polished PDF handoff for a developer or AI coder, or as Markdown.</p>
          </div>
        </div>

        <div className="anatomy-finding">
          <p className="anatomy-caption">
            <FileCode2 size={14} aria-hidden="true" />
            A real finding card, pulled straight from the sample report.
          </p>
          <FindingCard
            finding={SAMPLE_FINDING}
            category={{ id: 'forms', number: '06', name: 'Forms, webhooks & email' }}
          />
        </div>
      </div>
    </section>
  );
}

function TrustSection() {
  return (
    <section className="section trust" id="trust">
      <div className="container">
        <div className="section-head">
          <div className="section-head-copy">
            <p className="eyebrow"><span className="eyebrow-dot" aria-hidden="true" />04 · Honest by design</p>
            <h2 className="display">Boring where it counts.<br /><em>Honest about the rest.</em></h2>
          </div>
          <p className="section-lede">
            A scanner you point at your own launch has to be careful and straight with you. Here is exactly what NLeaks
            does, and what it can’t.
          </p>
        </div>

        <div className="trust-grid">
          <article className="trust-card trust-safe">
            <div className="trust-card-head">
              <span className="trust-icon"><ShieldCheck size={22} aria-hidden="true" /></span>
              <h3>Built to be safe to point at anything</h3>
            </div>
            <ul className="trust-list">
              {SAFE_POINTS.map((point) => (
                <li key={point.title}>
                  <CircleCheck size={19} aria-hidden="true" className="trust-list-icon" />
                  <span><strong>{point.title}</strong> {point.text}</span>
                </li>
              ))}
            </ul>
          </article>

          <article className="trust-card trust-limits">
            <div className="trust-card-head">
              <span className="trust-icon"><Scale size={22} aria-hidden="true" /></span>
              <h3>What it is not</h3>
            </div>
            <ul className="trust-list">
              {LIMITS.map((limit) => (
                <li key={limit.title}>
                  <CircleX size={19} aria-hidden="true" className="trust-list-icon" />
                  <span><strong>{limit.title}</strong> {limit.text}</span>
                </li>
              ))}
            </ul>
          </article>
        </div>

        <p className="trust-note">
          <Info size={15} aria-hidden="true" />
          Built for the launches that don’t have a security team: solo builders, indie hackers, and small teams shipping fast.
        </p>
      </div>
    </section>
  );
}
