// Synthetic benchmark cases for NLeaks.
//
// Each case is a small file map wrapped into a .zip at runtime. Expected findings
// describe the issues intentionally planted in that case. Any extra finding is
// counted as a false positive for the benchmark; any missed expectation is counted
// as a miss. These cases are a deterministic baseline, not independent validation.

const STRIPE_RAW = ['sk', 'live', '51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz1234567890abcdef'].join('_');

const COMPLETE_GITIGNORE = '.env\n.env.*\n!.env.example\nnode_modules/\n.DS_Store\n*.sqlite\n*.db\n';

function vulnerableNextjsNotes() {
  return {
    'package.json': JSON.stringify(
      {
        name: 'notes-app',
        private: true,
        dependencies: {
          '@prisma/client': '^6.0.0',
          '@supabase/supabase-js': '^2.0.0',
          next: '15.0.0',
          stripe: '^17.0.0',
        },
      },
      null,
      2,
    ),
    'prisma/schema.prisma': `generator client {
  provider = "prisma-client-js"
}

datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

model User {
  id    String @id @default(cuid())
  email String @unique
  notes Note[]
}

model Note {
  id       String @id @default(cuid())
  title    String
  authorId String
  author   User   @relation(fields: [authorId], references: [id])
}
`,
    'app/api/contact/route.ts': `import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const data = await request.json();
  if (!data?.email) {
    return NextResponse.json({ error: "Email is required" }, { status: 400 });
  }
  console.log("new contact", data.email);
  return NextResponse.json({ ok: true });
}
`,
    'app/api/notes/route.ts': `import { prisma } from "@/lib/prisma";

export async function GET() {
  const notes = await prisma.note.findMany();
  return Response.json(notes);
}
`,
    'lib/stripe.ts': `export const stripeKey = "${STRIPE_RAW}";\n`,
    'components/ContactForm.tsx': `"use client";
import { useState } from "react";

export default function ContactForm() {
  const [sent, setSent] = useState(false);

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    await fetch("/api/contact", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.co" }),
    });
    setSent(true);
  }

  return (
    <form onSubmit={handleSubmit}>
      <input name="email" type="email" required />
      <button type="submit">{sent ? "Sent" : "Send"}</button>
    </form>
  );
}
`,
    'app/api/webhooks/stripe/route.ts': `import { NextResponse } from "next/server";

export async function POST(req: Request) {
  const event = JSON.parse(await req.text());
  if (event.type === "checkout.session.completed") {
    console.log("paid", event.data.object.id);
  }
  return NextResponse.json({ received: true });
}
`,
    'supabase/migrations/001_init.sql': `create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id),
  body text not null
);
`,
  };
}

function vulnerableExpressShop() {
  return {
    'package.json': JSON.stringify(
      {
        name: 'express-shop',
        private: true,
        dependencies: { express: '^4.21.2', pg: '^8.13.0' },
      },
      null,
      2,
    ),
    '.gitignore': COMPLETE_GITIGNORE,
    'server/app.js': `import express from "express";
import { pool } from "./db.js";
import crypto from "node:crypto";

const app = express();

app.get("/api/search", async (req, res) => {
  const q = String(req.query.q ?? "");
  const result = await pool.query(\`SELECT * FROM products WHERE name ILIKE '%\${q}%'\`);
  res.json(result.rows);
});

export function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

app.listen(3000);
`,
    'server/config.js': 'export const jwtSecret = process.env.JWT_SECRET || "dev-secret-change-me";\n',
    'db/migrations/001_init.sql': `create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id),
  total_cents integer not null
);
`,
  };
}

function cleanNextjsNotes() {
  return {
    'package.json': JSON.stringify(
      {
        name: 'clean-notes-app',
        private: true,
        dependencies: {
          '@prisma/client': '^6.0.0',
          '@supabase/supabase-js': '^2.0.0',
          next: '15.0.0',
          react: '19.0.0',
          'react-dom': '19.0.0',
          stripe: '^17.0.0',
        },
      },
      null,
      2,
    ),
    '.gitignore': COMPLETE_GITIGNORE,
    'middleware.ts': `import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

export async function middleware(request: NextRequest) {
  const token = await getToken({ req: request });
  if (!token) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/api/:path*"],
};
`,
    'prisma/schema.prisma': `generator client {
  provider = "prisma-client-js"
}

datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

model User {
  id    String @id @default(cuid())
  email String @unique
  notes Note[]
}

model Note {
  id       String @id @default(cuid())
  title    String
  authorId String
  author   User   @relation(fields: [authorId], references: [id])

  @@index([authorId])
}
`,
    'supabase/migrations/001_init.sql': `create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  body text not null
);

create index notes_user_id_idx on public.notes (user_id);

alter table public.notes enable row level security;

create policy "Users read their own notes" on public.notes
  for select to authenticated
  using (auth.uid() = user_id);

create policy "Users insert their own notes" on public.notes
  for insert to authenticated
  with check (auth.uid() = user_id);
`,
    'lib/prisma.ts': `import { PrismaClient } from "@prisma/client";\nexport const prisma = new PrismaClient();\n`,
    'lib/stripe.ts': `import Stripe from "stripe";\nexport const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\n`,
    'app/api/notes/route.ts': `import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export async function GET() {
  const session = await getServerSession(authOptions);
  if (!session?.user) return Response.json({ error: "Unauthorized" }, { status: 401 });
  const notes = await prisma.note.findMany({ where: { authorId: session.user.id } });
  return Response.json(notes);
}
`,
    'app/api/notes/[id]/route.ts': `import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await getServerSession(authOptions);
  if (!session?.user) return Response.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const note = await prisma.note.findFirst({ where: { id, authorId: session.user.id } });
  return Response.json(note);
}
`,
    'app/api/contact/route.ts': `import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const data = await request.json();
  if (!data?.email) {
    return NextResponse.json({ error: "Email is required" }, { status: 400 });
  }
  console.log("new contact", data.email);
  return NextResponse.json({ ok: true });
}
`,
    'components/ContactForm.tsx': `"use client";
import { useState } from "react";

export default function ContactForm() {
  const [sent, setSent] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    const res = await fetch("/api/contact", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.co" }),
    });
    if (!res.ok) {
      setError("Something went wrong. Please try again.");
      return;
    }
    setSent(true);
  }

  return (
    <form onSubmit={handleSubmit}>
      <input name="email" type="email" required />
      <button type="submit">{sent ? "Sent" : "Send"}</button>
      {error ? <p>{error}</p> : null}
    </form>
  );
}
`,
  };
}

function cleanViteLanding() {
  return {
    'package.json': JSON.stringify(
      {
        name: 'clean-vite-landing',
        private: true,
        type: 'module',
        scripts: { dev: 'vite', build: 'vite build' },
        dependencies: {
          '@vitejs/plugin-react': '^4.3.4',
          react: '^19.0.0',
          'react-dom': '^19.0.0',
          vite: '^6.0.7',
        },
      },
      null,
      2,
    ),
    '.gitignore': COMPLETE_GITIGNORE,
    'index.html': `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Clean Vite Landing</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.jsx"></script>
  </body>
</html>
`,
    'src/main.jsx': `import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";

createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
`,
    'src/App.jsx': `export default function App() {
  return (
    <main>
      <h1>Clean Vite Landing</h1>
      <p>No secrets, no open routes, no risky dependencies.</p>
    </main>
  );
}
`,
  };
}

export const cases = [
  {
    id: 'vulnerable-nextjs-notes',
    label: 'Vulnerable Next.js notes app',
    description: 'Leaked Stripe key, missing auth and RLS, missing FK index, unsigned webhook, unchecked form fetch.',
    files: vulnerableNextjsNotes(),
    expected: [
      { category: 'keys', match: /Stripe live secret key is hardcoded/i },
      { category: 'auth', match: /GET \/api\/notes does not check who is asking/i },
      { category: 'auth', match: /Public table .*notes.* has no Row Level Security/i },
      { category: 'database', match: /Note\.authorId has no database index/i },
      { category: 'forms', match: /webhook accepts requests from anyone/i },
      { category: 'forms', match: /says .*sent.* even when the request fails/i },
    ],
  },
  {
    id: 'vulnerable-express-shop',
    label: 'Vulnerable Express shop API',
    description: 'SQL injection, MD5 password hashing, hardcoded JWT fallback, missing FK index.',
    files: vulnerableExpressShop(),
    expected: [
      { category: 'code', match: /SQL query is built by inserting request data/i },
      { category: 'code', match: /Passwords are hashed with MD5/i },
      { category: 'keys', match: /falls back to a hardcoded jwt secret/i },
      { category: 'database', match: /orders\.user_id has no database index/i },
    ],
  },
  {
    id: 'clean-nextjs-notes',
    label: 'Clean Next.js notes app',
    description: 'Guarded routes with ownership checks, RLS, indexes, env-only secrets, checked form fetch.',
    files: cleanNextjsNotes(),
    expected: [],
  },
  {
    id: 'clean-vite-landing',
    label: 'Clean Vite landing page',
    description: 'Simple static React landing page with no backend or forms.',
    files: cleanViteLanding(),
    expected: [],
  },
];
