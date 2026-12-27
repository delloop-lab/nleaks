import AdmZip from 'adm-zip';

// Fake credentials assembled at runtime so this file never looks like a real leak.
export const STRIPE_RAW = ['sk', 'live', '51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz1234567890abcdef'].join('_');
export const STRIPE_MIDDLE = '51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz';

/** Source files for a small Next.js repo with one real problem per check. */
export function leakyRepoFiles() {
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

/** Build a .zip archive (in memory) from a { path: text } map, optionally under a top-level folder. */
export function buildZip(files, rootFolder = '') {
  const zip = new AdmZip();
  for (const [name, text] of Object.entries(files)) {
    const entry = rootFolder ? `${rootFolder}/${name}` : name;
    zip.addFile(entry, Buffer.from(text, 'utf8'));
  }
  return zip.toBuffer();
}

/** The leaky fixture as a GitHub-style zip with a single top-level folder. */
export function buildLeakyZip() {
  return buildZip(leakyRepoFiles(), 'notes-app');
}
