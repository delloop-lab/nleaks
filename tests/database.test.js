import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeDrizzleFile,
  analyzePrismaFile,
  analyzeSqlFiles,
  findTablesWithoutRls,
  indexCovers,
  isSupabaseRepo,
  scanDatabaseForFiles,
} from '../server/scanner/database.js';
import { createRepo } from '../server/scanner/repo.js';

function repoFiles(map) {
  return createRepo(Object.entries(map).map(([path, text]) => ({ path, text }))).files;
}

function fileOf(map, path) {
  return repoFiles(map).find((file) => file.path === path);
}

const SINGLE_LINE_PRISMA = `datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

model User { id String @id @default(cuid()) email String @unique }

model Post {
  id       String @id @default(cuid())
  title    String
  authorId String
  author   User   @relation(fields: [authorId], references: [id])
}
`;

test('Prisma: single-line and multi-line models are both parsed; unindexed FK is flagged', () => {
  const file = fileOf({ 'prisma/schema.prisma': SINGLE_LINE_PRISMA }, 'prisma/schema.prisma');
  const { findings, stats } = analyzePrismaFile(file);

  assert.equal(stats.models, 2);
  assert.equal(stats.provider, 'postgresql');
  assert.equal(stats.foreignKeys, 1);
  assert.equal(stats.covered, 0);
  assert.equal(findings.length, 1);

  const [finding] = findings;
  assert.equal(finding.category, 'database');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.confidence, 'high');
  assert.equal(finding.title, 'Post.authorId has no database index');
  assert.equal(finding.evidence.file, 'prisma/schema.prisma');
  assert.equal(finding.evidence.line, 11);
  assert.equal(finding.evidence.snippet, 'authorId String');
  assert.match(finding.fixCode, /@@index\(\[authorId\]\)/);
  assert.match(finding.what, /Post\.authorId/);
});

test('Prisma: a covering @@index or @@unique silences the finding', () => {
  const indexed = SINGLE_LINE_PRISMA.replace(
    '  author   User   @relation(fields: [authorId], references: [id])\n}',
    '  author   User   @relation(fields: [authorId], references: [id])\n\n  @@index([authorId])\n}',
  );
  const file = fileOf({ 'prisma/schema.prisma': indexed }, 'prisma/schema.prisma');
  const { findings, stats } = analyzePrismaFile(file);
  assert.equal(stats.models, 2);
  assert.equal(stats.foreignKeys, 1);
  assert.equal(stats.covered, 1);
  assert.deepEqual(findings, []);

  const unique = SINGLE_LINE_PRISMA.replace('  authorId String\n', '  authorId String @unique\n');
  const uniqueFile = fileOf({ 'prisma/schema.prisma': unique }, 'prisma/schema.prisma');
  assert.deepEqual(analyzePrismaFile(uniqueFile).findings, []);
});

test('Prisma: compound foreign keys need an index that starts with the FK columns', () => {
  const schema = `datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

model Membership {
  id      String @id @default(cuid())
  orgId   String
  userId  String
  org     Org    @relation(fields: [orgId], references: [id])
  user    User   @relation(fields: [userId], references: [id])

  @@unique([userId, orgId])
}
`;
  const file = fileOf({ 'prisma/schema.prisma': schema }, 'prisma/schema.prisma');
  const { findings, stats } = analyzePrismaFile(file);
  // orgId is not covered by an index starting with it; userId is covered by @@unique([userId, orgId]).
  assert.equal(stats.foreignKeys, 2);
  assert.equal(stats.covered, 1);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].title, 'Membership.orgId has no database index');
  assert.equal(indexCovers(['orgId'], ['userId', 'orgId']), false);
  assert.equal(indexCovers(['userId'], ['userId', 'orgId']), true);
});

test('Prisma: MySQL is skipped because it indexes foreign keys itself', () => {
  const schema = SINGLE_LINE_PRISMA.replace('provider = "postgresql"', 'provider = "mysql"');
  const file = fileOf({ 'prisma/schema.prisma': schema }, 'prisma/schema.prisma');
  const { findings, stats } = analyzePrismaFile(file);
  assert.equal(stats.skippedProvider, true);
  assert.deepEqual(findings, []);
});

test('SQL migrations: a foreign key with no covering index is flagged', () => {
  const files = repoFiles({
    'supabase/migrations/001_init.sql': `create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references public.users(id),
  total integer not null
);
`,
  });
  const result = scanDatabaseForFiles(files);
  assert.deepEqual(result.stats.sources, ['SQL migrations']);
  assert.equal(result.stats.tables, 1);
  assert.equal(result.stats.foreignKeys, 1);
  assert.equal(result.stats.covered, 0);
  assert.equal(result.findings.length, 1);
  const [finding] = result.findings;
  assert.equal(finding.title, 'orders.user_id has no database index');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.evidence.file, 'supabase/migrations/001_init.sql');
  assert.match(finding.fixCode, /CREATE INDEX "orders_user_id_idx"/);
  assert.match(finding.fixCode, /ON "orders" \("user_id"\)/);
});

test('SQL migrations: a covering index clears the finding', () => {
  const files = repoFiles({
    'supabase/migrations/001_init.sql': `create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references public.users(id),
  total integer not null
);

create index orders_user_id_idx on public.orders (user_id);
`,
  });
  const result = scanDatabaseForFiles(files);
  assert.equal(result.stats.foreignKeys, 1);
  assert.equal(result.stats.covered, 1);
  assert.deepEqual(result.findings, []);

  const sql = analyzeSqlFiles(files.filter((file) => file.kind === 'sql'));
  const table = sql.tables.get([...sql.tables.keys()][0]);
  assert.equal(table.fks.length, 1);
  assert.deepEqual(table.fks[0].cols, ['user_id']);
  assert.equal(table.indexes.some((index) => indexCovers(['user_id'], index.cols)), true);
});

test('SQL migrations: RLS state is detected from ENABLE ROW LEVEL SECURITY', () => {
  const withoutRls = analyzeSqlFiles([
    {
      path: 'supabase/migrations/001_init.sql',
      text: 'create table public.notes (\n  id uuid primary key,\n  user_id uuid\n);\n',
    },
  ]);
  const missing = findTablesWithoutRls(withoutRls);
  assert.equal(missing.length, 1);
  assert.equal(missing[0].name, 'notes');
  assert.equal(missing[0].file, 'supabase/migrations/001_init.sql');

  const withRls = analyzeSqlFiles([
    {
      path: 'supabase/migrations/001_init.sql',
      text: 'create table public.notes (\n  id uuid primary key,\n  user_id uuid\n);\nalter table public.notes enable row level security;\n',
    },
  ]);
  assert.deepEqual(findTablesWithoutRls(withRls), []);
});

test('Drizzle: pgTable foreign keys without an index are flagged, indexes in the third argument clear them', () => {
  const base = `import { pgTable, uuid, text } from "drizzle-orm/pg-core";

export const posts = pgTable("posts", {
  id: uuid("id").primaryKey(),
  authorId: uuid("author_id").references(() => users.id),
});
`;
  const file = fileOf({ 'db/schema.ts': base }, 'db/schema.ts');
  const { findings, stats } = analyzeDrizzleFile(file);
  assert.equal(stats.tables, 1);
  assert.equal(stats.foreignKeys, 1);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].title, 'posts.author_id has no database index');

  const indexed = `import { pgTable, uuid, index } from "drizzle-orm/pg-core";

export const posts = pgTable("posts", {
  id: uuid("id").primaryKey(),
  authorId: uuid("author_id").references(() => users.id),
}, (table) => [
  index("posts_author_id_idx").on(table.authorId),
]);
`;
  const indexedFile = fileOf({ 'db/schema.ts': indexed }, 'db/schema.ts');
  const cleared = analyzeDrizzleFile(indexedFile);
  assert.equal(cleared.stats.foreignKeys, 1);
  assert.equal(cleared.stats.covered, 1);
  assert.deepEqual(cleared.findings, []);
});

test('Prisma takes precedence over SQL; no schema files produces an honest skipped reason', () => {
  const files = repoFiles({
    'prisma/schema.prisma': SINGLE_LINE_PRISMA,
    'supabase/migrations/001_init.sql': 'create table public.orders (\n  id uuid primary key,\n  user_id uuid references public.users(id)\n);\n',
  });
  const result = scanDatabaseForFiles(files);
  assert.deepEqual(result.stats.sources, ['Prisma schema']);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].title, 'Post.authorId has no database index');

  const empty = scanDatabaseForFiles(repoFiles({ 'src/index.ts': 'export const hello = "world";\n' }));
  assert.deepEqual(empty.findings, []);
  assert.deepEqual(empty.stats.sources, []);
  assert.match(empty.stats.skippedReason, /No Prisma schema, SQL migrations, or Drizzle/);
});

test('Supabase repos are recognised by dependency, config, or client usage', () => {
  assert.equal(
    isSupabaseRepo(repoFiles({ 'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } }) })),
    true,
  );
  assert.equal(isSupabaseRepo(repoFiles({ 'supabase/config.toml': 'project_id = "demo"\n' })), true);
  assert.equal(
    isSupabaseRepo(repoFiles({ 'lib/supabase.ts': 'import { createClient } from "@supabase/supabase-js";\nexport const supabase = createClient(url, key);\n' })),
    true,
  );
  assert.equal(isSupabaseRepo(repoFiles({ 'package.json': JSON.stringify({ dependencies: { next: '15.0.0' } }) })), false);
});
