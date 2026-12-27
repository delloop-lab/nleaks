import { findMatching, findingBase, lineInfo, normalizePath, snippetAround, splitTopLevel } from './utils.js';

const SYSTEM_SCHEMAS = new Set(['pg_catalog', 'information_schema', 'auth', 'storage', 'realtime', 'extensions', 'graphql', 'net', 'vault', 'supabase_migrations', 'supabase_functions', 'cron', 'pgsodium', 'pgsodium_masks', 'rep_worker', 'pgbouncer']);

// ---------------------------------------------------------------------------
// SQL helpers
// ---------------------------------------------------------------------------

/** Replace SQL comments with spaces while preserving newlines and offsets. */
export function maskSqlComments(sql) {
  let out = '';
  let i = 0;
  const len = sql.length;
  while (i < len) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let j = i + 1;
      while (j < len) {
        if (sql[j] === quote) {
          if (sql[j + 1] === quote) {
            j += 2;
            continue;
          }
          break;
        }
        if (sql[j] === '\\' && quote === "'") {
          j += 2;
          continue;
        }
        j += 1;
      }
      out += sql.slice(i, Math.min(len, j + 1));
      i = j + 1;
      continue;
    }
    if (ch === '-' && next === '-') {
      let j = sql.indexOf('\n', i + 2);
      if (j === -1) j = len;
      out += ' '.repeat(j - i);
      i = j;
      continue;
    }
    if (ch === '/' && next === '*') {
      let j = sql.indexOf('*/', i + 2);
      if (j === -1) j = len;
      else j += 2;
      out += sql.slice(i, j).replace(/[^\n]/g, ' ');
      i = j;
      continue;
    }
    if (ch === '$') {
      const tagMatch = sql.slice(i).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        let j = sql.indexOf(tag, i + tag.length);
        if (j === -1) j = len - tag.length;
        j += tag.length;
        out += sql.slice(i, j);
        i = j;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

export function splitSqlStatements(sql) {
  const cleaned = maskSqlComments(sql);
  const statements = [];
  let start = 0;
  let i = 0;
  const len = cleaned.length;
  while (i <= len) {
    const ch = cleaned[i];
    if (i === len || ch === ';') {
      const slice = cleaned.slice(start, i);
      const leading = slice.search(/\S/);
      if (leading !== -1) {
        const trimmed = slice.trim();
        statements.push({ text: trimmed, offset: start + leading });
      }
      start = i + 1;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i += 1;
      while (i < len) {
        if (cleaned[i] === quote) {
          if (cleaned[i + 1] === quote) {
            i += 2;
            continue;
          }
          break;
        }
        if (cleaned[i] === '\\' && quote === "'") i += 2;
        else i += 1;
      }
      i += 1;
      continue;
    }
    if (ch === '$') {
      const tagMatch = cleaned.slice(i).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const closing = cleaned.indexOf(tag, i + tag.length);
        i = closing === -1 ? len : closing + tag.length;
        continue;
      }
    }
    i += 1;
  }
  return statements;
}

function normIdent(raw) {
  return String(raw ?? '').trim().replace(/^[`"[]+|[`"\]]+$/g, '').replace(/""/g, '"').trim().toLowerCase();
}

function splitQualified(raw) {
  const parts = [];
  let current = '';
  let quote = null;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote) quote = null;
      current += ch;
    } else if (ch === '"' || ch === '`') {
      quote = ch;
      current += ch;
    } else if (ch === '[') {
      quote = ']';
      current += ch;
    } else if (ch === '.') {
      parts.push(normIdent(current));
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(normIdent(current));
  return parts.filter(Boolean);
}

function tableRefFromRaw(raw) {
  const parts = splitQualified(String(raw ?? '').trim());
  if (parts.length === 0) return null;
  let schema = 'public';
  let name = parts[parts.length - 1];
  if (parts.length >= 2) schema = parts[parts.length - 2];
  // Ignore table partitioning suffixes like "ONLY".
  if (name === 'only' && parts.length >= 3) {
    name = parts[parts.length - 2];
    schema = parts[parts.length - 3] ?? 'public';
  }
  if (!name) return null;
  return { schema, name, key: schema === 'public' ? name : `${schema}.${name}`, raw: parts.join('.') };
}

function parseColumnList(listText) {
  const columns = [];
  for (const part of splitTopLevel(listText, ',')) {
    const text = part.trim();
    if (!text) continue;
    // Expression indexes (lower(email), (a + b)) cannot be used as a plain FK index.
    const opMatch = text.match(/^("(?:[^"]|"")+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)\s*(.*)$/s);
    if (!opMatch) return null;
    const rest = opMatch[2].trim();
    if (rest.startsWith('(')) return null; // function call
    if (/^(?:collate\b)/i.test(rest) === false && rest && !/^(?:asc|desc|nulls|first|last|collate|varchar|text_ops|bpchar_ops|[a-z_][\w]*_ops)/i.test(rest)) {
      return null;
    }
    columns.push(normIdent(opMatch[1]));
  }
  return columns.length > 0 ? columns : null;
}

function createTableState(ref, file, line) {
  return {
    key: ref.key,
    schema: ref.schema,
    name: ref.name,
    file,
    line,
    columns: new Set(),
    fks: [],
    rls: false,
  };
}

/**
 * Parse CREATE TABLE / CREATE INDEX / ALTER TABLE statements across SQL files.
 * Returns tables with foreign keys, indexes, and RLS flags.
 */
export function analyzeSqlFiles(sqlFiles) {
  const tables = new Map();
  const indexesByTable = new Map();
  const otherStatements = [];

  const addIndex = (tableKey, cols, kind = 'index') => {
    if (!tableKey || !cols || cols.length === 0) return;
    if (!indexesByTable.has(tableKey)) indexesByTable.set(tableKey, []);
    indexesByTable.get(tableKey).push({ cols, kind });
  };

  const files = [...sqlFiles].filter((file) => !file.isTest).sort((a, b) => a.path.localeCompare(b.path));

  for (const file of files) {
    const statements = splitSqlStatements(file.text);
    const locate = (offset) => {
      const info = lineInfo(file.text, offset);
      return { line: info.line, snippet: info.text.trim().slice(0, 240) };
    };

    for (const statement of statements) {
      const text = statement.text;

      // CREATE TABLE
      let match = text.match(/^CREATE\s+(?:GLOBAL\s+|LOCAL\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)\s*\(/i);
      if (match) {
        const ref = tableRefFromRaw(match[1]);
        const openIndex = match[0].length - 1;
        const closeIndex = findMatching(text, openIndex, '(', ')');
        if (!ref || closeIndex === -1 || SYSTEM_SCHEMAS.has(ref.schema)) continue;
        const loc = locate(statement.offset);
        if (!tables.has(ref.key)) tables.set(ref.key, createTableState(ref, file.path, loc.line));
        const table = tables.get(ref.key);
        const body = text.slice(openIndex + 1, closeIndex);
        const bodyBase = openIndex + 1;

        for (const rawPart of splitTopLevel(body, ',')) {
          const part = rawPart.trim();
          if (!part) continue;
          const partOffset = statement.offset + bodyBase + body.indexOf(rawPart);
          const partInfo = lineInfo(file.text, partOffset);
          const partSnippet = partInfo.text.trim().slice(0, 240);

          // Table-level constraint
          const constraintMatch = part.match(/^(?:CONSTRAINT\s+(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)\s+)?(PRIMARY\s+KEY|UNIQUE|FOREIGN\s+KEY|CHECK|EXCLUDE|LIKE)\b([\s\S]*)$/i);
          if (constraintMatch) {
            const kind = constraintMatch[1].toUpperCase().replace(/\s+/g, ' ');
            const rest = constraintMatch[2];
            if (kind === 'PRIMARY KEY') {
              const cols = rest.match(/\(([^)]*)\)/)?.[1];
              addIndex(ref.key, parseColumnList(cols ?? ''), 'pk');
            } else if (kind === 'UNIQUE') {
              const afterNulls = rest.replace(/^NULLS\s+NOT\s+DISTINCT\s*/i, '');
              const cols = afterNulls.match(/\(([^)]*)\)/)?.[1];
              addIndex(ref.key, parseColumnList(cols ?? ''), 'unique');
            } else if (kind === 'FOREIGN KEY') {
              const cols = rest.match(/^\(([^)]*)\)/)?.[1];
              const parsed = parseColumnList(cols ?? '');
              if (parsed) {
                table.fks.push({ cols: parsed, file: file.path, line: partInfo.line, snippet: partSnippet });
              }
            }
            continue;
          }

          // Column definition
          const colMatch = part.match(/^("(?:[^"]|"")+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)\s+([\s\S]+)$/);
          if (!colMatch) continue;
          const colName = normIdent(colMatch[1]);
          const rest = colMatch[2];
          table.columns.add(colName);
          if (/\bREFERENCES\b/i.test(rest)) {
            table.fks.push({ cols: [colName], file: file.path, line: partInfo.line, snippet: partSnippet });
          }
          if (/\bPRIMARY\s+KEY\b/i.test(rest)) addIndex(ref.key, [colName], 'pk');
          if (/\bUNIQUE\b/i.test(rest)) addIndex(ref.key, [colName], 'unique');
        }

        // CREATE TABLE ... AS SELECT / PARTITION OF are skipped because they have no column list.
        continue;
      }

      // CREATE INDEX
      match = text.match(/^CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(.+?)\s+ON\s+(?:ONLY\s+)?([^\s(]+)\s*(?:USING\s+\w+\s*)?\(/is);
      if (match) {
        const ref = tableRefFromRaw(match[2]);
        const openIndex = match[0].length - 1;
        const closeIndex = findMatching(text, openIndex, '(', ')');
        if (ref && closeIndex !== -1 && !SYSTEM_SCHEMAS.has(ref.schema)) {
          const cols = parseColumnList(text.slice(openIndex + 1, closeIndex));
          addIndex(ref.key, cols, /^CREATE\s+UNIQUE\s+INDEX/i.test(text) ? 'unique' : 'index');
        }
        continue;
      }

      // ALTER TABLE
      match = text.match(/^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([^\s]+)\s+([\s\S]+)$/i);
      if (match) {
        const ref = tableRefFromRaw(match[1]);
        if (!ref || SYSTEM_SCHEMAS.has(ref.schema)) continue;
        const loc = locate(statement.offset);
        if (!tables.has(ref.key)) tables.set(ref.key, createTableState(ref, file.path, loc.line));
        const table = tables.get(ref.key);
        const actions = splitTopLevel(match[2], ',');
        const actionsBase = text.length - match[2].length;
        let searchFrom = 0;
        for (const rawAction of actions) {
          const action = rawAction.trim();
          if (!action) continue;
          const relIndex = match[2].indexOf(rawAction, searchFrom);
          searchFrom = relIndex + rawAction.length;
          const actionOffset = statement.offset + actionsBase + relIndex + rawAction.search(/\S/);
          const info = lineInfo(file.text, actionOffset);
          const snippet = info.text.trim().slice(0, 240);

          if (/^(?:ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY/i.test(action)) {
            table.rls = true;
            continue;
          }
          if (/^DISABLE\s+ROW\s+LEVEL\s+SECURITY/i.test(action)) {
            table.rls = false;
            continue;
          }
          let am = action.match(/^ADD\s+(?:CONSTRAINT\s+(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)\s+)?PRIMARY\s+KEY\s*\(([^)]*)\)/i);
          if (am) {
            addIndex(ref.key, parseColumnList(am[1] ?? ''), 'pk');
            continue;
          }
          am = action.match(/^ADD\s+(?:CONSTRAINT\s+(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)\s+)?UNIQUE\s*(?:NULLS\s+NOT\s+DISTINCT\s*)?\(([^)]*)\)/i);
          if (am) {
            addIndex(ref.key, parseColumnList(am[1] ?? ''), 'unique');
            continue;
          }
          am = action.match(/^ADD\s+(?:CONSTRAINT\s+(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)\s+)?FOREIGN\s+KEY\s*\(([^)]*)\)\s*REFERENCES\b/i);
          if (am) {
            const parsed = parseColumnList(am[1] ?? '');
            if (parsed) table.fks.push({ cols: parsed, file: file.path, line: info.line, snippet });
            continue;
          }
          am = action.match(/^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(.+)$/i);
          if (am) {
            const colPart = am[1].trim();
            const colMatch = colPart.match(/^("(?:[^"]|"")+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$]*)\s+([\s\S]+)$/);
            if (colMatch) {
              const colName = normIdent(colMatch[1]);
              const rest = colMatch[2];
              table.columns.add(colName);
              if (/\bREFERENCES\b/i.test(rest)) table.fks.push({ cols: [colName], file: file.path, line: info.line, snippet });
              if (/\bPRIMARY\s+KEY\b/i.test(rest)) addIndex(ref.key, [colName], 'pk');
              if (/\bUNIQUE\b/i.test(rest)) addIndex(ref.key, [colName], 'unique');
            }
            continue;
          }
          otherStatements.push({ file: file.path, line: info.line, text: action.slice(0, 120) });
        }
        continue;
      }
    }
  }

  // Attach indexes to tables (including indexes on tables defined earlier or later).
  for (const [key, indexes] of indexesByTable.entries()) {
    const table = tables.get(key);
    if (table) table.indexes = indexes;
  }
  for (const table of tables.values()) {
    if (!table.indexes) table.indexes = indexesByTable.get(table.key) ?? [];
    // Deduplicate foreign keys by column list, keeping the latest definition.
    const byCols = new Map();
    for (const fk of table.fks) {
      byCols.set(fk.cols.join(','), fk);
    }
    table.fks = [...byCols.values()];
  }

  return { tables, indexesByTable };
}

export function indexCovers(fkCols, indexCols) {
  if (!indexCols || indexCols.length < fkCols.length) return false;
  const prefix = indexCols.slice(0, fkCols.length);
  if (prefix.every((col, i) => col === fkCols[i])) return true;
  if (fkCols.length > 1 && prefix.length === fkCols.length) {
    return fkCols.every((col) => prefix.includes(col));
  }
  return false;
}

// ---------------------------------------------------------------------------
// Prisma
// ---------------------------------------------------------------------------

function parsePrismaAttrColumns(listText) {
  return splitTopLevel(listText, ',')
    .map((part) => part.trim().match(/^([A-Za-z_][\w]*)/)?.[1])
    .filter(Boolean);
}

export function analyzePrismaFile(file) {
  const findings = [];
  const stats = { models: 0, foreignKeys: 0, covered: 0, provider: 'postgresql', skippedProvider: false };
  const text = file.text;
  const provider = text.match(/datasource\s+\w+\s*\{[\s\S]*?provider\s*=\s*["'](\w+)["']/)?.[1]?.toLowerCase();
  if (provider) stats.provider = provider;
  // MySQL auto-indexes FK columns when Prisma creates constraints; only Postgres-family DBs need explicit indexes.
  if (provider && !['postgresql', 'postgres', 'cockroachdb'].includes(provider)) {
    stats.skippedProvider = true;
    return { findings, stats };
  }

  const modelHeader = /(?:^|\n)\s*model\s+([A-Za-z_]\w*)\s*\{/g;
  let modelMatch;
  while ((modelMatch = modelHeader.exec(text)) !== null) {
    const openBrace = modelHeader.lastIndex - 1;
    const closeBrace = findMatching(text, openBrace, '{', '}');
    if (closeBrace === -1) continue;
    modelHeader.lastIndex = closeBrace + 1;
    stats.models += 1;
    const modelName = modelMatch[1];
    const body = text.slice(openBrace + 1, closeBrace);
    const bodyStart = openBrace + 1;
    const lines = body.split('\n');
    const fields = new Map();
    const indexLists = [];
    let cursor = bodyStart;
    const indexedKeys = new Set();

    for (const rawLine of lines) {
      const lineStart = cursor;
      cursor += rawLine.length + 1;
      const noComment = rawLine.replace(/\/\/.*$/, '');
      if (/^\s*@@/.test(noComment)) {
        const blockAttr = noComment.match(/^\s*@@(index|unique|id)\s*\(\s*\[([^\]]*)\]/);
        if (blockAttr) {
          const cols = splitTopLevel(blockAttr[2], ',').map((p) => p.trim().match(/^([A-Za-z_]\w*)/)?.[1]).filter(Boolean);
          if (cols.length) {
            indexLists.push(cols);
            indexedKeys.add(cols.join(','));
          }
        }
        continue;
      }
      const fieldMatch = noComment.match(/^\s*([A-Za-z_]\w*)\s+([A-Za-z_]\w*)(\[\])?(\?)?(?:\s+(.*))?$/);
      if (!fieldMatch) continue;
      const [, fieldName, fieldType, listMarker, , attrs = ''] = fieldMatch;
      const lineNumber = lineInfo(text, lineStart).line;
      fields.set(fieldName, { fieldName, fieldType, isList: Boolean(listMarker), attrs, line: lineNumber, rawLine: rawLine.trim() });
      if (/@id\b/.test(attrs)) {
        indexLists.push([fieldName]);
        indexedKeys.add(fieldName);
      }
      if (/@unique\b/.test(attrs)) {
        indexLists.push([fieldName]);
        indexedKeys.add(fieldName);
      }
    }

    const coveredBy = (fkFields) => indexLists.some((cols) => indexCovers(fkFields, cols));
    const seenFk = new Set();

    for (const field of fields.values()) {
      if (!field.attrs.includes('@relation')) continue;
      const relationAttr = field.attrs.match(/@relation\s*\(([^)]*)\)/s)?.[1];
      if (!relationAttr) continue;
      const fieldsList = relationAttr.match(/fields\s*:\s*\[([^\]]*)\]/)?.[1];
      if (!fieldsList) continue; // relation is on the non-FK side
      const fkFields = splitTopLevel(fieldsList, ',').map((p) => p.trim()).filter(Boolean);
      if (fkFields.length === 0) continue;
      const fkKey = fkFields.join(',');
      if (seenFk.has(fkKey)) continue;
      seenFk.add(fkKey);
      stats.foreignKeys += 1;
      if (coveredBy(fkFields)) {
        stats.covered += 1;
        continue;
      }
      const firstField = fields.get(fkFields[0]);
      const evidenceLine = firstField?.line ?? field.line;
      const evidenceText = firstField?.rawLine ?? field.rawLine;
      const indexSyntax = `@@index([${fkFields.join(', ')}])`;
      const display = `${modelName}.${fkFields.join(', ')}`;
      findings.push(
        findingBase({
          id: `db-prisma-${hashish(`${file.path}:${modelName}:${fkKey}`)}`,
          category: 'database',
          severity: 'high',
          title: `${modelName}.${fkFields[0]} has no database index`,
          what: `\`${display}\` is a foreign key to \`${field.fieldType}\`, but nothing in \`${file.path}\` indexes ${fkFields.length === 1 ? 'it' : 'those columns'}.`,
          why: `Every time your app loads ${field.fieldType} rows by ${display}, the database has to scan the whole ${modelName} table. That is instant with 50 rows and painfully slow with 50,000 — usually right when launch traffic arrives.`,
          fix: `Add ${indexSyntax} to the ${modelName} model, then create a migration. Put it in the model block below your fields, not on a single field.`,
          fixCode: `model ${modelName} {\n  // ...your existing fields\n\n  ${indexSyntax}\n}`,
          fixLanguage: 'prisma',
          evidence: {
            file: file.path,
            line: evidenceLine,
            snippet: evidenceText.slice(0, 220),
          },
          confidence: 'high',
        }),
      );
    }
  }
  return { findings, stats };
}

// ---------------------------------------------------------------------------
// Drizzle (basic pgTable parser)
// ---------------------------------------------------------------------------

export function analyzeDrizzleFile(file) {
  const findings = [];
  const stats = { tables: 0, foreignKeys: 0, covered: 0 };
  const text = file.text;
  if (!/\bpgTable\s*\(/.test(text)) return { findings, stats };
  const regex = /\b(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*pgTable\s*\(/g;
  let match;
  while ((match = regex.exec(text)) !== null) {
    const openParen = regex.lastIndex - 1;
    const closeParen = findMatching(text, openParen, '(', ')');
    if (closeParen === -1) continue;
    const args = splitTopLevel(text.slice(openParen + 1, closeParen), ',');
    if (args.length < 2) continue;
    const tableName = args[0].trim().match(/^['"`]([^'"`]+)['"`]/)?.[1];
    if (!tableName) continue;
    stats.tables += 1;

    // Columns object: find outer braces in the second argument.
    const arg1 = args[1];
    const braceStart = arg1.indexOf('{');
    const braceEnd = braceStart !== -1 ? findMatching(arg1, braceStart, '{', '}') : -1;
    if (braceEnd === -1) continue;
    const columnsBody = arg1.slice(braceStart + 1, braceEnd);
    const columns = new Map();
    for (const rawPart of splitTopLevel(columnsBody, ',')) {
      const part = rawPart.trim();
      const colMatch = part.match(/^([A-Za-z_$][\w$]*)\s*:\s*([\s\S]+)$/);
      if (!colMatch) continue;
      const prop = colMatch[1];
      const definition = colMatch[2];
      const sqlName = definition.match(/^[A-Za-z_$][\w$]*\s*\(\s*['"`]([^'"`]+)['"`]/)?.[1] ?? prop;
      columns.set(prop, {
        prop,
        sqlName,
        isFk: /\.references\s*\(/.test(definition),
        isPk: /\.primaryKey\s*\(/.test(definition),
        isUnique: /\.unique\s*\(/.test(definition),
        definition,
      });
    }

    const indexLists = [];
    for (const col of columns.values()) {
      if (col.isPk || col.isUnique) indexLists.push([col.prop]);
    }
    const config = args.slice(2).join(',');
    if (config) {
      const onRegex = /\.on\s*\(([^)]*)\)/g;
      let onMatch;
      while ((onMatch = onRegex.exec(config)) !== null) {
        const cols = [...onMatch[1].matchAll(/\btable\.([A-Za-z_$][\w$]*)/g)].map((m) => m[1]);
        if (cols.length) indexLists.push(cols);
      }
    }

    for (const col of columns.values()) {
      if (!col.isFk) continue;
      stats.foreignKeys += 1;
      if (indexLists.some((cols) => indexCovers([col.prop], cols))) {
        stats.covered += 1;
        continue;
      }
      const idx = text.indexOf(col.definition.split('\n')[0], openParen);
      const loc = idx >= 0 ? lineInfo(text, idx) : lineInfo(text, openParen);
      findings.push(
        findingBase({
          id: `db-drizzle-${hashish(`${file.path}:${tableName}:${col.prop}`)}`,
          category: 'database',
          severity: 'high',
          title: `${tableName}.${col.sqlName} has no database index`,
          what: `\`${tableName}.${col.sqlName}\` is a foreign key in your Drizzle schema, but the table definition has no index starting with it.`,
          why: `Every lookup that joins or filters on \`${tableName}.${col.sqlName}\` has to scan the whole table. Postgres does not add an index for foreign keys automatically.`,
          fix: `Add an index on \`table.${col.prop}\` in the third argument of \`pgTable\`, then generate a migration.`,
          fixCode: `export const ${match[1]} = pgTable('${tableName}', {\n  // ...your existing columns\n}, (table) => [\n  index('${tableName}_${col.sqlName}_idx').on(table.${col.prop}),\n]);`,
          fixLanguage: 'ts',
          evidence: { file: file.path, line: loc.line, snippet: loc.text.trim().slice(0, 220) },
          confidence: 'medium',
        }),
      );
    }
  }
  return { findings, stats };
}

function hashish(value) {
  let hash = 0;
  for (let i = 0; i < value.length; i += 1) {
    hash = (hash * 31 + value.charCodeAt(i)) >>> 0;
  }
  return hash.toString(36);
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

export function scanDatabaseForFiles(files) {
  const usable = files.filter((file) => !file.isTest);
  const prismaFiles = usable.filter((file) => file.kind === 'prisma' || /\.prisma$/i.test(file.path));
  const sqlFiles = usable.filter((file) => file.kind === 'sql' || /\.sql$/i.test(file.path));
  const findings = [];
  const sources = [];
  let prismaModels = 0;
  let foreignKeys = 0;
  let covered = 0;
  let tableCount = 0;
  let skippedReason = '';
  let sqlAnalysis = null;

  // 1. Prisma is the most reliable source when it exists. Prefer it over generated SQL.
  let prismaAnalyzed = false;
  let prismaSkippedForProvider = false;
  for (const file of prismaFiles) {
    const result = analyzePrismaFile(file);
    if (result.stats.skippedProvider) {
      prismaSkippedForProvider = true;
      continue;
    }
    prismaAnalyzed = true;
    findings.push(...result.findings);
    prismaModels += result.stats.models;
    foreignKeys += result.stats.foreignKeys;
    covered += result.stats.covered;
  }
  if (prismaAnalyzed) {
    sources.push('Prisma schema');
    tableCount = prismaModels;
  } else if (prismaSkippedForProvider) {
    skippedReason = 'Your Prisma datasource is not Postgres, and MySQL/SQLite index foreign keys automatically. Nothing to flag.';
  }

  // 2. SQL migrations.
  if (!prismaAnalyzed && !prismaSkippedForProvider && sqlFiles.length > 0) {
    sqlAnalysis = analyzeSqlFiles(sqlFiles);
    const relevantTables = [...sqlAnalysis.tables.values()].filter((table) => !SYSTEM_SCHEMAS.has(table.schema));
    if (relevantTables.length > 0) {
      sources.push('SQL migrations');
      tableCount = relevantTables.length;
      const usedIds = new Set();
      for (const table of relevantTables) {
        for (const fk of table.fks) {
          foreignKeys += 1;
          if (table.indexes.some((index) => indexCovers(fk.cols, index.cols))) {
            covered += 1;
            continue;
          }
          const displayTable = table.schema === 'public' ? table.name : `${table.schema}.${table.name}`;
          const displayCols = fk.cols.join(', ');
          const indexName = `${table.name}_${fk.cols.join('_')}_idx`.replace(/[^a-z0-9_]/gi, '_').slice(0, 60);
          const id = `db-sql-${hashish(`${displayTable}:${displayCols}`)}`;
          if (usedIds.has(id)) continue;
          usedIds.add(id);
          findings.push(
            findingBase({
              id,
              category: 'database',
              severity: 'high',
              title: `${displayTable}.${displayCols} has no database index`,
              what: `\`${displayTable}.${displayCols}\` is a foreign key, but none of your SQL migrations create an index that starts with ${fk.cols.length === 1 ? 'that column' : 'those columns'}.`,
              why: `Postgres does not index foreign key columns for you. Every join or lookup on \`${displayTable}.${displayCols}\` scans the entire table, which feels fine in development and crawls under real launch traffic.`,
              fix: 'Add a migration with the index below. It is quick to apply on a small table; on a large live table, use `CREATE INDEX CONCURRENTLY` so writes are not blocked.',
              fixCode: `CREATE INDEX "${indexName}"\n  ON ${table.schema === 'public' ? `"${table.name}"` : `"${table.schema}"."${table.name}"`} ("${fk.cols.join('", "')}");`,
              fixLanguage: 'sql',
              evidence: { file: fk.file, line: fk.line, snippet: fk.snippet },
              confidence: 'high',
            }),
          );
        }
      }
    }
  }

  // 3. Drizzle schema, only when nothing more authoritative was found.
  if (sources.length === 0 && !skippedReason) {
    const drizzleFiles = usable.filter((file) => file.kind === 'code' && /\bpgTable\s*\(/.test(file.text));
    let drizzleTables = 0;
    for (const file of drizzleFiles.slice(0, 20)) {
      const result = analyzeDrizzleFile(file);
      findings.push(...result.findings);
      drizzleTables += result.stats.tables;
      foreignKeys += result.stats.foreignKeys;
      covered += result.stats.covered;
    }
    if (drizzleTables > 0) {
      sources.push('Drizzle schema');
      tableCount = drizzleTables;
    }
  }

  if (sources.length === 0 && !skippedReason) {
    skippedReason = 'No Prisma schema, SQL migrations, or Drizzle `pgTable` files were found in this repo. If your database lives behind a hosted dashboard, export its migrations into the repo so NLeaks can read them.';
  }

  // Cap noise: twelve unindexed foreign keys is plenty for one report.
  findings.sort((a, b) => a.title.localeCompare(b.title));
  return {
    findings: findings.slice(0, 12),
    stats: {
      sources,
      prismaModels,
      tables: tableCount,
      foreignKeys,
      covered,
      skippedReason,
    },
    sqlAnalysis,
  };
}

/**
 * Public tables created via SQL migrations without RLS enabled in migrations.
 * Used by the auth check only when a repo clearly uses Supabase.
 */
export function findTablesWithoutRls(sqlAnalysis) {
  if (!sqlAnalysis) return [];
  return [...sqlAnalysis.tables.values()]
    .filter((table) => table.schema === 'public' && !table.rls && !table.name.startsWith('_') && !table.name.startsWith('pg_'))
    .map((table) => ({ name: table.name, file: table.file, line: table.line }));
}

export function isSupabaseRepo(files) {
  const packageJson = files.find((file) => /(^|\/)package\.json$/i.test(file.path) && !file.isTest);
  if (packageJson && /@supabase\/(?:supabase-js|ssr|auth-helpers)/.test(packageJson.text)) return true;
  const config = files.find((file) => /(^|\/)supabase\/config\.toml$/i.test(file.path));
  if (config) return true;
  return files.some((file) => !file.isTest && file.kind === 'code' && /(?:from\s+['"]@supabase\/|createClient\s*\([^)]*supabase)/i.test(file.text));
}
