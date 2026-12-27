import { findMatching } from './utils.js';

export const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

function extractArrowBlock(text, pos) {
  // pos points at the start of the expression assigned to `export const METHOD =`.
  const arrowIndex = text.indexOf('=>', pos);
  const nextExport = text.indexOf('\nexport ', pos);
  if (arrowIndex === -1 || (nextExport !== -1 && arrowIndex > nextExport)) {
    const end = nextExport === -1 ? text.length : nextExport;
    const semi = text.indexOf(';', pos);
    return { end: semi !== -1 && semi < end ? semi + 1 : end, hasBody: false };
  }
  let i = arrowIndex + 2;
  while (i < text.length && /\s/.test(text[i])) i += 1;
  if (text[i] === '{') {
    const close = findMatching(text, i, '{', '}');
    if (close !== -1) return { end: close + 1, hasBody: true, bodyStart: i, bodyEnd: close + 1 };
  }
  // Expression arrow: runs to the next semicolon or export boundary.
  const end = nextExport === -1 ? text.length : nextExport;
  const semi = text.indexOf(';', i);
  return { end: semi !== -1 && semi < end ? semi + 1 : end, hasBody: false, bodyStart: i, bodyEnd: semi !== -1 && semi < end ? semi + 1 : end };
}

/**
 * Extract exported HTTP handlers from a Next.js App Router route file.
 */
export function extractNextAppRouteHandlers(text) {
  const handlers = [];
  const fnRegex = /export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g;
  let match;
  while ((match = fnRegex.exec(text)) !== null) {
    const method = match[1];
    const paren = text.indexOf('(', match.index + match[0].length);
    if (paren === -1) continue;
    const closeParen = findMatching(text, paren, '(', ')');
    if (closeParen === -1) continue;
    // Skip an optional TypeScript return type until the opening function brace.
    const brace = text.indexOf('{', closeParen + 1);
    if (brace === -1) continue;
    const closeBrace = findMatching(text, brace, '{', '}');
    if (closeBrace === -1) continue;
    handlers.push({
      method,
      start: match.index,
      end: closeBrace + 1,
      code: text.slice(match.index, closeBrace + 1),
      body: text.slice(brace, closeBrace + 1),
      headerLine: text.slice(match.index, text.indexOf('\n', match.index) === -1 ? text.length : text.indexOf('\n', match.index)).trim(),
    });
  }

  const constRegex = /export\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b\s*(?::[^=]+)?=\s*/g;
  while ((match = constRegex.exec(text)) !== null) {
    const method = match[1];
    const start = match.index;
    const exprStart = constRegex.lastIndex;
    const block = extractArrowBlock(text, exprStart);
    const code = text.slice(start, block.end);
    // Skip if this handler was already captured (can't normally happen, but keeps output unique).
    if (handlers.some((h) => h.method === method && h.start === start)) continue;
    handlers.push({
      method,
      start,
      end: block.end,
      code,
      body: block.bodyStart !== undefined ? text.slice(block.bodyStart, block.bodyEnd) : code,
      expression: text.slice(exprStart, block.end),
      headerLine: text.slice(start, text.indexOf('\n', start) === -1 ? text.length : text.indexOf('\n', start)).trim(),
    });
  }

  handlers.sort((a, b) => a.start - b.start);
  return handlers;
}

/**
 * Extract the default-exported handler from a Next.js Pages API route.
 */
export function extractNextPagesApiHandler(text) {
  const patterns = [
    /export\s+default\s+(?:async\s+)?function\s*(?:[A-Za-z_$][\w$]*)?\s*\(/,
    /export\s+default\s+(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{/,
  ];
  for (const pattern of patterns) {
    const match = text.match(pattern);
    if (!match) continue;
    const start = match.index;
    let brace;
    if (pattern === patterns[0]) {
      const paren = match.index + match[0].length - 1;
      const closeParen = findMatching(text, paren, '(', ')');
      if (closeParen === -1) continue;
      brace = text.indexOf('{', closeParen + 1);
    } else {
      brace = match.index + match[0].length - 1;
    }
    if (brace === -1) continue;
    const close = findMatching(text, brace, '{', '}');
    if (close === -1) continue;
    return {
      method: 'DEFAULT',
      start,
      end: close + 1,
      code: text.slice(start, close + 1),
      body: text.slice(brace, close + 1),
      headerLine: text.slice(start, text.indexOf('\n', start) === -1 ? text.length : text.indexOf('\n', start)).trim(),
    };
  }
  return null;
}

/**
 * Extract Express/Fastify-style routes: app.get('/api/users', ...).
 */
export function extractExpressRoutes(text) {
  const routes = [];
  const regex = /\b(?:app|router|server|fastify)\.(get|post|put|patch|delete|all|route)\s*\(/gi;
  let match;
  while ((match = regex.exec(text)) !== null) {
    const openParen = regex.lastIndex - 1;
    const closeParen = findMatching(text, openParen, '(', ')');
    if (closeParen === -1) continue;
    const args = text.slice(openParen + 1, closeParen);
    const method = match[1].toUpperCase();
    if (method === 'ROUTE') continue;
    const pathMatch = args.match(/^\s*['"`]([^'"`]+)['"`]/);
    if (!pathMatch) continue;
    const routePath = pathMatch[1];
    // Support router.route('/x').get(handler) lightly: .get without a path is skipped above.
    routes.push({
      method,
      path: routePath,
      start: match.index,
      end: closeParen + 1,
      code: text.slice(match.index, closeParen + 1),
      args,
    });
  }
  return routes;
}

function indentOf(line) {
  return line.match(/^[ \t]*/)?.[0].length ?? 0;
}

/**
 * Extract Python (FastAPI/Flask) routes with decorators and function bodies.
 */
export function extractPythonRoutes(text) {
  const routes = [];
  const lines = text.split('\n');
  let offset = 0;
  const lineStarts = lines.map((line) => {
    const start = offset;
    offset += line.length + 1;
    return start;
  });

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const deco = line.match(/^([ \t]*)@(app|router|bp|blueprint|api)\.(get|post|put|patch|delete|route)\s*\((.*)\)\s*$/i);
    if (!deco) continue;
    const decoratorIndent = deco[1].length;
    const decoratorMethod = deco[3].toUpperCase();
    const argsText = deco[4];
    const pathMatch = argsText.match(/^\s*['"]([^'"]+)['"]/);
    if (!pathMatch) continue;
    const routePath = pathMatch[1];
    let method = decoratorMethod === 'ROUTE' ? 'GET' : decoratorMethod;
    if (decoratorMethod === 'ROUTE') {
      const methodsMatch = argsText.match(/methods\s*=\s*\[([^\]]*)\]/i);
      if (methodsMatch) {
        const first = methodsMatch[1].match(/['"]([A-Za-z]+)['"]/);
        if (first) method = first[1].toUpperCase();
      }
    }

    // Allow stacked decorators, then find the def.
    let j = i + 1;
    while (j < lines.length && /^\s*@/.test(lines[j])) j += 1;
    if (j >= lines.length || !/^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(/.test(lines[j])) continue;
    const defIndent = indentOf(lines[j]);
    let k = j + 1;
    while (k < lines.length) {
      if (lines[k].trim() === '') {
        k += 1;
        continue;
      }
      if (indentOf(lines[k]) <= defIndent) break;
      k += 1;
    }
    const start = lineStarts[i];
    const endLine = Math.min(k, lines.length) - 1;
    const end = lineStarts[endLine] + lines[endLine].length;
    const code = text.slice(start, end);
    // The decorator signature may be indented; trim leading spaces from the first line in evidence.
    routes.push({
      method,
      path: routePath,
      decoratorMethod,
      start,
      end,
      code,
      framework: decoratorMethod === 'ROUTE' ? 'flask' : 'fastapi',
    });
    i = k - 1;
  }
  return routes;
}
