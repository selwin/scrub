// Sanitizing engine. DOM-independent; mutates the session's placeholder map.
// Locators parse structure (headers, URLs, key/value pairs) and decide *where*
// a value is; detectors match formats and decide *what* it is.

import {
  DEFAULT_ENABLED_TYPES,
  BASELINE_DETECTORS,
  keySegments,
  isHighEntropyToken,
} from './detectors.js';

export function createSession() {
  return { tokenByValue: new Map(), nextIndexByType: new Map() };
}

// ---------- key classification ----------

const compactKey = (s) => s.toLowerCase().replace(/[_.-]/g, '');

const SENSITIVE_KEYWORDS = [
  'pass', 'pwd', 'secret', 'token', 'api_key', 'apikey', 'auth', 'credential',
  'private_key', 'session', 'cookie', 'signature', 'dsn', 'salt', 'server_key', 'client_secret',
].map(compactKey);

// `author` (but not `authorization`/`authorise`), `passenger`, `passive`.
const NOT_SENSITIVE_WORDS = /author(?!i[sz])|passenger|passive/g;

const METADATA_SUFFIXES = new Set([
  'timeout', 'ttl', 'age', 'expiry', 'expires', 'lifetime', 'length', 'count', 'size',
  'limit', 'max', 'min', 'enabled', 'name', 'path', 'domain', 'secure', 'httponly',
  'samesite', 'backend', 'engine', 'class',
]);

// Returns the placeholder type for a sensitive key, or null if the key isn't sensitive.
function sensitiveKeyType(key) {
  const compact = compactKey(key).replace(NOT_SENSITIVE_WORDS, '');
  if (!SENSITIVE_KEYWORDS.some((k) => compact.includes(k))) return null;
  const segs = keySegments(key);
  if (METADATA_SUFFIXES.has(segs[segs.length - 1])) return null;
  if (/pass|pwd/.test(compact)) return 'PASSWORD';
  if (compact.includes('awssecret')) return 'AWS_SECRET';
  if (/token|auth|session|cookie/.test(compact)) return 'TOKEN';
  return 'SECRET';
}

// Already-redacted values (empty, `***`, `<redacted>`, a placeholder) are never masked again.
const REDACTED_VALUE = /^(?:|\*+|<redacted>|\[redacted\]|redacted|\[[A-Z][A-Z0-9_]*_\d+\])$/i;
// Bare words that certainly mean "no value" or a boolean, per syntax. Anything
// else under a sensitive key is masked: `none` and `undefined` are strings in
// YAML, every word is a string in `.env` and `key=value` log fields, and
// quoted words are strings everywhere.
// JSON, plus Python dict reprs (`{'password': None}`).
const QUOTED_KEY_LITERAL = /^(?:null|true|false|None|True|False)$/;
// YAML null and boolean spellings.
const YAML_LITERAL = /^(?:~|null|Null|NULL|true|True|TRUE|false|False|FALSE)$/;
// `{key: value}` is a JS object or a YAML flow mapping; only shared words count.
const FLOW_LITERAL = /^(?:null|true|false)$/;

// When unsure where a value ends, mask more: under a sensitive key the whole
// value region (a collection, an indented YAML block) becomes one placeholder.

// An unquoted value that opens or is a whole object/array.
const isStructured = (v) => v === '{' || v === '[' || /^\{[\s\S]*\}$|^\[[\s\S]*\]$/.test(v);

function trimmedEnd(text, start, end) {
  while (end > start && /\s/.test(text[end - 1])) end--;
  return end;
}

function lowerBound(sorted, x) {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (sorted[mid] < x) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function lineEndAt(text, pos) {
  const e = text.indexOf('\n', pos);
  return e < 0 ? text.length : e;
}

// Index of the closing quote, or -1. Backslash escapes and doubled quotes
// (YAML `''`, CSV `""`) are both read as part of the value: reading too far
// only masks more. Stops at a newline unless `multiline`.
function closingQuote(text, pos, quote, multiline = false) {
  for (let i = pos; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') {
      i++;
    } else if (c === quote) {
      if (text[i + 1] !== quote) return i;
      i++;
    } else if (c === '\n' && !multiline) {
      return -1;
    }
  }
  return -1;
}

// A quoted value starting at `pos`. Without a closing quote it runs to the end
// of the line, or of the text when the value may span lines.
function readQuoted(text, pos, multiline = false) {
  const close = closingQuote(text, pos + 1, text[pos], multiline);
  const end = close >= 0 ? close : trimmedEnd(text, pos + 1, multiline ? text.length : lineEndAt(text, pos));
  return { start: pos + 1, end, quoted: true };
}

// Index just past the collection opening at `open`. If it never closes, the
// end of the text (or of the line, for single-line log fields).
function collectionEnd(text, open, singleLine) {
  const limit = singleLine ? lineEndAt(text, open) : text.length;
  let depth = 0;
  for (let i = open; i < limit; i++) {
    const c = text[i];
    if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') {
      if (--depth === 0) return i + 1;
    } else if (c === '"' || c === "'") {
      const close = closingQuote(text, i + 1, c);
      if (close >= 0) i = close;
    }
  }
  return trimmedEnd(text, open, limit);
}

// Extends a value through any trailing non-separator characters (`[abc]suffix`,
// `[abc]'x`). A quote followed by a separator ends it: it closes the string
// around the value.
const RUN_TAIL = /(?:[^\s,;&}\])"'`]|["'`](?![\s,;&}\])>]|$))*/y;
function runEnd(text, pos) {
  RUN_TAIL.lastIndex = pos;
  return pos + RUN_TAIL.exec(text)[0].length;
}

// ---------- header locator ----------

const HEADER_NAMES = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie',
  'x-api-key', 'x-auth-token', 'x-csrf-token',
]);

// A header name at line start (optionally after a curl `> `/`< `), after
// whitespace (mid-line in a log), or right after a quote (`-H "Cookie: …"`).
const HEADER_RE = /(?<=^|[\s"']|^[<>][ \t])(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)[ \t]*:[ \t]*/gim;

// Value spans for a recognised header's value in text[start, end).
function headerValueSpans(name, text, start, end) {
  end = trimmedEnd(text, start, end);
  if (end <= start) return [];
  let type = 'TOKEN';
  // `ZGVtbw==` has only base64 padding after its `=`: one opaque value, not name=value.
  const padded = /^[^=;\s]+=+$/.test(text.slice(start, end));
  if ((name === 'cookie' || name === 'set-cookie') && !padded) {
    const value = text.slice(start, end);
    const pairRe = /([^=;\s]{1,256})=([^;]*)/g;
    const spans = [];
    let parsed = false;
    let m;
    while ((m = pairRe.exec(value))) {
      parsed = true;
      const vStart = start + m.index + m[0].length - m[2].length;
      const vEnd = trimmedEnd(text, vStart, vStart + m[2].length);
      if (!REDACTED_VALUE.test(text.slice(vStart, vEnd))) spans.push({ start: vStart, end: vEnd, type });
      if (name === 'set-cookie') break;
    }
    if (parsed) return spans;
    // No name=value pairs: a bare cookie value such as a `cookie` config field.
  } else if (name === 'authorization' || name === 'proxy-authorization') {
    const scheme = /^([A-Za-z][\w-]{0,20})[ \t]+(?=\S)/.exec(text.slice(start, end));
    if (scheme) {
      if (scheme[1].toLowerCase() === 'basic') type = 'PASSWORD';
      start += scheme[0].length;
    }
  }
  return REDACTED_VALUE.test(text.slice(start, end)) ? [] : [{ start, end, type }];
}

function locateHeaders(text) {
  const spans = [];
  const regions = [];
  let lineEnd = -1;
  HEADER_RE.lastIndex = 0;
  let m;
  while ((m = HEADER_RE.exec(text))) {
    const nameStart = m.index;
    let valueStart = m.index + m[0].length;
    // Many headers can share one line (a curl command); find its end once.
    if (lineEnd < valueStart) lineEnd = lineEndAt(text, valueStart);
    const quote = nameStart > 0 && /["']/.test(text[nameStart - 1]) ? text[nameStart - 1] : null;
    let valueEnd = lineEnd;
    if (quote) {
      // Escape-aware: `"X-Api-Key: abc\"tail"` in a JSON log ends at the last quote.
      const q = closingQuote(text, valueStart, quote);
      if (q >= 0 && q < lineEnd) valueEnd = q;
    }
    // Only a header at line start (after indentation and any `- ` list
    // markers) can be a YAML field. One whose value sits below it (`cookie:`,
    // `cookie: | # note` + indented lines), continues onto later lines
    // (indented, or inside a quote), or is an alias is left to the key/value
    // scanner.
    let lineStart = nameStart;
    while (lineStart > 0 && (text[lineStart - 1] === ' ' || text[lineStart - 1] === '\t' ||
      (text[lineStart - 1] === '-' && (text[lineStart] === ' ' || text[lineStart] === '\t')))) lineStart--;
    if (lineStart === 0 || text[lineStart - 1] === '\n') {
      const lineValue = readLineValue(text, valueStart, ':');
      if (lineValue?.start === undefined || lineValue.end > lineEnd) continue;
      // A quoted YAML value (`Authorization: "Bearer …"`) is read inside its quotes.
      if (lineValue.quoted) [valueStart, valueEnd] = [lineValue.start, lineValue.end];
      if (indentedRegion(text, lineEndAt(text, lineValue.end), nameStart - lineStart)) continue;
    }
    for (const span of headerValueSpans(m[1].toLowerCase(), text, valueStart, valueEnd)) spans.push(span);
    regions.push([nameStart, valueEnd]);
  }
  return { spans, regions };
}

// ---------- URL locator ----------

// The authority may hold a `'` (`user:p'ass@`); it ends there only when the
// URL itself was opened by one (`url='postgres://…'`).
const URL_RE = /(?<![\w+.-])([A-Za-z][A-Za-z0-9+.-]{1,20}):\/\/([^\s/?#"`<>]+)/g;
// Sensitive as query params, though not as general key names.
const QUERY_TOKEN_NAMES = new Set(['key', 'sig', 'code']);
const QUERY_PARAM_NAME = /^[A-Za-z_][\w.-]{0,63}$/;

// Connection strings whose only secret is the userinfo password. A sensitive
// key holding one of these masks just the password; any other URL is masked whole.
const CONNECTION_SCHEMES = new Set([
  'postgres', 'postgresql', 'mysql', 'mariadb', 'mssql', 'sqlserver', 'oracle', 'mongodb',
  'mongodb+srv', 'redis', 'rediss', 'memcached', 'amqp', 'amqps', 'kafka', 'nats',
  'clickhouse', 'cockroachdb', 'cassandra', 'couchbase', 'neo4j', 'bolt',
  'ftp', 'ftps', 'sftp', 'smtp', 'smtps', 'imap', 'imaps', 'ldap', 'ldaps',
]);

function locateUrls(text) {
  const spans = [];
  URL_RE.lastIndex = 0;
  let m;
  while ((m = URL_RE.exec(text))) {
    const authStart = m.index + m[1].length + 3;
    const quoted = text[m.index - 1] === "'" && m[2].includes("'");
    const authority = quoted ? m[2].slice(0, m[2].indexOf("'")) : m[2];
    const at = authority.lastIndexOf('@');
    if (at <= 0) continue;
    const userinfo = authority.slice(0, at);
    const colon = userinfo.indexOf(':');
    // An already-scrubbed credential (`redis://:[PASSWORD_1]@…`) still marks the
    // URL, so a re-pasted one keeps its host; it's just not masked again.
    if (colon >= 0) {
      const delegable = CONNECTION_SCHEMES.has(m[1].toLowerCase());
      const redacted = REDACTED_VALUE.test(userinfo.slice(colon + 1));
      spans.push({ start: authStart + colon + 1, end: authStart + at, type: 'PASSWORD', delegable, redacted });
    } else if (/^[0-9a-f]{32}$/i.test(userinfo) || REDACTED_VALUE.test(userinfo)) {
      // Sentry DSN key.
      const redacted = REDACTED_VALUE.test(userinfo);
      spans.push({ start: authStart, end: authStart + at, type: 'TOKEN', delegable: true, dsn: true, redacted });
    }
  }
  locateQueryParams(text, spans);
  return spans;
}

// Query params in absolute URLs and relative request targets (`GET /cb?code=…`).
// Each target's bounds are found first and its params read only inside them,
// so one URL's param can't run into the next URL in the same JSON line.
// A target opened by a quote (`"/cb?…"`, `href='…'`) ends at that quote; a bare
// one ends at whitespace, and a `'` inside it (`/O'Brien/`) is part of it.
// Appends to `spans` (a large log can hold more params than a spread allows).
function locateQueryParams(text, spans) {
  let floor = 0;
  for (let q = text.indexOf('?'); q >= 0; q = text.indexOf('?', Math.max(q + 1, floor))) {
    let start = q;
    while (start > floor) {
      const c = text[start - 1];
      if (/\s/.test(c) || c === '"' || c === '`' || c === '<' || c === '>') break;
      if (c === "'" && !/\w/.test(text[start - 2] ?? '')) break;
      start--;
    }
    const opener = text[start - 1];
    const quote = opener === '"' || opener === "'" || opener === '`' ? opener : null;
    let end = q + 1;
    while (end < text.length) {
      const c = text[end];
      if (/\s/.test(c) || c === '#' || (quote ? c === quote : c === '"' || c === '`' || c === '<' || c === '>')) break;
      end++;
    }
    // Params split on `&`, and on `?` so a URL nested in a visible value
    // (`next=/cb?token=…`) is read too.
    for (let p = q + 1; p < end; ) {
      let e = p;
      let eq = -1;
      while (e < end && text[e] !== '&' && text[e] !== '?') {
        if (eq < 0 && text[e] === '=') eq = e;
        e++;
      }
      if (eq > p) {
        const name = text.slice(p, eq);
        const type = QUERY_PARAM_NAME.test(name)
          ? sensitiveKeyType(name) ?? (QUERY_TOKEN_NAMES.has(name.toLowerCase()) ? 'TOKEN' : null)
          : null;
        // A sensitive value runs through any `?` to the next `&`; nested
        // queries are looked for only in values that stay visible.
        if (type) while (e < end && text[e] !== '&') e++;
        if (type && e > eq + 1 && !REDACTED_VALUE.test(text.slice(eq + 1, e))) spans.push({ start: eq + 1, end: e, type });
      }
      p = e + 1;
    }
    floor = end;
  }
}

// ---------- key/value pair scanner ----------

// `.env`, `export`, INI, YAML: KEY at line start.
const LINE_PAIR_RE = /^([ \t]*)(?:export[ \t]+|-[ \t]+)?([A-Za-z_][\w.-]{0,63})[ \t]*(=|:(?=[ \t]|$))[ \t]*/gm;
// JSON / Python dict / Ruby hash: quoted key.
const QUOTED_PAIR_RE = /(["'])([A-Za-z_$@][\w.$@-]{0,63})\1[ \t]*(?::|=>?)[ \t]*/g;
// YAML flow mapping or JS object literal: unquoted key after `{` or `,`.
const FLOW_PAIR_RE = /(?<=[{,][ \t]{0,8})([A-Za-z_][\w.-]{0,63})[ \t]*:[ \t]+/g;
// Inline log, kwargs, query string: key=value.
const INLINE_PAIR_RE = /(?<![\w.$@-])([A-Za-z_][\w.-]{0,63})=(?!=)/g;

// Single negated classes can't backtrack, so they need no bound.
const INLINE_VALUE = /[^\s,;&}\])"']+/y;
const FLOW_VALUE = /[^,}\]\n]+/y;
const YAML_BLOCK = /^[|>][1-9+-]{0,3}$/;
const YAML_ANCHOR = /^&\S{1,128}(?:[ \t]+|(?=\r?$))/;
const YAML_ALIAS = /^\*\S{1,128}$/;
const YAML_ANCHOR_DEF = /(?<=[ \t])&(\S{1,128})(?=[ \t\r\n]|$)/g;
// After a line-start value, another `key=` means this is a log line, not `.env`.
const NEXT_LOG_FIELD = /^\s+[A-Za-z_][\w.-]{0,63}=/;

// End of an unquoted line value: before a comment, trailing space trimmed.
function unquotedLineEnd(text, pos, lineEnd) {
  if (text[pos] === '#' && /[ \t]/.test(text[pos - 1])) return pos;
  const comment = text.slice(pos, lineEnd).search(/[ \t]#/);
  return trimmedEnd(text, pos, comment >= 0 ? pos + comment : lineEnd);
}

// A value after a line-start key. Returns {start, end, quoted}; {regionLineEnd}
// when the value is an indented YAML region below the key (a block scalar,
// nested mapping or list); {alias} for a YAML alias (`*name`); or null.
function readLineValue(text, pos, sep) {
  const lineEnd = lineEndAt(text, pos);
  if (sep === ':') {
    const anchor = YAML_ANCHOR.exec(text.slice(pos, Math.min(lineEnd, pos + 160)));
    if (anchor) pos += anchor[0].length;
  }
  // Quoted `.env` and YAML values may continue onto later lines.
  if (text[pos] === '"' || text[pos] === "'") return readQuoted(text, pos, true);
  let end = unquotedLineEnd(text, pos, lineEnd);
  if (end <= pos) return sep === ':' ? { regionLineEnd: lineEnd } : null;
  const value = text.slice(pos, end);
  if (sep === ':') {
    if (YAML_ALIAS.test(value)) return { alias: value.slice(1) };
    if (YAML_BLOCK.test(value)) return { regionLineEnd: lineEnd };
  }
  // `.env` values run to end of line (they may hold spaces, `;` or `,`),
  // unless another key=value follows, as in a log line.
  const ws = value.search(/\s/);
  if (ws >= 0 && NEXT_LOG_FIELD.test(value.slice(ws))) end = pos + ws;
  return { start: pos, end, quoted: false };
}

const NEXT_INLINE_FIELD = /[,;&][ \t]*[A-Za-z_][\w.-]{0,63}=/y;
const INLINE_CONTINUATION = /[,;&][^\s,;&}\])"']+/y;

// End of an inline log value continued through `,` `;` `&` followed by more
// value text; a following `key=` field or a space ends it.
function inlineValueEnd(text, end) {
  for (;;) {
    NEXT_INLINE_FIELD.lastIndex = end;
    if (NEXT_INLINE_FIELD.test(text)) return end;
    INLINE_CONTINUATION.lastIndex = end;
    const more = INLINE_CONTINUATION.exec(text);
    if (!more) return end;
    end += more[0].length;
  }
}

function readInlineValue(text, pos, valueRe = INLINE_VALUE) {
  if (text[pos] === '"' || text[pos] === "'") return readQuoted(text, pos);
  valueRe.lastIndex = pos;
  const m = valueRe.exec(text);
  if (!m) return null;
  const end = trimmedEnd(text, pos, pos + m[0].length);
  return end > pos ? { start: pos, end, quoted: false } : null;
}

// The indented region below a key at column `keyColumn`: lines indented
// deeper, plus `- ` items at the key's own column. A `#` line indented deeper
// is content (a block scalar may hold one); at or left of the key's column it's
// a comment that neither ends nor starts the region. Returns {start, end} or null.
function indentedRegion(text, lineEnd, keyColumn) {
  let start = -1;
  let end = -1;
  for (let pos = lineEnd + 1; lineEnd < text.length && pos <= text.length; ) {
    const e = lineEndAt(text, pos);
    let i = pos;
    while (i < e && (text[i] === ' ' || text[i] === '\t')) i++;
    const indent = i - pos;
    if (i < e && !/\s/.test(text[i]) && !(text[i] === '#' && indent <= keyColumn)) {
      const item = text[i] === '-' && (i + 1 === e || text[i + 1] === ' ' || text[i + 1] === '\t');
      if (indent < keyColumn || (indent === keyColumn && !item)) break;
      if (start < 0) start = i;
      end = trimmedEnd(text, i, e);
    }
    pos = e + 1;
  }
  return start < 0 ? null : { start, end };
}

// Positions of YAML anchor definitions (`key: &name value`), by name. An
// `&name` after a `#` on its line is in a comment and doesn't count.
function yamlAnchors(text) {
  const anchors = new Map();
  YAML_ANCHOR_DEF.lastIndex = 0;
  let m;
  while ((m = YAML_ANCHOR_DEF.exec(text))) {
    const lineStart = text.lastIndexOf('\n', m.index) + 1;
    if (/(?:^|\s)#/.test(text.slice(lineStart, m.index))) continue;
    if (!anchors.has(m[1])) anchors.set(m[1], []);
    anchors.get(m[1]).push(m.index);
  }
  return anchors;
}

// The value defined by the anchor `&name` at `at`: quoted, on its line (plus
// deeper-indented continuation lines), or the indented region below it.
function anchoredValue(text, at, name) {
  let pos = at + 1 + name.length;
  while (text[pos] === ' ' || text[pos] === '\t') pos++;
  const lineStart = text.lastIndexOf('\n', at) + 1;
  let keyAt = lineStart;
  while (text[keyAt] === ' ' || text[keyAt] === '\t' || text[keyAt] === '-') keyAt++;
  if (text[pos] === '"' || text[pos] === "'") return readQuoted(text, pos, true);
  const lineEnd = lineEndAt(text, pos);
  const end = unquotedLineEnd(text, pos, lineEnd);
  const below = indentedRegion(text, lineEnd, keyAt - lineStart);
  if (end > pos && !YAML_BLOCK.test(text.slice(pos, end))) return { start: pos, end: below ? below.end : end };
  return below;
}

// YAML aliases (`*name`) inside a value.
const ALIAS_RE = /(?<=^|[\s[{,:])\*([^\s,\]}]{1,128})/g;
function aliasesIn(text, start, end) {
  const slice = text.slice(start, end);
  return slice.includes('*') ? [...slice.matchAll(ALIAS_RE)].map((m) => m[1]) : [];
}

// A JSON value starting on the line after its key.
const JSON_VALUE_START = /["'[{]|-?\d|(?:true|false|null)\b/y;

// Pairs carry the scanner that found them. Keys arrive in position order
// within one scanner. `singleLine` scanners read log fields and object
// literals, whose unclosed collections stop at the end of the line.
function* scanPairs(text) {
  const seen = new Set();
  LINE_PAIR_RE.lastIndex = 0;
  let m;
  while ((m = LINE_PAIR_RE.exec(text))) {
    const keyStart = m.index + m[0].indexOf(m[2], m[1].length);
    seen.add(keyStart);
    const value = readLineValue(text, m.index + m[0].length, m[3]);
    if (value) yield { scanner: 'line', sep: m[3], key: m[2], keyStart, keyColumn: keyStart - m.index, ...value };
  }
  QUOTED_PAIR_RE.lastIndex = 0;
  while ((m = QUOTED_PAIR_RE.exec(text))) {
    let pos = m.index + m[0].length;
    if (text[pos] === '\r') pos++;
    if (pos >= text.length || text[pos] === '\n') {
      // The value starts on a later line: a JSON value after whitespace, or
      // an indented YAML region.
      let next = pos;
      while (next < text.length && /\s/.test(text[next])) next++;
      JSON_VALUE_START.lastIndex = next;
      if (!JSON_VALUE_START.test(text)) {
        const keyColumn = m.index - (text.lastIndexOf('\n', m.index) + 1);
        yield { scanner: 'quoted', key: m[2], keyStart: m.index + 1, keyColumn, regionLineEnd: pos };
        continue;
      }
      pos = next;
    }
    const value = readInlineValue(text, pos);
    if (value) yield { scanner: 'quoted', key: m[2], keyStart: m.index + 1, ...value };
  }
  FLOW_PAIR_RE.lastIndex = 0;
  while ((m = FLOW_PAIR_RE.exec(text))) {
    const value = readInlineValue(text, m.index + m[0].length, FLOW_VALUE);
    if (value) yield { scanner: 'flow', singleLine: true, key: m[1], keyStart: m.index, ...value };
  }
  // Every position inside one unquoted run ends at the same place, so reuse the
  // last run's end; this keeps `a=b=c=…` chains linear instead of re-scanning.
  let runStart = -1;
  let runStop = -1;
  INLINE_PAIR_RE.lastIndex = 0;
  while ((m = INLINE_PAIR_RE.exec(text))) {
    if (seen.has(m.index)) continue;
    const pos = m.index + m[0].length;
    let value;
    if (pos > runStart && pos < runStop) {
      value = { start: pos, end: runStop, quoted: false };
    } else {
      value = readInlineValue(text, pos);
      if (value && !value.quoted) [runStart, runStop] = [value.start, value.end];
    }
    if (value) yield { scanner: 'inline', singleLine: true, key: m[1], keyStart: m.index, ...value };
  }
}

// Regions are sorted by start and may nest (a quoted header inside a header
// line), so compare against the furthest end seen up to each start.
function insideAny(regionStarts, regionMaxEnds, pos) {
  const i = lowerBound(regionStarts, pos + 1) - 1;
  return i >= 0 && pos < regionMaxEnds[i];
}

function locatePairs(text, headerRegions, delegableCredentials, enabled) {
  const spans = [];
  const entropyMatches = [];
  const credentials = [...delegableCredentials].sort((a, b) => a.start - b.start);
  const credStarts = credentials.map((c) => c.start);
  // A URL is left to its credential rule only if that rule's replacement is
  // enabled, and a Sentry DSN key only under a `dsn` key: a 32-hex username
  // alone doesn't make `TOKEN=https://…/reset/x` a DSN.
  const delegatesToCredential = (start, end, key) => {
    let i = lowerBound(credStarts, start);
    if (i >= credStarts.length || credStarts[i] >= end) return false;
    for (; i < credStarts.length && credStarts[i] < end; i++) {
      if (!credentials[i].redacted && !enabled.has(credentials[i].type)) return false;
      if (credentials[i].dsn && !compactKey(key).includes('dsn')) return false;
    }
    return true;
  };
  const regionStarts = headerRegions.map((r) => r[0]);
  const regionMaxEnds = [];
  for (const [, end] of headerRegions) regionMaxEnds.push(Math.max(end, regionMaxEnds.at(-1) ?? -1));
  // Per scanner, the end of the last value masked as a region. Keys arrive in
  // position order within a scanner, so later keys inside it are already
  // covered; skipping them keeps nested input linear.
  const maskedUntil = { line: -1, quoted: -1, flow: -1, inline: -1 };
  let anchors = null;
  let continuedFrom = -1;
  let continuedTo = -1;
  const resolvedAliases = new Set();
  // An alias in a sensitive value masks every definition of its anchor:
  // choosing one could choose the wrong one.
  // A target can hold aliases of its own (`&group [*base]`); those are queued
  // too. Each name is resolved once, so chains and cycles end.
  const maskAliasTargets = (names, type) => {
    const queue = [...names];
    while (queue.length) {
      const name = queue.pop();
      if (resolvedAliases.has(name)) continue;
      resolvedAliases.add(name);
      anchors ??= yamlAnchors(text);
      for (const at of anchors.get(name) ?? []) {
        const target = anchoredValue(text, at, name);
        if (!target || target.end <= target.start || REDACTED_VALUE.test(text.slice(target.start, target.end))) continue;
        spans.push({ start: target.start, end: target.end, type });
        for (const alias of aliasesIn(text, target.start, target.end)) queue.push(alias);
      }
    }
  };
  // Per scanner, how far masked values have been searched for aliases. Values
  // from one scanner arrive in order and can overlap (`a=b=c`), so each part of
  // the text is searched once; the margin catches an alias cut at the boundary.
  const aliasSearchedUntil = { line: -1, quoted: -1, flow: -1, inline: -1 };
  // Masks a sensitive value. A region (`advance`) covers any keys inside it.
  const mask = (pair, start, end, type, advance = true) => {
    if (REDACTED_VALUE.test(text.slice(start, end))) return;
    spans.push({ start, end, type });
    if (advance) maskedUntil[pair.scanner] = end;
    anchors ??= yamlAnchors(text);
    if (anchors.size === 0) return;
    const from = Math.max(start, aliasSearchedUntil[pair.scanner] - 130);
    if (from < end) maskAliasTargets(aliasesIn(text, from, end), type);
    aliasSearchedUntil[pair.scanner] = Math.max(aliasSearchedUntil[pair.scanner], end);
  };
  for (const pair of scanPairs(text)) {
    if (pair.keyStart < maskedUntil[pair.scanner]) continue;
    if (insideAny(regionStarts, regionMaxEnds, pair.keyStart)) continue;
    const keyType = sensitiveKeyType(pair.key);
    // A disabled category doesn't claim the value, so rules for what's inside still run.
    const type = keyType && enabled.has(keyType) ? keyType : null;
    if (pair.regionLineEnd !== undefined) {
      const region = type && indentedRegion(text, pair.regionLineEnd, pair.keyColumn);
      if (region) mask(pair, region.start, region.end, type);
      continue;
    }
    if (pair.alias !== undefined) {
      if (type) maskAliasTargets([pair.alias], type);
      continue;
    }
    // A YAML plain value may continue on more-indented lines. The whole value
    // is settled before any exemption (`true`, a placeholder) or header rule.
    const below = type && pair.sep === ':' && !pair.quoted && indentedRegion(text, lineEndAt(text, pair.end), pair.keyColumn);
    if (below) {
      mask(pair, pair.start, below.end, type);
      continue;
    }
    // A sensitive inline log value runs on through `,` `;` `&` (`p@ss;word`)
    // unless another `key=` field follows. A value ending inside the last
    // continuation shares its end, which keeps `?t=a,b?t=a,b…` linear.
    let valueEnd = pair.end;
    if (type && pair.scanner === 'inline' && !pair.quoted) {
      if (pair.end > continuedFrom && pair.end < continuedTo) valueEnd = continuedTo;
      else [continuedFrom, continuedTo] = [pair.end, (valueEnd = inlineValueEnd(text, pair.end))];
    }
    const value = text.slice(pair.start, valueEnd);
    const literal = pair.scanner === 'quoted' ? QUOTED_KEY_LITERAL
      : pair.scanner === 'flow' ? FLOW_LITERAL
        : pair.sep === ':' ? YAML_LITERAL : null;
    if (REDACTED_VALUE.test(value) || (literal && !pair.quoted && literal.test(value))) continue;
    const headerName = pair.key.toLowerCase().replace(/_/g, '-');
    if (HEADER_NAMES.has(headerName)) {
      for (const span of headerValueSpans(headerName, text, pair.start, pair.end)) spans.push(span);
    } else if (type) {
      if (!pair.quoted && (value[0] === '[' || value[0] === '{')) {
        // A collection under a sensitive key is one value, plus any text glued to it.
        const end = Math.max(pair.end, runEnd(text, collectionEnd(text, pair.start, pair.singleLine)));
        if (!REDACTED_VALUE.test(text.slice(pair.start, end))) mask(pair, pair.start, end, type);
        continue;
      }
      // Only a credential in the value's own authority counts, not one in a URL
      // nested further in (`?next=redis://u:pw@…`).
      const authority = /^[A-Za-z][\w+.-]{1,20}:\/\/[^/?#\s]*/.exec(value);
      const isConnectionUrl = authority && delegatesToCredential(pair.start, pair.start + authority[0].length, pair.key);
      if (!isConnectionUrl) mask(pair, pair.start, valueEnd, type, false);
    } else if (!keyType && !isStructured(value) && enabled.has('TOKEN') && isHighEntropyToken(value)) {
      entropyMatches.push({ start: pair.start, end: pair.end, type: 'TOKEN', priority: 5 });
    }
  }
  return { spans, entropyMatches };
}

// ---------- detectors ----------

function runDetectors(text, enabled, opts) {
  const matches = [];
  for (const det of BASELINE_DETECTORS) {
    if (!enabled.has(det.placeholderType)) continue;
    const re = det.pattern;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text))) {
      if (m[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      if (det.validate && !det.validate(m, text, m.index, opts)) continue;
      matches.push({ start: m.index, end: m.index + m[0].length, type: det.placeholderType, priority: det.priority });
    }
  }
  return matches;
}

// User patterns from the Custom patterns dialog, and spans an earlier
// pattern-only run found (`extraMatches`), both as detector matches so
// resolve() merges them with everything else and nothing is masked twice.
// A match wholly inside a placeholder from an earlier scrub is skipped, so
// re-scrubbing output leaves `[CUSTOM_1_1]` alone; one reaching past it is
// kept and masks the placeholder with its surroundings.
const CUSTOM_PRIORITY = 20;

function customMatches(text, options) {
  const matches = [];
  const custom = (start, end, type) => ({ start, end, type, priority: CUSTOM_PRIORITY, custom: true });
  const placeholders = options.customPatterns?.length
    ? Array.from(text.matchAll(EXISTING_PLACEHOLDER), (m) => [m.index, m.index + m[0].length])
    : [];
  for (const { source, type } of options.customPatterns ?? []) {
    let p = 0; // matches come in order, so one pass over the placeholders
    for (const m of text.matchAll(new RegExp(source, 'g'))) {
      if (!m[0]) continue;
      const start = m.index;
      const end = start + m[0].length;
      while (p < placeholders.length && placeholders[p][1] <= start) p++;
      if (p < placeholders.length && placeholders[p][0] <= start && end <= placeholders[p][1]) continue;
      matches.push(custom(start, end, type));
    }
  }
  for (const [start, end, type] of options.extraMatches ?? []) matches.push(custom(start, end, type));
  return matches;
}

// ---------- resolution ----------

// Returns sorted, non-overlapping [start, end, type] spans to mask.
// - A built-in detector match with exactly a located value's range names its type
//   (`Bearer <jwt>` → JWT). A custom match doesn't: the key-name rule ranks above it.
// - Anything overlapping a located value is masked with it, as one span of the longest
//   located value's type, so no fragment of a sensitive value is exposed.
// - Otherwise overlapping detector matches merge, labelled by the highest priority.
function resolve(locatorSpans, detectorMatches, enabled) {
  const exact = new Map();
  for (const d of detectorMatches) {
    if (d.custom) continue;
    const key = `${d.start}:${d.end}`;
    if (!exact.has(key) || d.priority > exact.get(key).priority) exact.set(key, d);
  }
  const items = [];
  for (const l of locatorSpans) {
    const type = exact.get(`${l.start}:${l.end}`)?.type ?? l.type;
    if (enabled.has(type)) items.push({ start: l.start, end: l.end, type, locatorLen: l.end - l.start });
  }
  for (const d of detectorMatches) items.push({ ...d, locatorLen: 0 });
  items.sort((a, b) => a.start - b.start || b.end - a.end);

  const out = [];
  let cur = null;
  for (const it of items) {
    if (!cur || it.start >= cur.end) {
      if (cur) out.push([cur.start, cur.end, cur.type]);
      cur = { ...it };
      continue;
    }
    cur.end = Math.max(cur.end, it.end);
    const wins = it.locatorLen
      ? it.locatorLen > cur.locatorLen
      : !cur.locatorLen && it.priority > cur.priority;
    if (wins) Object.assign(cur, { type: it.type, locatorLen: it.locatorLen, priority: it.priority });
  }
  if (cur) out.push([cur.start, cur.end, cur.type]);
  return out;
}

// ---------- public entry points ----------

// The spans to mask, as sorted, non-overlapping [start, end, type]. Pure, so it
// can run in a stateless worker; placeholders are assigned by applySpans.
export function findSpans(text, options = {}) {
  const enabled = new Set(options.enabledTypes ?? DEFAULT_ENABLED_TYPES);
  const opts = { includePrivateIps: Boolean(options.includePrivateIps) };
  const custom = customMatches(text, options);
  if (!enabled.size) return resolve([], custom, enabled); // a custom-pattern-only run

  const headers = locateHeaders(text);
  const urlSpans = locateUrls(text);
  const pairs = locatePairs(text, headers.regions, urlSpans.filter((s) => s.delegable), enabled);
  const detectorMatches = runDetectors(text, enabled, opts).concat(pairs.entropyMatches, custom);
  const located = [...headers.spans, ...urlSpans.filter((s) => !s.redacted), ...pairs.spans];
  return resolve(located, detectorMatches, enabled);
}

// A placeholder already in the input, e.g. from an earlier scrub.
const EXISTING_PLACEHOLDER = /\[([A-Z][A-Z0-9_]{0,40})_(\d{1,9})\]/g;

// Replaces spans with placeholders from the session's map, adding new values to it.
export function applySpans(text, spans, session) {
  // New values are numbered after placeholders already in the input, so
  // `[EMAIL_1]` from an earlier scrub never comes to look like a new address.
  for (const m of text.matchAll(EXISTING_PLACEHOLDER)) {
    const n = Number(m[2]);
    if (n > (session.nextIndexByType.get(m[1]) || 0)) session.nextIndexByType.set(m[1], n);
  }

  const parts = [];
  const segments = [];
  const replacementCountsByType = {};
  let cursor = 0;
  let outLen = 0;
  for (const [start, end, type] of spans) {
    const raw = text.slice(start, end);
    let token = session.tokenByValue.get(raw);
    if (!token) {
      const n = (session.nextIndexByType.get(type) || 0) + 1;
      session.nextIndexByType.set(type, n);
      token = `[${type}_${n}]`;
      session.tokenByValue.set(raw, token);
    }
    const emittedType = token.slice(1, token.lastIndexOf('_'));
    parts.push(text.slice(cursor, start), token);
    outLen += start - cursor;
    segments.push([outLen, outLen + token.length, emittedType]);
    outLen += token.length;
    replacementCountsByType[emittedType] = (replacementCountsByType[emittedType] || 0) + 1;
    cursor = end;
  }
  parts.push(text.slice(cursor));

  return { output: parts.join(''), segments, replacementCountsByType };
}

export function sanitize(text, options = {}, session = createSession()) {
  return applySpans(text, findSpans(text, options), session);
}
