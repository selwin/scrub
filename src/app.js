// UI wiring. The build inlines this after the engine's <script id="engine">, so
// findSpans, applySpans, createSession and the type lists are globals here.

const PREVIEW_MAX_LINES = 2000;
const PREVIEW_MAX_CHARS = 200_000;
const INPUT_DEBOUNCE_MS = 150;
const COPIED_FEEDBACK_MS = 1500;
const CUSTOM_PATTERN_TIMEOUT_MS = 2000;
const MAX_PATTERN_LENGTH = 500;
const SETTINGS_KEY = 'scrub.settings';
const PATTERNS_KEY = 'scrub.patterns';
const LLM_NOTE = 'Sensitive values were replaced with placeholders like [EMAIL_1]; the same placeholder always refers to the same value.';
const TYPE_LABELS = {
  EMAIL: 'Email', PHONE: 'Phone', NIK: 'NIK', NPWP: 'NPWP', CARD: 'Card', JWT: 'JWT', TOKEN: 'Token',
  AWS_KEY: 'AWS key', AWS_SECRET: 'AWS secret', SECRET: 'Secret', PASSWORD: 'Password', IP: 'IP', NAME: 'Name',
};

const $ = (id) => document.getElementById(id);

// ---------- engine client ----------
// The worker only finds spans. The session (placeholder map) lives here, so
// killing the worker loses nothing.

function workerMain() {
  self.onmessage = ({ data: { id, text, opts } }) => {
    self.postMessage({ id, started: true });
    try {
      self.postMessage({ id, spans: findSpans(text, opts) });
    } catch (err) {
      self.postMessage({ id, error: String((err && err.message) || err) });
    }
  };
}

// `answered` is per worker: whether the current one has ever replied.
const engine = { url: null, worker: null, answered: false, pending: new Map(), nextId: 1 };

function spawnWorker() {
  try {
    engine.url ??= URL.createObjectURL(new Blob(
      [`${$('engine').textContent}\n(${workerMain})();`],
      { type: 'text/javascript' },
    ));
    const worker = new Worker(engine.url);
    engine.answered = false;
    worker.onmessage = onWorkerMessage;
    worker.onerror = (event) => {
      event.preventDefault();
      // A worker that never answered is unavailable (a blocked Blob worker can
      // fail after construction): its requests move to the main thread.
      restartWorker(new Error(event.message || 'Worker failed'), !engine.answered);
    };
    return worker;
  } catch {
    return null;
  }
}

function useMainThread() {
  engine.worker = null;
  document.documentElement.dataset.engine = 'main';
}

function runOnMainThread(req) {
  // A user's pattern can't be stopped on the main thread, so it never runs there.
  if (req.opts.customPatterns?.length) {
    req.reject(Object.assign(new Error('Custom patterns need the background worker'), { needsWorker: true }));
    return;
  }
  try {
    req.resolve(findSpans(req.text, req.opts));
  } catch (err) {
    req.reject(err);
  }
}

function onWorkerMessage({ data }) {
  engine.answered = true;
  document.documentElement.dataset.engine = 'worker';
  // A failed findSpans is handled like a timeout: the worker is replaced.
  if (data.error) {
    restartWorker(new Error(data.error), false);
    return;
  }
  const req = engine.pending.get(data.id);
  if (!req) return;
  if (data.started) {
    // The timeout runs from when the worker starts this request, not from when
    // it was queued, so waiting behind another file never counts against it.
    // The error names the request that timed out; the others reject with it too.
    if (req.timeoutMs) {
      req.timer = setTimeout(() => restartWorker(Object.assign(new Error('Timed out'), { opts: req.opts }), false), req.timeoutMs);
    }
    return;
  }
  engine.pending.delete(data.id);
  clearTimeout(req.timer);
  req.resolve(data.spans);
}

// Terminates the worker and settles every request it held: on the main thread
// when falling back, otherwise rejected, with a replacement worker spawned.
function restartWorker(err, fallBack) {
  engine.worker.terminate();
  const requests = [...engine.pending.values()];
  engine.pending.clear();
  for (const req of requests) clearTimeout(req.timer);
  if (fallBack) {
    useMainThread();
    requests.forEach(runOnMainThread);
    return;
  }
  engine.worker = spawnWorker();
  if (!engine.worker) useMainThread();
  for (const req of requests) req.reject(err);
}

// Resolves with findSpans(text, opts). On a timeout or error the worker is
// replaced and every pending request rejects.
function runSpans(text, opts, timeoutMs) {
  return new Promise((resolve, reject) => {
    const req = { text, opts, resolve, reject, timeoutMs, timer: 0 };
    if (!engine.worker) {
      runOnMainThread(req);
      return;
    }
    const id = engine.nextId++;
    engine.pending.set(id, req);
    engine.worker.postMessage({ id, text, opts });
  });
}

engine.worker = spawnWorker();
if (!engine.worker) useMainThread();

// ---------- state ----------

// Only rule on/off settings are stored, plus custom patterns when the user
// ticks "Remember"; never content or placeholder maps.
function loadStored(key) {
  try {
    return JSON.parse(localStorage.getItem(key));
  } catch {
    return null;
  }
}

function store(key, value) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage blocked: settings last for this tab only.
  }
}

const storedSettings = loadStored(SETTINGS_KEY) ?? {};
const settings = {
  enabledTypes: Array.isArray(storedSettings.enabledTypes)
    ? ALL_TYPES.filter((t) => storedSettings.enabledTypes.includes(t))
    : [...DEFAULT_ENABLED_TYPES],
  includePrivateIps: storedSettings.includePrivateIps === true,
  llmNote: storedSettings.llmNote !== false,
  savePatterns: storedSettings.savePatterns === true,
};
const saveSettings = () => store(SETTINGS_KEY, settings);

function validatePattern(source) {
  if (!source) return 'Enter a pattern.';
  if (source.length > MAX_PATTERN_LENGTH) return `Patterns are limited to ${MAX_PATTERN_LENGTH} characters.`;
  try {
    new RegExp(source, 'g'); // compiling is safe; only matching can run away
  } catch (err) {
    return `Not a valid pattern: ${err.message}`;
  }
  return null;
}

// Entries are { id, source, enabled }; pattern n masks its matches as CUSTOM_n.
const patterns = { list: [], nextId: 1 };
if (settings.savePatterns) {
  const saved = loadStored(PATTERNS_KEY);
  patterns.list = (Array.isArray(saved) ? saved : [])
    .filter((p) => Number.isInteger(p?.id) && typeof p.source === 'string' && !validatePattern(p.source))
    .map((p) => ({ id: p.id, source: p.source, enabled: p.enabled !== false }));
  patterns.nextId = Math.max(0, ...patterns.list.map((p) => p.id)) + 1;
}
const savePatterns = () => store(PATTERNS_KEY, settings.savePatterns ? patterns.list : null);
const patternType = (p) => `CUSTOM_${p.id}`;
const typeLabel = (type) => TYPE_LABELS[type] ?? type.replace(/^CUSTOM_(\d+)$/, 'Custom $1');

const state = {
  session: createSession(),
  firstUsedMode: null, // 'text' | 'files', fixes the row order until both rows are empty
  text: null, // last completed applySpans result; kept while an edit is pending
  textPending: false,
  textError: null,
  textGeneration: 0, // replies from an older generation are dropped
  textShowAll: false,
  files: [], // entries in drop order; see addFiles
  filesGeneration: 0, // bumped by Clear and re-runs; stale file loops stop
  filesLoopGen: null, // generation of the running file loop, null when idle
  filesEpoch: 0, // bumped only by Clear, so a folder walk that ends after it is dropped
  filesQueue: Promise.resolve(), // batches join the list in the order they arrived
  filesReading: 0, // batches accepted but still being read
  filesRunStarted: 0,
  filesStats: { bytes: 0, ms: 0 }, // over all listed files, so the two always match
  totals: {}, // masked counts by type, text and files together
  lastScrubMs: null,
};

const els = {
  rows: $('rows'),
  textRow: $('text-row'),
  input: $('text-input'),
  inputTitle: $('text-input-title'),
  stats: $('text-stats'),
  status: $('text-status'),
  labelNote: $('text-label-note'),
  output: $('text-output'),
  showAll: $('text-show-all'),
  copy: $('text-copy'),
  copyStatus: $('text-copy-status'),
  download: $('text-download'),
  summary: $('summary'),
  announcer: $('announcer'),
  notice: $('notice'),
  previewDialog: $('preview-dialog'),
  pvTitle: $('pv-title'),
  pvMeta: $('pv-meta'),
  pvMasked: $('pv-masked'),
  pvDownload: $('pv-download'),
  pvCopy: $('pv-copy'),
  pvStatus: $('pv-status'),
  pvBody: $('pv-body'),
  pvShowAll: $('pv-show-all'),
  pvPosition: $('pv-position'),
  pvPrev: $('pv-prev'),
  pvNext: $('pv-next'),
  rulesDialog: $('rules-dialog'),
  rulesList: $('rules-list'),
  optPrivateIps: $('opt-private-ips'),
  optLlmNote: $('opt-llm-note'),
  patternsDialog: $('patterns-dialog'),
  patternForm: $('pattern-form'),
  patternInput: $('pattern-input'),
  patternError: $('pattern-error'),
  patternsList: $('patterns-list'),
  patternsEmpty: $('patterns-empty'),
  optSavePatterns: $('opt-save-patterns'),
  shortcutsDialog: $('shortcuts-dialog'),
  manualCopyDialog: $('copy-dialog'),
  manualCopyText: $('copy-text'),
  filesRow: $('files-row'),
  filesLabelNote: $('files-label-note'),
  dropHint: $('drop-hint'),
  dropStats: $('drop-stats'),
  fileInput: $('file-input'),
  folderInput: $('folder-input'),
  filesMeta: $('files-meta'),
  filesCopyAll: $('files-copy-all'),
  filesZip: $('files-zip'),
  filesCopyStatus: $('files-copy-status'),
  filesList: $('files-list'),
  dropOverlay: $('drop-overlay'),
};

const isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;

// ---------- custom patterns in the scrub pipeline ----------

const activePatterns = () => patterns.list.filter((p) => p.enabled);
const NO_WORKER_NOTICE = 'Custom patterns were switched off: this browser blocked the background worker they need.';

// Built-in spans plus each enabled custom pattern's. Each pattern runs alone,
// built-ins off, in its own timed worker request, so a runaway one is stopped
// and switched off; its spans then join the main request as detector matches.
// `where` names the input in the notice: "pasted text" or a sanitized path.
async function findAllSpans(text, where) {
  let active = activePatterns();
  if (active.length && !engine.worker) {
    disablePatterns(active, NO_WORKER_NOTICE);
    active = [];
  }
  let extraMatches = [];
  for (const p of active) {
    const opts = { enabledTypes: [], customPatterns: [{ source: p.source, type: patternType(p) }] };
    try {
      extraMatches = extraMatches.concat(await runSpans(text, opts, CUSTOM_PATTERN_TIMEOUT_MS));
    } catch (err) {
      if (err.opts === opts) disablePatterns([p], `Custom pattern '${p.source}' was switched off: it took too long on ${where}.`);
      else if (err.needsWorker) disablePatterns(active, NO_WORKER_NOTICE);
      throw err;
    }
  }
  return runSpans(text, { ...scrubOpts(), extraMatches });
}

// A timeout restarts the worker, failing every request in flight, so after
// switching the patterns off everything is scrubbed again (once).
let rescrubQueued = false;
function disablePatterns(list, message) {
  const live = list.filter((p) => p.enabled);
  if (!live.length) return;
  for (const p of live) p.enabled = false;
  savePatterns();
  announce(message, els.notice);
  renderPatternsList();
  if (rescrubQueued) return;
  rescrubQueued = true;
  setTimeout(() => {
    rescrubQueued = false;
    rescrubAll();
  });
}

// ---------- text row ----------

let debounceTimer = 0;

// Newlines, plus one for a last line without one: a trailing newline ends the
// last line rather than starting a new one ("a\n" is 1 line, "a\n\n" is 2).
function countLines(text) {
  let lines = text && !text.endsWith('\n') ? 1 : 0;
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) lines++;
  return lines;
}

function updateTextStats() {
  const text = els.input.value;
  els.stats.textContent = text ? `${plural(countLines(text), 'line')} · ${plural(text.length, 'char')}` : '';
}

async function scrubText() {
  clearTimeout(debounceTimer);
  const text = els.input.value;
  if (!text) {
    clearText();
    return;
  }
  const gen = ++state.textGeneration;
  updateTextStats();
  state.textError = null;
  state.firstUsedMode ??= 'text';
  state.textPending = true;
  render();
  const started = performance.now();
  let spans;
  try {
    spans = await findAllSpans(text, 'pasted text');
  } catch (err) {
    if (gen !== state.textGeneration) return;
    // No output is better than output that doesn't match the input.
    state.text = null;
    state.textPending = false;
    state.textError = `Scrub failed: ${err.message}`;
    announce(state.textError);
    render();
    return;
  }
  if (gen !== state.textGeneration) return;
  state.text = applySpans(text, spans, state.session);
  state.textPending = false;
  state.textShowAll = false;
  state.lastScrubMs = Math.round(performance.now() - started);
  render();
}

function scrubOpts() {
  return { enabledTypes: settings.enabledTypes, includePrivateIps: settings.includePrivateIps };
}

const filesEmpty = () => state.files.length === 0;

function clearText() {
  clearTimeout(debounceTimer);
  state.textGeneration++;
  els.input.value = '';
  Object.assign(state, { text: null, textPending: false, textError: null });
  updateTextStats();
  resetIfIdle();
  render();
}

// Both rows empty and no drop on its way: back to the empty state, with a
// fresh placeholder map.
function resetIfIdle() {
  if (els.input.value || !filesEmpty() || state.filesReading) return;
  state.firstUsedMode = null;
  state.session = createSession();
  state.lastScrubMs = null; // the footer timing described content that is gone
}

// End of the preview: the first PREVIEW_MAX_LINES lines or PREVIEW_MAX_CHARS
// characters, whichever comes first.
function previewEnd(output) {
  const end = Math.min(output.length, PREVIEW_MAX_CHARS);
  let lines = 0;
  for (let i = output.indexOf('\n'); i >= 0 && i < end; i = output.indexOf('\n', i + 1)) {
    if (++lines === PREVIEW_MAX_LINES) return i;
  }
  return end;
}

function placeholderSpan(text) {
  const span = document.createElement('span');
  span.className = 'ph';
  span.textContent = text;
  return span;
}

// Renders output with placeholder spans; returns whether it was truncated.
function renderOutput(pre, { output, segments }, showAll) {
  let end = showAll ? output.length : previewEnd(output);
  const frag = document.createDocumentFragment();
  let cursor = 0;
  for (const [start, stop] of segments) {
    if (start >= end) break;
    end = Math.max(end, stop); // never cut a placeholder in half
    frag.append(output.slice(cursor, start), placeholderSpan(output.slice(start, stop)));
    cursor = stop;
  }
  frag.append(output.slice(cursor, end));
  pre.replaceChildren(frag);
  return end < output.length;
}

let renderedText = null;
let renderedShowAll = false;

const PLACEHOLDER_ALONE = 'Paste logs, stack traces, JSON, SQL, .env … it scrubs as soon as you paste.';
const PLACEHOLDER_WITH_FILES = 'Paste logs, stack traces, JSON, SQL … scrubbed with the same placeholders as your files.';

function renderTextRow() {
  const showOutputCard = Boolean(state.text || state.textPending || state.textError);
  const hasInput = Boolean(els.input.value);
  els.textRow.toggleAttribute('data-has-output', showOutputCard);
  els.textRow.toggleAttribute('data-has-input', hasInput);
  els.inputTitle.textContent = hasInput ? 'Pasted text' : 'Paste text';
  els.input.placeholder = filesEmpty() ? PLACEHOLDER_ALONE : PLACEHOLDER_WITH_FILES;
  els.labelNote.textContent = hasInput ? 'pasted' : 'paste to scrub';
  els.status.textContent = state.textPending ? 'Scrubbing…' : state.textError ?? '';
  const ready = Boolean(state.text) && !state.textPending;
  els.copy.disabled = !ready;
  els.download.disabled = !ready;
  if (state.text !== renderedText || state.textShowAll !== renderedShowAll) {
    renderedText = state.text;
    renderedShowAll = state.textShowAll;
    resetCopyFeedback(els.copy, els.copyStatus);
    const truncated = state.text ? renderOutput(els.output, state.text, state.textShowAll) : false;
    if (!state.text) els.output.replaceChildren();
    els.showAll.hidden = !truncated;
  }
}

// ---------- files row ----------

const DROP_HINT = '.log .txt .json .csv .env .yaml .sql and any other text file';
const SKIP_LABELS = {
  large: 'Skipped · too large',
  binary: 'Skipped · not text',
  unreadable: 'Skipped · could not read',
  folder: 'Skipped · folder not fully read',
};
let nextFileId = 1;

const filesBusy = () => state.filesLoopGen !== null;
// Copy all and Download .zip cover every accepted file, so they wait for drops
// still being read as well as for the scrub loop.
const filesExportReady = () => !state.filesReading && !filesBusy() && state.files.some((f) => f.status === 'done');
const doneFiles = () => state.files.filter((f) => f.status === 'done');
const maskedCount = (counts) => Object.values(counts).reduce((sum, n) => sum + n, 0);

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

// The whole path is sanitized in one call, so a value spanning folder names
// is masked as one. The raw path is never rendered.
function scrubPath(f) {
  const { output, replacementCountsByType } = sanitize(f.rawPath, scrubOpts(), state.session);
  f.path = output;
  f.pathCounts = replacementCountsByType;
}

// Every entry goes through the loop, skipped ones too. With custom patterns
// on, the path can only be masked in the worker, so until then the row shows
// a neutral label ("File 2") instead of a partly masked path.
function resetFile(f) {
  if (activePatterns().length) Object.assign(f, { path: null, pathCounts: {} });
  else scrubPath(f);
  Object.assign(f, { status: 'pending', reason: null, result: null });
  updateFileRow(f);
}

const fileLabel = (f) => f.path ?? f.label;

// Claims the files row at once and adds the batch when it is read, in the
// order batches arrived, even if a folder walk finishes after a later batch.
// `items` is a list, or a promise of one, of `{ file, path, readError? }`.
function enqueueFiles(items) {
  const epoch = state.filesEpoch;
  state.firstUsedMode ??= 'files';
  state.filesReading++;
  const ready = Promise.resolve(items).catch(() => []);
  state.filesQueue = state.filesQueue.then(() => ready).then((list) => {
    if (epoch !== state.filesEpoch) return; // cleared while it was read
    state.filesReading--;
    if (list.length) addFiles(list);
    else resetIfIdle();
    render();
  });
  render();
}

// The File handle is kept (not its text) so a settings change can re-read it.
// An item that couldn't be read is listed with its readError as the reason.
function addFiles(items) {
  state.firstUsedMode ??= 'files';
  resetCopyFeedback(els.filesCopyAll, els.filesCopyStatus);
  for (const { file, path, readError } of items) {
    const f = { id: nextFileId++, file, rawPath: path, size: file?.size ?? 0, readError, el: null };
    state.files.push(f);
    f.label = `File ${state.files.length}`;
    resetFile(f);
  }
  processFiles();
}

function processFiles() {
  if (state.filesLoopGen === state.filesGeneration) return;
  state.filesLoopGen = state.filesGeneration;
  state.filesRunStarted = performance.now();
  runFileLoop(state.filesGeneration);
}

// One file at a time, in drop order, so placeholders are numbered in that
// order. Files added while it runs are picked up at the end of the array.
// Per file only its row and the progress line change; totals that scan the
// list are rendered once at the end.
async function runFileLoop(gen) {
  for (let i = 0; i < state.files.length; i++) {
    const f = state.files[i];
    if (f.status !== 'pending') continue;
    els.filesMeta.textContent = progressText(i + 1);
    await scrubFile(f, gen);
    if (gen !== state.filesGeneration) return;
    updateFileRow(f);
  }
  state.filesLoopGen = null;
  state.filesStats.ms += performance.now() - state.filesRunStarted;
  render();
}

const progressText = (current) => (state.files.length === 1 ? 'Scrubbing…' : `Scrubbing file ${current} of ${state.files.length}`);

// Every write to `f` is behind a generation check: after a re-run the same
// entry belongs to a newer loop.
async function scrubFile(f, gen) {
  const current = () => gen === state.filesGeneration;
  const settle = (fields) => {
    if (current()) Object.assign(f, fields);
  };
  if (f.path === null) {
    // The whole-path rule, with every enabled rule and custom pattern.
    try {
      const spans = await findAllSpans(f.rawPath, f.label);
      if (!current()) return;
      const { output, replacementCountsByType } = applySpans(f.rawPath, spans, state.session);
      Object.assign(f, { path: output, pathCounts: replacementCountsByType });
    } catch (err) {
      settle({ status: 'error', reason: `Scrub failed: ${err.message}` });
      return;
    }
  }
  const skip = f.readError ?? (f.size > MAX_FILE_BYTES ? 'large' : null);
  if (skip) {
    settle({ status: 'skipped', reason: skip });
    return;
  }
  let bytes;
  try {
    // Sniff the start first, so a binary file of up to 50 MB is never loaded whole.
    bytes = new Uint8Array(await f.file.slice(0, SNIFF_BYTES).arrayBuffer());
    if (!current()) return;
    if (isBinary(bytes)) {
      state.filesStats.bytes += bytes.length;
      settle({ status: 'skipped', reason: 'binary' });
      return;
    }
    if (f.size > bytes.length) bytes = new Uint8Array(await f.file.arrayBuffer());
  } catch {
    settle({ status: 'skipped', reason: 'unreadable' });
    return;
  }
  if (!current()) return;
  state.filesStats.bytes += bytes.length;
  const text = new TextDecoder().decode(bytes);
  bytes = null;
  let spans;
  try {
    spans = await findAllSpans(text, f.path);
  } catch (err) {
    settle({ status: 'error', reason: `Scrub failed: ${err.message}` });
    return;
  }
  if (gen !== state.filesGeneration) return;
  const result = applySpans(text, spans, state.session);
  const counts = result.replacementCountsByType;
  for (const [type, n] of Object.entries(f.pathCounts)) counts[type] = (counts[type] || 0) + n;
  settle({ status: 'done', result });
}

const SVG_NS = 'http://www.w3.org/2000/svg';

// `id` is a sprite symbol such as '#i-copy'; the build checks every literal one.
function icon(id) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', id);
  svg.append(use);
  return svg;
}

function iconButton(action, iconId, ariaLabel, title) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'icon-btn';
  button.dataset.action = action;
  button.setAttribute('aria-label', ariaLabel);
  button.title = title;
  button.append(icon(iconId));
  return button;
}

const setIcon = (button, iconId) => button.querySelector('use').setAttribute('href', iconId);

function textSpan(className, text) {
  const span = document.createElement('span');
  span.className = className;
  span.textContent = text;
  return span;
}

// Rows are patched one at a time rather than re-rendered as a list, so big
// folders stay fast and a row's "Copied" feedback survives other rows finishing.
function updateFileRow(f) {
  if (!f.el) {
    f.el = document.createElement('li');
    f.el.className = 'file-row';
    f.el.dataset.id = f.id;
    els.filesList.append(f.el);
  }
  f.el.dataset.status = f.status;
  const fileIcon = icon('#i-file');
  fileIcon.classList.add('file-icon');
  const name = textSpan('file-name', fileLabel(f));
  name.title = fileLabel(f);
  const meta = textSpan('file-meta', '');
  const parts = [fileIcon, name, meta];
  if (f.status === 'done') {
    meta.append(
      textSpan('file-size', formatBytes(f.size)),
      textSpan('pill', `${maskedCount(f.result.replacementCountsByType).toLocaleString()} masked`),
    );
    const actions = document.createElement('div');
    actions.className = 'file-actions';
    actions.append(
      iconButton('preview', '#i-eye', `Preview ${f.path}`, 'Preview'),
      iconButton('copy', '#i-copy', `Copy sanitized ${f.path}`, 'Copy content'),
      iconButton('download', '#i-download', `Download sanitized ${f.path}`, 'Download'),
    );
    parts.push(actions);
  } else if (f.status === 'pending') {
    meta.append(textSpan('file-size', formatBytes(f.size)), textSpan('pill', 'Queued'));
  } else if (f.status === 'error') {
    const pill = textSpan('pill', 'Scrub failed');
    pill.title = f.reason;
    meta.append(pill);
  } else {
    meta.append(textSpan('pill', SKIP_LABELS[f.reason]));
  }
  f.el.replaceChildren(...parts);
}

function renderFilesRow() {
  const n = state.files.length;
  const busy = filesBusy();
  els.filesRow.toggleAttribute('data-has-output', n > 0);
  els.filesLabelNote.textContent = n ? `${n.toLocaleString()} dropped` : state.filesReading ? 'reading…' : 'drop to scrub';
  els.dropHint.textContent = n ? 'They join this batch and share the same placeholders.' : DROP_HINT;
  els.dropStats.hidden = !n;
  if (n) {
    const { bytes, ms } = state.filesStats;
    els.dropStats.textContent = `${plural(n, 'file')} dropped · ${formatBytes(bytes)} read locally` +
      (busy ? '' : ` in ${(ms / 1000).toFixed(1)} s`);
  }
  const done = doneFiles().length;
  const skipped = state.files.filter((f) => f.status === 'skipped').length;
  const failed = state.files.filter((f) => f.status === 'error').length;
  if (busy) {
    els.filesMeta.textContent = progressText(state.files.findIndex((f) => f.status === 'pending') + 1 || n);
  } else {
    els.filesMeta.textContent = `${done.toLocaleString()} scrubbed · ${skipped.toLocaleString()} skipped` +
      (failed ? ` · ${failed.toLocaleString()} failed` : '');
  }
  els.filesCopyAll.disabled = !filesExportReady();
  els.filesZip.disabled = !filesExportReady();
}

function clearFiles() {
  state.filesGeneration++;
  state.filesEpoch++;
  state.filesReading = 0;
  state.filesQueue = Promise.resolve(); // new drops don't wait for canceled walks
  state.files = [];
  state.filesLoopGen = null;
  state.filesStats = { bytes: 0, ms: 0 };
  els.filesList.replaceChildren();
  resetCopyFeedback(els.filesCopyAll, els.filesCopyStatus);
  resetIfIdle();
  render();
}

// Re-runs both rows on the same session, so every value keeps its placeholder.
// Called by the Settings dialog (Stage 5).
function rescrubAll() {
  if (els.input.value) scrubText();
  state.filesGeneration++;
  state.filesLoopGen = null;
  state.filesStats = { bytes: 0, ms: 0 };
  resetCopyFeedback(els.filesCopyAll, els.filesCopyStatus);
  state.files.forEach(resetFile);
  processFiles();
  render();
}

// Clearing hides the row's Clear button (the text one with the input, the
// files one with the output card), so keyboard focus moves to where the
// next input starts. Only for the user's own Clear, not other resets.
function clearTextKeepFocus() {
  clearText();
  els.input.focus();
}

function clearFilesKeepFocus() {
  clearFiles();
  $('browse-files').focus();
}

function fileFromRow(target) {
  const id = Number(target.closest('.file-row')?.dataset.id);
  return state.files.find((f) => f.id === id && f.status === 'done');
}

const downloadFile = (f) => download(safeZipPath(f.path).split('/').pop(), f.result.output);

function copyAllFiles() {
  const done = doneFiles();
  if (!filesExportReady()) return;
  const payload = promptForFiles(done.map((f) => ({ path: f.path, output: f.result.output })), settings.llmNote ? LLM_NOTE : '');
  copyToClipboard(els.filesCopyAll, els.filesCopyStatus, payload, `Copied ${plural(done.length, 'file')} as one prompt`);
}

// client-zip (vendored by the build) streams the archive into a Blob.
async function saveZip() {
  const done = doneFiles();
  if (!filesExportReady()) return;
  let blob;
  try {
    blob = await downloadZip(zipEntries(done.map((f) => ({ path: f.path, output: f.result.output })))).blob();
  } catch (err) {
    announce(`Zip failed: ${err.message}`, els.filesCopyStatus, { visible: true });
    return;
  }
  download(`scrub-${timestamp()}.zip`, blob, 'application/zip');
}

// Walks a dropped entry; folders are read until readEntries returns nothing
// and sorted by name, so placeholder numbering doesn't depend on disk order.
// Nothing is dropped silently: an unreadable file, or a folder that stopped
// listing partway, comes back as an item with a readError.
async function walkEntry(entry) {
  const path = entry.fullPath.replace(/^\/+/, '') || entry.name;
  if (entry.isFile) {
    try {
      return [{ file: await new Promise((resolve, reject) => entry.file(resolve, reject)), path }];
    } catch {
      return [{ file: null, path, readError: 'unreadable' }];
    }
  }
  if (!entry.isDirectory) return [];
  const reader = entry.createReader();
  const children = [];
  let complete = true;
  try {
    for (;;) {
      const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      if (!batch.length) break;
      children.push(...batch);
    }
  } catch {
    complete = false;
  }
  children.sort((a, b) => a.name.localeCompare(b.name));
  const items = (await Promise.all(children.map(walkEntry))).flat();
  if (!complete) items.push({ file: null, path, readError: 'folder' });
  return items;
}

// Entries must be taken synchronously inside the drop handler; the walk after
// that is async. Items without an entry (synthetic drops) fall back to the file.
function collectDropped(dataTransfer) {
  const lists = [];
  if (dataTransfer.items) {
    for (const item of dataTransfer.items) {
      if (item.kind !== 'file') continue;
      const entry = item.webkitGetAsEntry?.();
      const file = entry ? null : item.getAsFile();
      if (entry) lists.push(walkEntry(entry));
      else if (file) lists.push([{ file, path: file.name }]);
    }
  } else {
    for (const file of dataTransfer.files) lists.push([{ file, path: file.name }]);
  }
  return Promise.all(lists).then((all) => all.flat());
}

// ---------- summary, footer ----------

function renderSummary() {
  els.summary.hidden = !state.firstUsedMode;
  const totals = {};
  const done = doneFiles();
  const fileCounts = done.map((f) => f.result.replacementCountsByType);
  for (const counts of [state.text?.replacementCountsByType ?? {}, ...fileCounts]) {
    for (const [type, n] of Object.entries(counts)) totals[type] = (totals[type] || 0) + n;
  }
  const rank = (type) => (ALL_TYPES.includes(type) ? ALL_TYPES.indexOf(type) : ALL_TYPES.length);
  const types = Object.keys(totals).filter((t) => totals[t] > 0).sort((a, b) => rank(a) - rank(b));
  const total = types.reduce((sum, t) => sum + totals[t], 0);
  const where = !done.length ? '' : state.text ? ` in text and ${plural(done.length, 'file')}` : ` across ${plural(done.length, 'file')}`;
  $('summary-total').textContent = `${total.toLocaleString()} masked${where}`;
  $('summary-chips').replaceChildren(...types.map((type) => {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.textContent = `${typeLabel(type)} ${totals[type].toLocaleString()}`;
    return chip;
  }));
  $('summary-note').hidden = settings.includePrivateIps;
  state.totals = totals;
  updateCounts();
  $('timing').textContent = state.lastScrubMs === null ? '' : ` · Scrubbed in ${state.lastScrubMs} ms`;
}

function render() {
  els.rows.dataset.state = state.firstUsedMode ? 'used' : 'empty';
  if (state.firstUsedMode) els.rows.dataset.first = state.firstUsedMode;
  else delete els.rows.dataset.first;
  renderTextRow();
  renderFilesRow();
  renderSummary();
  if (els.previewDialog.open) renderPreviewPosition();
}

// ---------- copy, download, announce ----------

// Writes to a live region (polite: the announcer, or a role="status").
// The region owns its message: a newer one replaces it and cancels its clear,
// so one button's timer never erases another button's message. A card's
// status region is shown only for `visible` messages; others are for screen
// readers alone.
function announce(message, region = els.announcer, { clearAfterMs = 0, visible = false } = {}) {
  clearStatus(region); // cleared first so the same message is announced again
  region.announceTimer = setTimeout(() => {
    region.toggleAttribute('data-visible', visible);
    region.textContent = message;
  }, 50);
  if (clearAfterMs) region.clearTimer = setTimeout(() => { region.textContent = ''; }, 50 + clearAfterMs);
}

function clearStatus(region) {
  clearTimeout(region.announceTimer);
  clearTimeout(region.clearTimer);
  region.textContent = '';
  region.removeAttribute('data-visible');
}

function resetCopyButton(button) {
  clearTimeout(button.copiedTimer);
  button.copyAttempt = null;
  setIcon(button, '#i-copy');
}

// Puts a copy button and its status back to rest, e.g. when the result it
// copied is replaced.
function resetCopyFeedback(button, status) {
  resetCopyButton(button);
  clearStatus(status);
}

// `status` is a visible role="status" element, possibly shared by several
// buttons: a blocked copy stays shown there, a successful one clears after
// the button's check.
async function copyToClipboard(button, status, payload, message) {
  resetCopyButton(button);
  // The payload is stale if, while the write is in flight, the result was
  // reset, the button was removed (a file row cleared or re-scrubbed), or its
  // dialog was closed (the preview). Then say nothing.
  const attempt = (button.copyAttempt = {});
  const current = () => button.copyAttempt === attempt && button.isConnected && !button.closest('dialog:not([open])');
  try {
    await navigator.clipboard.writeText(payload);
  } catch {
    if (current()) openManualCopy(payload);
    return;
  }
  if (!current()) return;
  setIcon(button, '#i-check');
  announce(message, status, { clearAfterMs: COPIED_FEEDBACK_MS });
  button.copiedTimer = setTimeout(() => resetCopyButton(button), COPIED_FEEDBACK_MS);
}

// The browser refused the clipboard: show the exact payload, selected, so
// ⌘C/Ctrl+C copies it. Closing returns focus to the button that opened it.
function openManualCopy(payload) {
  els.manualCopyText.value = payload;
  openDialog(els.manualCopyDialog);
  els.manualCopyText.focus();
  els.manualCopyText.setSelectionRange(0, payload.length);
}

function withNote(output) {
  return settings.llmNote ? `${LLM_NOTE}\n\n${output}` : output;
}

function copyTextOutput() {
  if (!state.text || state.textPending) return;
  copyToClipboard(els.copy, els.copyStatus, withNote(state.text.output), 'Copied sanitized text');
}

function timestamp() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`;
}

function download(name, content, type = 'text/plain;charset=utf-8') {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

// ---------- dialogs ----------

// Native modal dialogs: the page behind is inert, Esc closes them, and the
// page scroll stays locked while any is open.
// showModal() focuses the first control, which browsers draw with a focus ring
// even after a mouse click; focusing the dialog itself avoids that, and Tab
// still reaches the first control.
function openDialog(dialog) {
  document.documentElement.classList.add('modal-open');
  dialog.showModal();
  dialog.focus();
}

for (const dialog of document.querySelectorAll('dialog')) {
  dialog.addEventListener('close', () => {
    if (!document.querySelector('dialog[open]')) document.documentElement.classList.remove('modal-open');
  });
  // The dialog has no padding, so only a backdrop click targets it directly.
  dialog.addEventListener('click', (e) => {
    if (e.target === dialog) dialog.close();
  });
  for (const button of dialog.querySelectorAll('[data-close]')) button.addEventListener('click', () => dialog.close());
}

// Live counts in the settings dialogs, from the summary's totals.
function updateCounts() {
  for (const el of document.querySelectorAll('[data-count-for]')) {
    el.textContent = `${(state.totals[el.dataset.countFor] ?? 0).toLocaleString()} masked`;
  }
}

function countSpan(type) {
  const span = textSpan('count', '');
  span.dataset.countFor = type;
  return span;
}

function checkboxLabel(checked, text, data) {
  const label = document.createElement('label');
  const box = document.createElement('input');
  box.type = 'checkbox';
  box.checked = checked;
  Object.assign(box.dataset, data);
  label.append(box, text);
  return label;
}

// ----- preview -----

const preview = { id: null, showAll: false };
const previewedFile = () => state.files.find((f) => f.id === preview.id && f.status === 'done');

// One block per line, so CSS can number them. Placeholders never contain a
// newline, so each one sits inside a single line.
function renderLines(container, { output, segments }, end) {
  if (end === output.length && output.endsWith('\n')) end--;
  const frag = document.createDocumentFragment();
  let seg = 0;
  for (let start = 0; ; ) {
    let stop = output.indexOf('\n', start);
    if (stop === -1 || stop > end) stop = end;
    const line = document.createElement('div');
    line.className = 'line';
    let cursor = start;
    for (; seg < segments.length && segments[seg][0] < stop; seg++) {
      const [s, e] = segments[seg];
      line.append(output.slice(cursor, s), placeholderSpan(output.slice(s, e)));
      cursor = e;
    }
    line.append(output.slice(cursor, stop));
    frag.append(line);
    if (stop >= end) break;
    start = stop + 1;
  }
  container.replaceChildren(frag);
}

function renderPreview() {
  const f = previewedFile();
  if (!f) {
    els.previewDialog.close();
    return;
  }
  const { output, replacementCountsByType } = f.result;
  els.pvTitle.textContent = f.path;
  els.pvMeta.textContent = `${formatBytes(f.size)} · ${plural(countLines(output), 'line')}`;
  els.pvMasked.textContent = `${maskedCount(replacementCountsByType).toLocaleString()} masked`;
  els.pvDownload.setAttribute('aria-label', `Download sanitized ${f.path}`);
  els.pvCopy.setAttribute('aria-label', `Copy sanitized ${f.path} for LLM`);
  resetCopyFeedback(els.pvCopy, els.pvStatus);
  // The first 2,000 lines or 200,000 characters, like the text row, with Show all.
  const end = preview.showAll ? output.length : previewEnd(output);
  renderLines(els.pvBody, f.result, end);
  els.pvBody.scrollTop = 0;
  els.pvShowAll.hidden = end >= output.length;
  renderPreviewPosition();
}

function renderPreviewPosition() {
  const list = doneFiles();
  const index = list.findIndex((f) => f.id === preview.id);
  els.pvPosition.textContent = `File ${index + 1} of ${list.length} · use ← → to switch`;
  els.pvPrev.disabled = index <= 0;
  els.pvNext.disabled = index === list.length - 1;
}

function openPreview(f) {
  Object.assign(preview, { id: f.id, showAll: false });
  renderPreview();
  openDialog(els.previewDialog);
}

function movePreview(step) {
  const list = doneFiles();
  const next = list[list.findIndex((f) => f.id === preview.id) + step];
  if (!next) return;
  Object.assign(preview, { id: next.id, showAll: false });
  renderPreview();
}

function copyPreviewedFile() {
  const f = previewedFile();
  if (f) copyToClipboard(els.pvCopy, els.pvStatus, f.result.output, `Copied ${f.path}`);
}

els.previewDialog.addEventListener('keydown', (e) => {
  if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
    e.preventDefault();
    movePreview(e.key === 'ArrowLeft' ? -1 : 1);
  }
});
// Fires after the browser's own focus restore, so focus lands on the Preview
// button of the file shown last, which may not be the one that opened it.
els.previewDialog.addEventListener('close', () => {
  state.files.find((f) => f.id === preview.id)?.el?.querySelector('[data-action="preview"]')?.focus();
  preview.id = null;
  els.pvBody.replaceChildren(); // a large preview shouldn't stay in the DOM
});
els.pvPrev.addEventListener('click', () => movePreview(-1));
els.pvNext.addEventListener('click', () => movePreview(1));
els.pvCopy.addEventListener('click', copyPreviewedFile);
els.pvDownload.addEventListener('click', () => {
  const f = previewedFile();
  if (f) downloadFile(f);
});
els.pvShowAll.addEventListener('click', () => {
  preview.showAll = true;
  renderPreview();
});

// ----- rules -----

function renderRulesDialog() {
  els.rulesList.replaceChildren(...ALL_TYPES.map((type) => {
    const li = document.createElement('li');
    const text = type === 'NAME' ? 'Name (rough heuristic)' : typeLabel(type);
    li.append(checkboxLabel(settings.enabledTypes.includes(type), text, { type }), countSpan(type));
    return li;
  }));
  els.optPrivateIps.checked = settings.includePrivateIps;
  els.optLlmNote.checked = settings.llmNote;
  updateCounts();
}

$('open-rules').addEventListener('click', () => {
  renderRulesDialog();
  openDialog(els.rulesDialog);
});
els.rulesList.addEventListener('change', (e) => {
  const { type } = e.target.dataset;
  settings.enabledTypes = ALL_TYPES.filter((t) => (t === type ? e.target.checked : settings.enabledTypes.includes(t)));
  saveSettings();
  rescrubAll();
});
els.optPrivateIps.addEventListener('change', () => {
  settings.includePrivateIps = els.optPrivateIps.checked;
  saveSettings();
  rescrubAll();
});
// The note is added at copy time, so no rescan.
els.optLlmNote.addEventListener('change', () => {
  settings.llmNote = els.optLlmNote.checked;
  saveSettings();
});

// ----- custom patterns -----

function renderPatternsList() {
  els.patternsEmpty.hidden = patterns.list.length > 0;
  els.patternsList.replaceChildren(...patterns.list.map((p) => {
    const li = document.createElement('li');
    const code = document.createElement('code');
    code.textContent = p.source;
    const label = checkboxLabel(p.enabled, `${typeLabel(patternType(p))}: `, { id: p.id });
    label.append(code);
    const remove = iconButton('remove', '#i-x', `Remove pattern ${p.source}`, 'Remove');
    remove.classList.add('muted');
    remove.dataset.id = p.id;
    li.append(label, countSpan(patternType(p)), remove);
    return li;
  }));
  els.optSavePatterns.checked = settings.savePatterns;
  updateCounts();
}

$('open-patterns').addEventListener('click', () => {
  els.patternError.textContent = '';
  renderPatternsList();
  openDialog(els.patternsDialog);
});
els.patternForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const source = els.patternInput.value; // as typed: a space can be part of a pattern
  const error = validatePattern(source) ?? (patterns.list.some((p) => p.source === source) ? 'That pattern is already in the list.' : null);
  els.patternError.textContent = error ?? '';
  if (error) return;
  patterns.list.push({ id: patterns.nextId++, source, enabled: true });
  els.patternInput.value = '';
  savePatterns();
  renderPatternsList();
  rescrubAll();
});
els.patternsList.addEventListener('change', (e) => {
  const p = patterns.list.find((x) => x.id === Number(e.target.dataset.id));
  if (!p) return;
  p.enabled = e.target.checked;
  savePatterns();
  rescrubAll();
});
els.patternsList.addEventListener('click', (e) => {
  const button = e.target.closest('button[data-action="remove"]');
  if (!button) return;
  patterns.list = patterns.list.filter((p) => p.id !== Number(button.dataset.id));
  savePatterns();
  renderPatternsList();
  els.patternInput.focus(); // the removed button took focus with it
  rescrubAll();
});
els.optSavePatterns.addEventListener('change', () => {
  settings.savePatterns = els.optSavePatterns.checked;
  saveSettings();
  savePatterns();
});

// ----- shortcuts -----

$('open-shortcuts').addEventListener('click', () => openDialog(els.shortcutsDialog));
$('shortcuts-list').replaceChildren(...[
  [isMac ? '⌘V' : 'Ctrl+V', 'Paste anywhere on the page to scrub it'],
  [isMac ? '⌘⇧C' : 'Ctrl+Shift+C', 'Copy the top row (files: all as one prompt), or the file being previewed'],
  ['Esc', 'Close a dialog; otherwise clear the focused row, or the top row'],
  ['← →', 'Previous or next file in the preview'],
].flatMap(([keys, what]) => {
  const dt = document.createElement('dt');
  const dd = document.createElement('dd');
  dt.textContent = keys;
  dd.textContent = what;
  return [dt, dd];
}));

// ---------- events ----------

els.input.addEventListener('input', (e) => {
  clearTimeout(debounceTimer);
  // Emptying the box is clearing the row; pastes and drops scrub at once.
  if (!els.input.value || e.inputType === 'insertFromPaste' || e.inputType === 'insertFromDrop') {
    scrubText();
    return;
  }
  // The shown output no longer matches the input: drop any reply in flight
  // and disable Copy until the debounced scrub lands, which also updates the
  // line count (a full scan, so once per edit).
  state.textGeneration++;
  state.textPending = true;
  renderTextRow();
  debounceTimer = setTimeout(scrubText, INPUT_DEBOUNCE_MS);
});

$('text-clear').addEventListener('click', clearTextKeepFocus);
els.copy.addEventListener('click', copyTextOutput);
els.download.addEventListener('click', () => {
  if (state.text && !state.textPending) download(`scrub-${timestamp()}.txt`, state.text.output);
});
els.showAll.addEventListener('click', () => {
  state.textShowAll = true;
  renderTextRow();
});

$('browse-files').addEventListener('click', () => els.fileInput.click());
$('browse-folder').addEventListener('click', () => els.folderInput.click());
for (const input of [els.fileInput, els.folderInput]) {
  input.addEventListener('change', () => {
    enqueueFiles([...input.files].map((file) => ({ file, path: file.webkitRelativePath || file.name })));
    input.value = ''; // so picking the same file again fires `change`
  });
}
$('files-clear').addEventListener('click', clearFilesKeepFocus);
els.filesCopyAll.addEventListener('click', copyAllFiles);
els.filesZip.addEventListener('click', saveZip);
els.filesList.addEventListener('click', (e) => {
  const button = e.target.closest('button[data-action]');
  const f = button && fileFromRow(button);
  if (!f) return;
  if (button.dataset.action === 'preview') openPreview(f);
  else if (button.dataset.action === 'copy') copyToClipboard(button, els.filesCopyStatus, f.result.output, `Copied ${f.path}`);
  else downloadFile(f);
});

// The whole page takes file drops. Text drags are left to the browser.
let dragDepth = 0;
const isFileDrag = (e) => Array.from(e.dataTransfer?.types ?? []).includes('Files');
document.addEventListener('dragenter', (e) => {
  if (!isFileDrag(e)) return;
  e.preventDefault();
  dragDepth++;
  els.dropOverlay.hidden = false;
});
document.addEventListener('dragleave', (e) => {
  if (!isFileDrag(e)) return;
  dragDepth = Math.max(0, dragDepth - 1);
  if (!dragDepth) els.dropOverlay.hidden = true;
});
document.addEventListener('dragover', (e) => {
  if (!isFileDrag(e)) return;
  e.preventDefault(); // also stops the browser opening the file
  e.dataTransfer.dropEffect = 'copy';
});
document.addEventListener('drop', (e) => {
  if (!isFileDrag(e)) return;
  e.preventDefault();
  dragDepth = 0;
  els.dropOverlay.hidden = true;
  enqueueFiles(collectDropped(e.dataTransfer));
});

const isEditable = (el) => Boolean(el) && (el.isContentEditable || /^(?:INPUT|TEXTAREA|SELECT)$/.test(el.tagName));

// ⌘/Ctrl+V outside an input pastes into the text box and scrubs it.
document.addEventListener('paste', (e) => {
  if (isEditable(e.target)) return;
  const text = e.clipboardData?.getData('text');
  if (!text) return;
  e.preventDefault();
  els.input.value = text;
  scrubText();
});

document.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === 'c') {
    e.preventDefault();
    if (els.manualCopyDialog.open) return;
    if (els.previewDialog.open) copyPreviewedFile();
    else if (document.querySelector('dialog[open]')) return;
    else if (state.firstUsedMode === 'text') copyTextOutput();
    else if (state.firstUsedMode === 'files') copyAllFiles();
    return;
  }
  if (e.key === 'Escape' && !e.defaultPrevented && !document.querySelector('dialog[open]')) {
    const focusedRow = document.activeElement?.closest?.('.row')?.id;
    const target = focusedRow === 'text-row' ? 'text' : focusedRow === 'files-row' ? 'files' : state.firstUsedMode;
    // Focus only moves if it was in the row being cleared.
    if (target === 'text' && focusedRow) clearTextKeepFocus();
    else if (target === 'text') clearText();
    else if (target === 'files' && focusedRow) clearFilesKeepFocus();
    else if (target === 'files') clearFiles();
  }
});

// A large payload shouldn't stay in the DOM once the dialog is closed.
els.manualCopyDialog.addEventListener('close', () => { els.manualCopyText.value = ''; });
$('copy-hint-keys').textContent = isMac ? '⌘C' : 'Ctrl+C';

if (!isMac) {
  $('shortcuts').textContent = 'Ctrl+V paste · Ctrl+Shift+C copy · Esc clear';
}
els.copy.title = `Copy for LLM (${isMac ? '⌘⇧C' : 'Ctrl+Shift+C'})`;
render();
