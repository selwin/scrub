// UI wiring. The build inlines this after the engine's <script id="engine">, so
// findSpans, applySpans, createSession and the type lists are globals here.

const PREVIEW_MAX_LINES = 2000;
const PREVIEW_MAX_CHARS = 200_000;
const INPUT_DEBOUNCE_MS = 150;
const COPIED_FEEDBACK_MS = 1500;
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
    const req = { text, opts, resolve, reject, timer: 0 };
    if (!engine.worker) {
      runOnMainThread(req);
      return;
    }
    const id = engine.nextId++;
    engine.pending.set(id, req);
    if (timeoutMs) req.timer = setTimeout(() => restartWorker(new Error('Timed out'), false), timeoutMs);
    engine.worker.postMessage({ id, text, opts });
  });
}

engine.worker = spawnWorker();
if (!engine.worker) useMainThread();

// ---------- state ----------

const settings = { enabledTypes: DEFAULT_ENABLED_TYPES, includePrivateIps: false, llmNote: true };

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
  lastScrubMs: null,
};

const els = {
  rows: $('rows'),
  textRow: $('text-row'),
  input: $('text-input'),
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
  filesRow: $('files-row'),
  filesLabelNote: $('files-label-note'),
  dropTitle: $('drop-title'),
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

// ---------- text row ----------

let debounceTimer = 0;

function countLines(text) {
  if (!text) return 0;
  let lines = 1;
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
    spans = await runSpans(text, scrubOpts());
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

// Renders output with placeholder spans; returns whether it was truncated.
function renderOutput(pre, { output, segments }, showAll) {
  let end = showAll ? output.length : previewEnd(output);
  const frag = document.createDocumentFragment();
  let cursor = 0;
  for (const [start, stop] of segments) {
    if (start >= end) break;
    end = Math.max(end, stop); // never cut a placeholder in half
    frag.append(output.slice(cursor, start));
    const span = document.createElement('span');
    span.className = 'ph';
    span.textContent = output.slice(start, stop);
    frag.append(span);
    cursor = stop;
  }
  frag.append(output.slice(cursor, end));
  pre.replaceChildren(frag);
  return end < output.length;
}

let renderedText = null;
let renderedShowAll = false;

function renderTextRow() {
  const showOutputCard = Boolean(state.text || state.textPending || state.textError);
  els.textRow.toggleAttribute('data-has-output', showOutputCard);
  els.labelNote.textContent = els.input.value ? 'pasted' : 'paste to scrub';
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

function resetFile(f) {
  scrubPath(f);
  const reason = f.readError ?? (f.size > MAX_FILE_BYTES ? 'large' : null);
  Object.assign(f, { status: reason ? 'skipped' : 'pending', reason, result: null });
  updateFileRow(f);
}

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
    spans = await runSpans(text, scrubOpts());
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

function fileButton(action, label, ariaLabel) {
  const button = document.createElement('button');
  button.type = 'button';
  button.dataset.action = action;
  button.textContent = label;
  button.setAttribute('aria-label', ariaLabel);
  button.title = label;
  return button;
}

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
  const name = textSpan('file-name', f.path);
  name.title = f.path;
  const parts = [name];
  if (f.status === 'done') {
    parts.push(
      textSpan('file-size', formatBytes(f.size)),
      textSpan('pill', `${maskedCount(f.result.replacementCountsByType).toLocaleString()} masked`),
      fileButton('copy', 'Copy', `Copy sanitized ${f.path}`),
      fileButton('download', 'Download', `Download sanitized ${f.path}`),
    );
  } else if (f.status === 'pending') {
    parts.push(textSpan('file-size', formatBytes(f.size)), textSpan('pill', 'Queued'));
  } else if (f.status === 'error') {
    const pill = textSpan('pill', 'Scrub failed');
    pill.title = f.reason;
    parts.push(pill);
  } else {
    parts.push(textSpan('pill', SKIP_LABELS[f.reason]));
  }
  f.el.replaceChildren(...parts);
}

function renderFilesRow() {
  const n = state.files.length;
  const busy = filesBusy();
  els.filesRow.toggleAttribute('data-has-output', n > 0);
  els.filesLabelNote.textContent = n ? `${n.toLocaleString()} dropped` : state.filesReading ? 'reading…' : 'drop to scrub';
  els.dropTitle.textContent = n ? 'Drop more files' : 'Drop files or a folder';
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

function fileFromRow(target) {
  const id = Number(target.closest('.file-row')?.dataset.id);
  return state.files.find((f) => f.id === id && f.status === 'done');
}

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
    announce(`Zip failed: ${err.message}`, els.filesCopyStatus);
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
    chip.textContent = `${TYPE_LABELS[type] ?? type} ${totals[type].toLocaleString()}`;
    return chip;
  }));
  $('summary-note').hidden = settings.includePrivateIps;
  $('timing').textContent = state.lastScrubMs === null ? '' : ` · Scrubbed in ${state.lastScrubMs} ms`;
}

function render() {
  els.rows.dataset.state = state.firstUsedMode ? 'used' : 'empty';
  if (state.firstUsedMode) els.rows.dataset.first = state.firstUsedMode;
  else delete els.rows.dataset.first;
  renderTextRow();
  renderFilesRow();
  renderSummary();
}

// ---------- copy, download, announce ----------

// Writes to a live region (polite: the announcer, or a visible role="status").
// The region owns its message: a newer one replaces it and cancels its clear,
// so one button's timer never erases another button's message.
function announce(message, region = els.announcer, clearAfterMs = 0) {
  clearStatus(region); // cleared first so the same message is announced again
  region.announceTimer = setTimeout(() => { region.textContent = message; }, 50);
  if (clearAfterMs) region.clearTimer = setTimeout(() => { region.textContent = ''; }, 50 + clearAfterMs);
}

function clearStatus(region) {
  clearTimeout(region.announceTimer);
  clearTimeout(region.clearTimer);
  region.textContent = '';
}

function resetCopyButton(button) {
  clearTimeout(button.copiedTimer);
  button.copyAttempt = null;
  button.textContent = button.dataset.label ?? button.textContent;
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
  button.dataset.label ??= button.textContent;
  resetCopyButton(button);
  // A reset while the write is in flight means the result changed: say nothing.
  const attempt = (button.copyAttempt = {});
  try {
    await navigator.clipboard.writeText(payload);
  } catch {
    if (button.copyAttempt === attempt) announce('Copy blocked by the browser. Use Download instead.', status);
    return;
  }
  if (button.copyAttempt !== attempt) return;
  button.textContent = 'Copied';
  announce(message, status, COPIED_FEEDBACK_MS);
  button.copiedTimer = setTimeout(() => resetCopyButton(button), COPIED_FEEDBACK_MS);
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

$('text-clear').addEventListener('click', clearText);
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
$('files-clear').addEventListener('click', clearFiles);
els.filesCopyAll.addEventListener('click', copyAllFiles);
els.filesZip.addEventListener('click', saveZip);
els.filesList.addEventListener('click', (e) => {
  const button = e.target.closest('button[data-action]');
  const f = button && fileFromRow(button);
  if (!f) return;
  if (button.dataset.action === 'copy') {
    copyToClipboard(button, els.filesCopyStatus, f.result.output, `Copied ${f.path}`);
  } else {
    download(safeZipPath(f.path).split('/').pop(), f.result.output);
  }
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
    if (state.firstUsedMode === 'text') copyTextOutput();
    else if (state.firstUsedMode === 'files') copyAllFiles();
    return;
  }
  if (e.key === 'Escape' && !e.defaultPrevented && !document.querySelector('dialog[open]')) {
    const focusedRow = document.activeElement?.closest?.('.row')?.id;
    const target = focusedRow === 'text-row' ? 'text' : focusedRow === 'files-row' ? 'files' : state.firstUsedMode;
    if (target === 'text') clearText();
    else if (target === 'files') clearFiles();
  }
});

if (!isMac) {
  $('shortcuts').textContent = 'Ctrl+V paste · Ctrl+Shift+C copy · Esc clear';
}
els.copy.title = `Copy for LLM (${isMac ? '⌘⇧C' : 'Ctrl+Shift+C'})`;
render();
