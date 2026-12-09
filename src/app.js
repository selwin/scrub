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
  fileCounts: {}, // Stage 4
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
    spans = await runSpans(text, { enabledTypes: settings.enabledTypes, includePrivateIps: settings.includePrivateIps });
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

function filesEmpty() {
  return true; // Stage 4
}

function clearText() {
  clearTimeout(debounceTimer);
  state.textGeneration++;
  els.input.value = '';
  Object.assign(state, { text: null, textPending: false, textError: null });
  updateTextStats();
  if (filesEmpty()) {
    state.firstUsedMode = null;
    state.session = createSession();
  }
  render();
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

// ---------- summary, footer ----------

function renderSummary() {
  els.summary.hidden = !state.firstUsedMode;
  const totals = {};
  for (const counts of [state.text?.replacementCountsByType ?? {}, state.fileCounts]) {
    for (const [type, n] of Object.entries(counts)) totals[type] = (totals[type] || 0) + n;
  }
  const rank = (type) => (ALL_TYPES.includes(type) ? ALL_TYPES.indexOf(type) : ALL_TYPES.length);
  const types = Object.keys(totals).filter((t) => totals[t] > 0).sort((a, b) => rank(a) - rank(b));
  const total = types.reduce((sum, t) => sum + totals[t], 0);
  $('summary-total').textContent = `${total.toLocaleString()} masked`;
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
  renderSummary();
}

// ---------- copy, download, announce ----------

// Writes to a live region (polite: the announcer, or a visible role="status").
function announce(message, region = els.announcer) {
  // Cleared first so the same message is announced again.
  region.textContent = '';
  clearTimeout(region.announceTimer);
  region.announceTimer = setTimeout(() => { region.textContent = message; }, 50);
}

// Puts a copy button and its status back to rest, e.g. when the result it
// copied is replaced.
function resetCopyFeedback(button, status) {
  clearTimeout(button.copiedTimer);
  clearTimeout(status.announceTimer);
  button.copyAttempt = null;
  button.textContent = button.dataset.label ?? button.textContent;
  status.textContent = '';
}

// `status` is a visible role="status" element for the button: a blocked copy
// stays shown there, a successful one clears with the button's check.
async function copyToClipboard(button, status, payload, message) {
  button.dataset.label ??= button.textContent;
  resetCopyFeedback(button, status);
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
  announce(message, status);
  button.copiedTimer = setTimeout(() => resetCopyFeedback(button, status), COPIED_FEEDBACK_MS);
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
    // Files: copy all as one prompt, in Stage 4.
    return;
  }
  if (e.key === 'Escape' && !e.defaultPrevented && !document.querySelector('dialog[open]')) {
    const focusedRow = document.activeElement?.closest?.('.row')?.id;
    const target = focusedRow === 'text-row' ? 'text' : focusedRow === 'files-row' ? 'files' : state.firstUsedMode;
    if (target === 'text') clearText();
    // Files: Stage 4.
  }
});

if (!isMac) {
  $('shortcuts').textContent = 'Ctrl+V paste · Ctrl+Shift+C copy · Esc clear';
}
els.copy.title = `Copy for LLM (${isMac ? '⌘⇧C' : 'Ctrl+Shift+C'})`;
render();
