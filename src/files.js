// File helpers with no DOM: binary sniffing, zip paths and the Copy-all prompt.

export const MAX_FILE_BYTES = 50 * 1024 * 1024;

export const SNIFF_BYTES = 8192;
const MAX_CONTROL_RATIO = 0.3;

// Binary if the first 8 KB hold a NUL or are more than 30% control bytes.
// Bytes from 0x80 up count as text, so UTF-8 passes.
export function isBinary(bytes) {
  const n = Math.min(bytes.length, SNIFF_BYTES);
  let control = 0;
  for (let i = 0; i < n; i++) {
    const b = bytes[i];
    if (b === 0) return true;
    if ((b < 0x20 && (b < 0x09 || b > 0x0D)) || b === 0x7F) control++;
  }
  return n > 0 && control / n > MAX_CONTROL_RATIO;
}

// A relative path with no drive letter and no `.`/`..` segments, safe to
// extract anywhere.
export function safeZipPath(path) {
  const segments = path.replace(/^[A-Za-z]:/, '').split(/[\\/]+/).filter((s) => s && s !== '.' && s !== '..');
  return segments.join('/') || 'file';
}

// Archive names that extract side by side: a file whose name repeats another
// file, or is a folder of another path, gets " (2)", " (3)" … before its
// extension. Folders are never renamed, so they are all reserved up front.
// Compared case-insensitively, as the macOS and Windows file systems do.
export function uniquePaths(paths) {
  const key = (p) => p.toLowerCase();
  const folders = new Set();
  for (const path of paths) {
    for (let i = path.indexOf('/'); i > 0; i = path.indexOf('/', i + 1)) folders.add(key(path.slice(0, i)));
  }
  const taken = new Set();
  return paths.map((path) => {
    let candidate = path;
    const slash = path.lastIndexOf('/');
    const dot = path.lastIndexOf('.');
    const cut = dot > slash + 1 ? dot : path.length;
    for (let n = 2; taken.has(key(candidate)) || folders.has(key(candidate)); n++) {
      candidate = `${path.slice(0, cut)} (${n})${path.slice(cut)}`;
    }
    taken.add(key(candidate));
    return candidate;
  });
}

// Entries for client-zip's downloadZip: files are `{ path, output }`. Names
// are made safe and distinct here, before any zip writer sees them.
export function zipEntries(files, lastModified = new Date()) {
  const names = uniquePaths(files.map((f) => safeZipPath(f.path)));
  return files.map((f, i) => ({ name: names[i], input: f.output, lastModified }));
}

// A fence longer than any backtick run in the content, so it can't close early.
function fenceFor(content) {
  let longest = 0;
  for (const m of content.matchAll(/`+/g)) longest = Math.max(longest, m[0].length);
  return '`'.repeat(Math.max(3, longest + 1));
}

// The "Copy all as one prompt" payload: files are `{ path, output }`.
export function promptForFiles(files, note) {
  const parts = [];
  if (note) parts.push(note, '');
  parts.push(`The following ${files.length} file${files.length === 1 ? ' was' : 's were'} scrubbed of personal data and secrets.`);
  for (const { path, output } of files) {
    const fence = fenceFor(output);
    const body = output.endsWith('\n') || !output ? output : `${output}\n`;
    parts.push('', `### ${path}`, `${fence}\n${body}${fence}`);
  }
  return `${parts.join('\n')}\n`;
}
