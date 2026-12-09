// Builds dist/scrub.html: one self-contained page with the engine inlined once.
// The engine's <script id="engine"> runs on the main thread (the fallback) and
// its text is reused as the worker's source, so no copy of it is duplicated.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');

// Turns ES modules into classic-script code that shares one global scope.
function toClassicScript(source, name) {
  const code = source
    .replace(/^import\s[^;]*?\sfrom\s+['"][^'"]+['"];?[ \t]*\n/gm, '')
    .replace(/^export\s+(?=(?:async\s+)?(?:const|let|function|class)\b)/gm, '');
  if (/^\s*(?:import|export)\b/m.test(code)) throw new Error(`${name}: import/export left after stripping`);
  return code;
}

function inline(code, name) {
  if (/<\/script/i.test(code)) throw new Error(`${name}: contains </script`);
  return code;
}

export function buildHtml() {
  const engine = "'use strict';\n" +
    toClassicScript(read('./src/detectors.js'), 'detectors.js') +
    toClassicScript(read('./src/sanitizer.js'), 'sanitizer.js');
  // A block keeps the app's top-level names from clashing with the engine's globals.
  const app = "'use strict';\n{\n" + toClassicScript(read('./src/app.js'), 'app.js') + '}\n';
  const template = read('./src/index.html');
  for (const marker of ['/*ENGINE*/', '/*APP*/']) {
    if (template.split(marker).length !== 2) throw new Error(`index.html: expected one ${marker}`);
  }
  // Function replacers, so `$&` and friends in the code are left alone.
  return template
    .replace('/*ENGINE*/', () => inline(engine, 'engine'))
    .replace('/*APP*/', () => inline(app, 'app.js'));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const html = buildHtml();
  mkdirSync(new URL('./dist/', import.meta.url), { recursive: true });
  writeFileSync(new URL('./dist/scrub.html', import.meta.url), html);
  console.log(`dist/scrub.html: ${(Buffer.byteLength(html) / 1024).toFixed(1)} KB`);
}
