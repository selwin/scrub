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

// client-zip ships one minified ES module ending in `export{…}`. It is
// wrapped in a function that returns downloadZip, keeping its names private.
function vendorClientZip() {
  const { version } = JSON.parse(read('./node_modules/client-zip/package.json'));
  // MIT asks for the copyright and permission notice in every copy.
  const notice = read('./node_modules/client-zip/LICENSE.txt').trim();
  if (notice.includes('*/')) throw new Error('client-zip: LICENSE.txt would end the comment early');
  const source = read('./node_modules/client-zip/index.js');
  const exports = /export\s*\{([^}]*)\}\s*;?\s*$/.exec(source);
  if (!exports) throw new Error('client-zip: expected a trailing export list');
  const local = exports[1].split(',').map((s) => s.trim().split(/\s+as\s+/)).find(([, name]) => name === 'downloadZip')?.[0];
  const body = source.slice(0, exports.index);
  if (!local || /^\s*(?:import|export)\b/m.test(body)) throw new Error('client-zip: unexpected module shape');
  return `/*! client-zip ${version}\n\n${notice}\n*/\n` +
    `const downloadZip = (() => {\n${body}\nreturn ${local};\n})();\n`;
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
  // The zip library and file helpers are only used by the app, so they stay out of the worker.
  const app = "'use strict';\n{\n" +
    vendorClientZip() +
    toClassicScript(read('./src/files.js'), 'files.js') +
    toClassicScript(read('./src/app.js'), 'app.js') + '}\n';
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
