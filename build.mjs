// Builds dist/index.html: one self-contained page with the engine inlined once.
// The engine's <script id="engine"> runs on the main thread (the fallback) and
// its text is reused as the worker's source, so no copy of it is duplicated.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');

// The brief's limit for the page; above it, the page uses system fonts instead.
export const SIZE_BUDGET = 400_000;

const FONTS = [
  ['Inter', 'inter', [400, 500, 600, 700]],
  ['JetBrains Mono', 'jetbrains-mono', [400, 500]],
];

// [Octicon name, height]; 16px icons are #i-NAME, others #i-NAME-HEIGHT.
const ICONS = [
  ['paste', 16], ['upload', 24], ['download', 16], ['copy', 16], ['check', 16],
  ['eye', 16], ['chevron-left', 16], ['chevron-right', 16], ['file', 16], ['file-zip', 16],
  ['x', 16], ['shield-check', 16],
];

// The OFL asks for each font's copyright notice and licence with every copy.
function fontNotices() {
  return FONTS.map(([family, pkg]) => {
    const notice = read(`./node_modules/@fontsource/${pkg}/LICENSE`).trim();
    if (notice.includes('*/')) throw new Error(`${pkg}: LICENSE would end the comment early`);
    return `/*! Font: ${family}\n\n${notice}\n*/`;
  });
}

function fontCss() {
  const faces = FONTS.flatMap(([family, pkg, weights]) => weights.map((weight) => {
    const file = new URL(`./node_modules/@fontsource/${pkg}/files/${pkg}-latin-${weight}-normal.woff2`, import.meta.url);
    const data = readFileSync(file).toString('base64');
    return `@font-face{font-family:'${family}';font-style:normal;font-weight:${weight};font-display:swap;` +
      `src:url(data:font/woff2;base64,${data}) format('woff2')}`;
  }));
  return [...fontNotices(), ...faces].join('\n');
}

// One hidden sprite; markup and app.js draw icons with <use href="#i-…">.
function iconSprite() {
  const data = JSON.parse(read('./node_modules/@primer/octicons/build/data.json'));
  const notice = read('./node_modules/@primer/octicons/LICENSE').trim();
  if (notice.includes('-->')) throw new Error('octicons: LICENSE would end the comment early');
  const symbols = ICONS.map(([name, height]) => {
    const icon = data[name]?.heights?.[height];
    if (!icon) throw new Error(`octicons: no ${name} at ${height}px`);
    const id = height === 16 ? `i-${name}` : `i-${name}-${height}`;
    return `<symbol id="${id}" viewBox="0 0 ${icon.width} ${height}">${icon.path}</symbol>`;
  });
  return `<!-- Icons: Primer Octicons (https://github.com/primer/octicons)\n\n${notice}\n-->\n` +
    `<svg class="sprite" aria-hidden="true">${symbols.join('')}</svg>`;
}

// A typo in an icon id would ship as a blank button.
function checkIconRefs(sources, sprite) {
  const defined = new Set([...sprite.matchAll(/<symbol id="([^"]+)"/g)].map((m) => m[1]));
  for (const source of sources) {
    for (const [, id] of source.matchAll(/#(i-[a-z0-9-]+)/g)) {
      if (!defined.has(id)) throw new Error(`unknown icon #${id}`);
    }
  }
}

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

// Scrub's own MIT notice, so it travels with every copy of the page.
function licenseComment() {
  const notice = read('./LICENSE').trim();
  if (notice.includes('-->')) throw new Error('LICENSE would end the comment early');
  return `<!-- Scrub\n\n${notice}\n-->`;
}

function inline(code, name) {
  if (/<\/script/i.test(code)) throw new Error(`${name}: contains </script`);
  return code;
}

// Everything but the fonts; the /*FONTS*/ marker is left for buildPage.
function assemblePage() {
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
  const sprite = iconSprite();
  checkIconRefs([template, read('./src/app.js')], sprite);
  for (const marker of ['<!--LICENSE-->', '/*FONTS*/', '<!--ICONS-->', '/*ENGINE*/', '/*APP*/']) {
    if (template.split(marker).length !== 2) throw new Error(`index.html: expected one ${marker}`);
  }
  // Function replacers, so `$&` and friends in the code are left alone.
  return template
    .replace('<!--LICENSE-->', licenseComment)
    .replace('<!--ICONS-->', () => sprite)
    .replace('/*ENGINE*/', () => inline(engine, 'engine'))
    .replace('/*APP*/', () => inline(app, 'app.js'));
}

// Embedded fonts unless they push the page over the budget; then the CSS
// stacks fall back to system-ui and ui-monospace. fontBytes is 0 then.
export function buildPage({ budget = SIZE_BUDGET } = {}) {
  const page = assemblePage();
  const fonts = fontCss();
  const html = page.replace('/*FONTS*/', () => fonts);
  if (Buffer.byteLength(html) < budget) return { html, fontBytes: Buffer.byteLength(fonts) };
  return { html: page.replace('/*FONTS*/', ''), fontBytes: 0 };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { html, fontBytes } = buildPage();
  if (!fontBytes) console.warn(`warning: fonts would exceed ${SIZE_BUDGET} bytes; using system fonts`);
  mkdirSync(new URL('./dist/', import.meta.url), { recursive: true });
  writeFileSync(new URL('./dist/index.html', import.meta.url), html);
  console.log(`dist/index.html: ${(Buffer.byteLength(html) / 1024).toFixed(1)} KB` +
    ` (fonts ${(fontBytes / 1024).toFixed(1)} KB)`);
}
