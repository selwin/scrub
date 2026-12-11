import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { buildPage, SIZE_BUDGET } from '../build.mjs';

const CSP = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; worker-src blob:; connect-src 'none'; form-action 'none'; base-uri 'none'">`;
const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
const packageText = (path) => readFileSync(new URL(`../node_modules/${path}`, import.meta.url), 'utf8').trim();

test('build is one offline file with a single working engine', () => {
  const { html } = buildPage();
  assert.ok(html.includes(CSP), 'CSP meta');
  assert.doesNotMatch(html, /<(?:script|link|img|iframe)\b[^>]*\s(?:src|href)\s*=\s*["']?(?:[a-z]+:)?\/\//i, 'remote source');
  assert.ok(Buffer.byteLength(html) < SIZE_BUDGET, 'size budget');
  assert.equal(html.match(/function findSpans\b/g).length, 1, 'one copy of the engine');
  assert.ok(html.includes(readFileSync(new URL('../LICENSE', import.meta.url), 'utf8').trim()), 'Scrub license notice');
  assert.ok(html.includes(packageText('client-zip/LICENSE.txt')), 'client-zip license notice');
  assert.ok(html.includes(packageText('@primer/octicons/LICENSE')), 'Octicons license notice');

  const engine = /<script id="engine">([\s\S]*?)<\/script>/.exec(html)[1];
  const { findSpans, applySpans, createSession } = vm.runInNewContext(
    `${engine}\n({ findSpans, applySpans, createSession })`,
  );
  const input = fixture('mockup2.log');
  assert.equal(applySpans(input, findSpans(input, {}), createSession()).output, fixture('mockup2.log.expected'));
});

test('fonts are embedded with their licence, never fetched', () => {
  const { html } = buildPage({ budget: Infinity });
  const urls = [...html.matchAll(/url\(\s*['"]?([^'")\s]{0,20})/g)].map((m) => m[1]);
  assert.ok(urls.length > 0 && urls.every((u) => u.startsWith('data:')), 'every url() is a data: URL');
  const faces = [...html.matchAll(/@font-face\{font-family:'([^']+)';font-style:normal;font-weight:(\d+)/g)]
    .map(([, family, weight]) => `${family} ${weight}`);
  assert.deepEqual(faces, ['Inter 400', 'Inter 500', 'Inter 600', 'Inter 700', 'JetBrains Mono 400', 'JetBrains Mono 500']);
  for (const pkg of ['inter', 'jetbrains-mono']) {
    assert.ok(html.includes(packageText(`@fontsource/${pkg}/LICENSE`)), `${pkg} licence notice`);
  }
});

test('over the budget, the page drops the fonts and their notice', () => {
  const { html, fontBytes } = buildPage({ budget: 0 });
  assert.equal(fontBytes, 0);
  assert.doesNotMatch(html, /@font-face|SIL OPEN FONT LICENSE|\/\*FONTS\*\//);
});
