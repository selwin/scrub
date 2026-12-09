import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { buildHtml } from '../build.mjs';

const CSP = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; worker-src blob:; connect-src 'none'; form-action 'none'; base-uri 'none'">`;
const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');

test('build is one offline file with a single working engine', () => {
  const html = buildHtml();
  assert.ok(html.includes(CSP), 'CSP meta');
  assert.doesNotMatch(html, /<(?:script|link|img|iframe)\b[^>]*\s(?:src|href)\s*=\s*["']?(?:[a-z]+:)?\/\//i, 'remote source');
  assert.ok(Buffer.byteLength(html) < 400_000, 'size budget');
  assert.equal(html.match(/function findSpans\b/g).length, 1, 'one copy of the engine');
  const license = readFileSync(new URL('../node_modules/client-zip/LICENSE.txt', import.meta.url), 'utf8').trim();
  assert.ok(html.includes(license), 'vendored library keeps its full license notice');

  const engine = /<script id="engine">([\s\S]*?)<\/script>/.exec(html)[1];
  const { findSpans, applySpans, createSession } = vm.runInNewContext(
    `${engine}\n({ findSpans, applySpans, createSession })`,
  );
  const input = fixture('mockup2.log');
  assert.equal(applySpans(input, findSpans(input, {}), createSession()).output, fixture('mockup2.log.expected'));
});
