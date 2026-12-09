import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isBinary, safeZipPath, uniquePaths, promptForFiles } from '../src/files.js';

const encode = (s) => new TextEncoder().encode(s);

test('isBinary flags NULs and control-heavy data, not UTF-8 text', () => {
  assert.equal(isBinary(encode('PNG\0header')), true);
  assert.equal(isBinary(new Uint8Array([1, 2, 3, 4, 0x41, 5, 6, 0x42])), true);
  assert.equal(isBinary(encode('Pembayaran gagal untuk Budi — coba lagi 🙏\r\n\tdetail: ok\n')), false);
  assert.equal(isBinary(new Uint8Array(0)), false);
});

test('safeZipPath and uniquePaths keep zip entries relative and distinct', () => {
  assert.equal(safeZipPath('/etc/../logs/./app.log'), 'etc/logs/app.log');
  assert.equal(safeZipPath('C:\\logs\\app.log'), 'logs/app.log');
  assert.equal(safeZipPath('../..'), 'file');
  assert.deepEqual(
    uniquePaths(['app.log', 'app.log', 'logs/.env', 'logs/.env', 'App.LOG', 'v1.2/README']),
    ['app.log', 'app (2).log', 'logs/.env', 'logs/.env (2)', 'App (3).LOG', 'v1.2/README'],
  );
  // A file may not take the name of a folder, whichever was added first.
  assert.deepEqual(uniquePaths(['logs', 'Logs/app.log', 'x/logs']), ['logs (2)', 'Logs/app.log', 'x/logs']);
});

test('promptForFiles fences each file so its content cannot close the block', () => {
  const prompt = promptForFiles([
    { path: 'a.md', output: 'see\n```js\nx\n```\n' },
    { path: 'b.log', output: 'no newline' },
  ], '');
  assert.ok(prompt.includes('### a.md\n````\nsee\n```js\nx\n```\n````\n'), 'longer fence');
  assert.ok(prompt.includes('### b.log\n```\nno newline\n```\n'), 'closing fence on its own line');
});
