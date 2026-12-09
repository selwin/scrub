import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { downloadZip } from 'client-zip';
import { zipEntries } from '../src/files.js';

const available = (cmd, args) => spawnSync(cmd, args).error === undefined;
const hasUnzip = available('unzip', ['-v']);
const hasDitto = process.platform === 'darwin' && available('ditto', ['-h']);

// The acceptance test for archives: what users extract is what was scrubbed.
// `ditto` uses the same unarchiver as macOS Archive Utility.
test('zip extracts with folders, UTF-8 names and a file named like a folder', { skip: !hasUnzip && 'unzip not installed' }, async () => {
  const files = [
    { path: 'a.txt', output: 'hello\n' },
    { path: 'logs', output: 'a file named like a folder\n' },
    { path: 'logs/sub/app.log', output: 'user=[EMAIL_1]\n'.repeat(100) },
    { path: 'données/é.txt', output: 'déjà vu ✓' },
    { path: 'empty.txt', output: '' },
  ];
  const entries = zipEntries(files);
  const dir = mkdtempSync(join(tmpdir(), 'scrub-zip-'));
  try {
    const zipPath = join(dir, 'out.zip');
    writeFileSync(zipPath, Buffer.from(await downloadZip(entries).arrayBuffer()));
    assert.equal(spawnSync('unzip', ['-tq', zipPath]).status, 0, 'unzip -t');
    const tools = [['unzip', ['-q', zipPath, '-d', join(dir, 'unzip')]]];
    if (hasDitto) tools.push(['ditto', ['-x', '-k', zipPath, join(dir, 'ditto')]]);
    for (const [cmd, args] of tools) {
      assert.equal(spawnSync(cmd, args).status, 0, cmd);
      entries.forEach(({ name }, i) => {
        assert.equal(readFileSync(join(dir, cmd, name), 'utf8'), files[i].output, `${cmd}: ${name}`);
      });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
