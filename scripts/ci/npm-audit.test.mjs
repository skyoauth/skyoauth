// The weekly audit of .github/workflows/supply-chain.yml names its directories:
// a lock file added elsewhere must be added there.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const root = new URL('../../', import.meta.url);

test('the weekly audit covers every npm lock file', () => {
  const workflow = readFileSync(new URL('.github/workflows/supply-chain.yml', root), 'utf8');
  const audited = /for dir in (.+); do$/m.exec(workflow)[1].split(' ');
  const locked = execFileSync('git', ['ls-files', '-z', '--', '*package-lock.json'], { cwd: root, encoding: 'utf8' })
    .split('\0')
    .filter(Boolean)
    .map((path) => path.replace(/\/?package-lock\.json$/, '') || '.');
  assert.ok(locked.length > 0);
  assert.deepEqual(audited.toSorted(), locked.toSorted());
});
