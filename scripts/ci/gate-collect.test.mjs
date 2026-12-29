// Self-test of gate-collect.sh against a stub `gh` (no network): which runs
// it takes, that it downloads every listed artifact by name, and that it
// stops on anything partial. The gate verdict is report-conformance.mjs's,
// which has its own self-test.
//
//   node --test scripts/ci/gate-collect.test.mjs

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../..');
const script = path.join(here, 'gate-collect.sh');
const HEAD = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
const work = mkdtempSync(path.join(tmpdir(), 'gate-collect-'));
after(() => rmSync(work, { recursive: true, force: true }));

// The stub answers from $STUB (JSON): `runs` for `run list`, `artifacts` by
// run ID for the artifacts API (pages of 100), `broken` names that fail to
// download. It appends every call to $STUB_LOG.
const STUB = `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
const stub = JSON.parse(process.env.STUB);
fs.appendFileSync(process.env.STUB_LOG, args.join(' ') + '\\n');
const [a, b] = args;
if (a === 'run' && b === 'list') console.log(JSON.stringify(stub.runs));
else if (a === 'run' && b === 'view') console.log(JSON.stringify({ databaseId: Number(args[2]) }));
else if (a === 'api') {
  const [, id, page] = b.match(/runs\\/(\\d+)\\/artifacts\\?per_page=100&page=(\\d+)$/);
  const all = stub.artifacts?.[id] ?? [];
  console.log(JSON.stringify({ artifacts: all.slice((page - 1) * 100, page * 100) }));
} else if (a === 'run' && b === 'download') {
  const name = args[args.indexOf('--name') + 1];
  const dir = args[args.indexOf('--dir') + 1];
  if (stub.broken?.includes(name)) process.exit(1);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(dir + '/leg', 'scenarios-pg\\n');
} else process.exit(64);
`;
writeFileSync(path.join(work, 'gh'), STUB);
chmodSync(path.join(work, 'gh'), 0o755);

let n = 0;
function collect(stub, { commit = HEAD, env = {} } = {}) {
  n += 1;
  const out = path.join(work, `out-${n}`);
  const log = path.join(work, `log-${n}`);
  writeFileSync(log, '');
  const r = spawnSync('bash', [script, commit, out], {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, ...env, PATH: `${work}:${process.env.PATH}`, STUB: JSON.stringify(stub), STUB_LOG: log },
  });
  return { status: r.status, out, err: r.stderr, calls: readFileSync(log, 'utf8') };
}

const run = (id, event = 'push', status = 'completed') => ({ databaseId: id, event, status, workflowName: 'CI' });
const artifact = (name, expired = false) => ({ name, expired });
const has = (r, id, name) => existsSync(path.join(r.out, 'artifacts', String(id), name, 'leg'));

test('every artifact of every trusted run is downloaded, past one page', () => {
  const many = Array.from({ length: 101 }, (_, i) => artifact(`junit-x-attempt-${i + 1}`));
  const r = collect({
    runs: [run(1), run(2, 'schedule'), run(3, 'workflow_dispatch'), run(4, 'pull_request')],
    artifacts: { 1: many, 2: [artifact('rust-coverage')], 4: [artifact('junit-pr-attempt-1')] },
  });
  assert.equal(r.status, 0, r.err);
  assert.ok(has(r, 1, 'junit-x-attempt-1') && has(r, 1, 'junit-x-attempt-101'));
  assert.ok(has(r, 2, 'rust-coverage'));
  assert.ok(existsSync(path.join(r.out, 'artifacts', '3', 'run.json')));
  assert.ok(!existsSync(path.join(r.out, 'artifacts', '4')), 'a pull_request run is not trusted');
  assert.match(r.calls, new RegExp(`run list --commit ${HEAD} --branch main --limit 1000`));
});

for (const [what, stub, message] of [
  ['no trusted run', { runs: [run(4, 'pull_request')] }, /no push, schedule or workflow_dispatch run/],
  ['an unfinished run', { runs: [run(1, 'push', 'in_progress')] }, /run 1 \(CI\) is in_progress/],
  ['an expired artifact', { runs: [run(1)], artifacts: { 1: [artifact('a', true)] } }, /artifact a of run 1 has expired/],
  ['a failed download', { runs: [run(1)], artifacts: { 1: [artifact('a')] }, broken: ['a'] }, /did not download/],
  ['a name that is a path', { runs: [run(1)], artifacts: { 1: [artifact('../a')] } }, /unusable name/],
  ['a name listed twice', { runs: [run(1)], artifacts: { 1: [artifact('a'), artifact('a')] } }, /twice/],
]) {
  test(`${what} stops the collection`, () => {
    const r = collect(stub);
    assert.equal(r.status, 2, r.err);
    assert.match(r.err, message);
  });
}

test('runs of the gate verdict itself are left out, finished or not', () => {
  const gate = (id, status) => ({ ...run(id, 'workflow_dispatch', status), workflowName: 'Gate verdict' });
  const r = collect({ runs: [run(1), gate(2, 'in_progress'), gate(3, 'completed')], artifacts: { 3: [artifact('gate-verdict-1')] } });
  assert.equal(r.status, 0, r.err);
  assert.ok(existsSync(path.join(r.out, 'artifacts', '1', 'run.json')));
  assert.ok(!existsSync(path.join(r.out, 'artifacts', '2')) && !existsSync(path.join(r.out, 'artifacts', '3')));
  assert.doesNotMatch(r.calls, /run view [23] |runs\/[23]\//);

  const only = collect({ runs: [gate(2, 'in_progress')] });
  assert.equal(only.status, 2, only.err);
  assert.match(only.err, /no push, schedule or workflow_dispatch run/);
});

test('the gate workflow has the name left out, runs on main by hand only, and pins its actions', () => {
  const wf = readFileSync(path.join(root, '.github/workflows/gate-verdict.yml'), 'utf8');
  assert.match(wf, /^name: Gate verdict$/m);
  assert.match(readFileSync(script, 'utf8'), /\.workflowName != "Gate verdict"/);
  assert.deepEqual(wf.match(/^on:\n((?:  .*\n)+)/m)[1].match(/^  \S+/gm), ['  workflow_dispatch:']);
  assert.match(wf, /\[ "\$GITHUB_REF" = refs\/heads\/main \]/);
  assert.match(wf, /^permissions: \{\}$/m);
  assert.match(wf, /^    permissions:\n      contents: read\n      actions: read\n    env:$/m);
  const uses = wf.match(/^\s*(?:- )?uses: .*$/gm);
  assert.equal(uses.length, 3);
  for (const line of uses) assert.match(line, /uses: actions\/[a-z-]+@[0-9a-f]{40} # v\d+$/);
  // An input reaches a script through env only, never by interpolation.
  assert.equal(wf.match(/\$\{\{ *inputs\./g).length, 3);
  assert.equal(wf.match(/^      (COMMIT|MILESTONE|GATE_PR_HEAD): \$\{\{ inputs\.[a-z_]+ \}\}$/gm).length, 3);
});

test('a dry run may skip the unfinished and the expired, and says so', () => {
  const r = collect(
    { runs: [run(1, 'push', 'queued'), run(2)], artifacts: { 2: [artifact('old', true), artifact('new')] } },
    { env: { GATE_ALLOW_INCOMPLETE: '1' } },
  );
  assert.equal(r.status, 0, r.err);
  assert.equal(r.err.match(/WARNING \(incomplete\)/g).length, 2);
  assert.ok(has(r, 2, 'new') && !has(r, 2, 'old'));
});

test('a commit that is not a full SHA or not in the checkout is refused', () => {
  for (const commit of ['main', HEAD.slice(0, 12), '0'.repeat(40)]) {
    const r = collect({ runs: [run(1)] }, { commit });
    assert.equal(r.status, 2, `${commit}: ${r.err}`);
    assert.equal(r.calls, '', commit);
  }
});
