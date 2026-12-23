// Self-tests of the Verus proof gate that need no Verus: run_tree of
// verus-gate.sh with stubbed tools, its negative tests' matching and cleanup,
// and the vstd count of check.py.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));

function scratch(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'verus-gate-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// The text of a function of verus-gate.sh.
function shellFunction(name) {
  const source = readFileSync(path.join(here, 'verus-gate.sh'), 'utf8');
  const found = new RegExp(`^${name}\\(\\) \\{.*?^\\}$`, 'ms').exec(source);
  assert.ok(found, `${name} not found in verus-gate.sh`);
  return found[0];
}

// Runs run_tree; the lister's build writes its records and then exits with
// `build`, and check.py's proof stage exits with `proof`.
function runTree(t, build, proof) {
  const dir = scratch(t);
  mkdirSync(path.join(dir, 'tree'));
  writeFileSync(path.join(dir, 'cargo-verus'), '#!/bin/sh\nexit 0\n');
  chmodSync(path.join(dir, 'cargo-verus'), 0o755);
  const script = `
set -euo pipefail
say() { printf 'verus-gate: %s\\n' "$*"; }
check() { if [ "$1" = proof ]; then return ${proof}; fi; }
cargo() {
  if [ "$1" = check ]; then
    printf 'records\\n' >"$BODY_LISTER_OUT"
    echo 'error: could not write the artifact'
    return ${build}
  fi
}
bin=$1 work=$1 lister=unused sysroot=unused
CORE_DEPENDENCIES= VERIFIED_FLOOR=1 VERUS_VERSION=v VERUS_COMMIT=c
${shellFunction('run_tree')}
status=0
run_tree "$1/tree" "$1/out" "$1/target" || status=$?
echo "status=$status"
`;
  return execFileSync('bash', ['-c', script, 'bash', dir], { encoding: 'utf8' });
}

test('a passing build and check pass', (t) => {
  assert.match(runTree(t, 0, 0), /^status=0$/m);
});

test('a failed ordinary build fails the run although its records are written', (t) => {
  const out = runTree(t, 101, 0);
  assert.match(out, /^status=1$/m);
  assert.match(out, /could not write the artifact/);
  assert.match(out, /the body lister's build failed with status 101/);
});

test('a failed check fails the run', (t) => {
  assert.match(runTree(t, 0, 1), /^status=1$/m);
});

// The problems read_verus reports for a stdout whose dependency reported
// `count` verified, before a successful root report.
function vstdProblems(t, count) {
  const out = path.join(scratch(t), 'verus.out');
  writeFileSync(out, `verification results:: ${count} verified, 0 errors\n{\n}\n`);
  const script = `
import argparse, json, sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import check
check.read_verus(sys.argv[2], argparse.Namespace(expect_vstd=True))
print(json.dumps(check.problems))
`;
  return execFileSync('python3', ['-I', '-c', script, path.join(here, 'verus-gate'), out], { encoding: 'utf8' });
}

test('a vstd count of 0 is a problem', (t) => {
  assert.match(vstdProblems(t, 0), /vstd was verified with a count of 0/);
  assert.doesNotMatch(vstdProblems(t, 1), /count of 0/);
});

// Runs negative on a patch that expects `expect`, with a run that fails and
// prints `printed`.
function negative(t, expect, printed) {
  const dir = scratch(t);
  writeFileSync(path.join(dir, 'x.patch'), `expect: ${expect}\n`);
  writeFileSync(path.join(dir, 'printed'), `${printed}\n`);
  const script = `
set -euo pipefail
say() { printf 'verus-gate: %s\\n' "$*"; }
copy_tree() { mkdir -p "$1"; }
git() { :; }
run_tree() { mkdir -p "$2"; : >"$2/verus.err"; cat "$work/printed"; return 1; }
work=$1
${shellFunction('negative')}
status=0
negative "$1/x.patch" || status=$?
echo "status=$status"
`;
  return execFileSync('bash', ['-c', script, 'bash', dir], { encoding: 'utf8' });
}

test('a negative test matches its diagnostic on any line', (t) => {
  const expect = 'not allowed: core/src/a.rs:N: #[cfg(x)]';
  assert.match(negative(t, expect, 'not allowed: core/src/a.rs:123: #[cfg(x)]'), /^status=0$/m);
  assert.match(negative(t, expect, 'not allowed: core/src/b.rs:123: #[cfg(x)]'), /^status=1$/m);
  assert.match(negative(t, expect, 'not allowed: core/src/a.rs:123: #[cfg(y)]'), /^status=1$/m);
});

// A script that registers a temporary directory and exits with `status`.
function cleanup(t, status) {
  const dir = scratch(t);
  const made = path.join(dir, 'made');
  const given = path.join(dir, 'given');
  mkdirSync(made);
  mkdirSync(given);
  const script = `
set -euo pipefail
say() { printf 'verus-gate: %s\\n' "$*"; }
${shellFunction('cleanup')}
trap cleanup EXIT
temps=("$1")
exit ${status}
`;
  const run = spawnSync('bash', ['-c', script, 'bash', made], { encoding: 'utf8' });
  assert.equal(run.status, status);
  assert.ok(existsSync(given), 'a directory the script did not create was removed');
  return { kept: existsSync(made), stdout: run.stdout };
}

test('a passing run removes its temporary directories', (t) => {
  assert.equal(cleanup(t, 0).kept, false);
});

test('a failed run keeps them and names them', (t) => {
  const run = cleanup(t, 1);
  assert.equal(run.kept, true);
  assert.match(run.stdout, /kept for diagnostics: .*made/);
});
