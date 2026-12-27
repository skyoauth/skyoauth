// Self-tests of the Verus proof gate that need no Verus: run_tree of
// verus-gate.sh with stubbed tools, its negative tests' matching, cleanup and
// refusal of directories inside the checkout, and of check.py the vstd count,
// the source rule's macro calls and the pairing of bodies with VIR functions.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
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

// Runs check.py's `code` (Python, with `check` imported and `arg` the
// argument) and returns the problems it recorded.
function checkProblems(code, arg) {
  const script = `
import argparse, json, sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import check
arg = sys.argv[2]
${code}
print(json.dumps(check.problems))
`;
  const out = execFileSync('python3', ['-I', '-c', script, path.join(here, 'verus-gate'), arg], { encoding: 'utf8' });
  return JSON.parse(out);
}

// A minimal root report that read_verus accepts: the crate's JSON document.
const rootReport = {
  'func-details': { 'skyoauth_core::f': { obligation_proof_notes: [], failed_proof_notes: [] } },
  'verification-results': {
    'encountered-error': false,
    'encountered-vir-error': false,
    success: true,
    verified: 1,
    errors: 0,
    'is-verifying-entire-crate': true,
  },
  'times-ms': {
    smt: {
      'smt-run-module-times': [
        {
          module: 'm',
          time: 0,
          'time-micros': 0,
          rlimit: 0,
          'function-breakdown': [
            { function: 'f', 'def-path': 'f', 'mode:': 'exec', time: 0, 'time-micros': 0, rlimit: 0, success: true },
          ],
        },
      ],
    },
  },
  verus: { profile: 'release', version: 'v', platform: 'p', toolchain: 't', commit: 'c' },
};

// The problems read_verus reports for a stdout of `before` (lines before the
// JSON document) and the root report `report`.
function verusProblems(t, before, report = rootReport) {
  const out = path.join(scratch(t), 'verus.out');
  writeFileSync(out, `${before}${JSON.stringify(report, null, 2)}\n`);
  return checkProblems(
    `check.read_verus(arg, argparse.Namespace(expect_vstd=True, verus_version="v", verus_commit="c", floor=1))`,
    out,
  );
}

const zeroCount = 'vstd was verified with a count of 0: nothing shows that it was verified';

test('a vstd count of 0 is a problem, and the only one', (t) => {
  assert.deepEqual(verusProblems(t, 'verification results:: 0 verified, 0 errors\n'), [zeroCount]);
});

test('a positive vstd count before a valid root report has no problem', (t) => {
  assert.deepEqual(verusProblems(t, 'verification results:: 1 verified, 0 errors\n'), []);
});

test('the root report of the positive control is checked', (t) => {
  const vstd = 'verification results:: 1 verified, 0 errors\n';
  assert.match(verusProblems(t, '')[0], /expected one dependency \(vstd\)/);
  const failed = structuredClone(rootReport);
  failed['verification-results'].success = false;
  assert.match(verusProblems(t, vstd, failed)[0], /not a complete successful run/);
  assert.match(verusProblems(t, vstd, { verus: rootReport.verus })[0], /unknown JSON schema/);
});

// The source rule's problems for `source` as core/src/a.rs.
function sourceProblems(source) {
  return checkProblems(`check.check_tokens(check.tokenize(arg), "core/src/a.rs", [], [])`, source);
}

const proofFn = (clauses) => `verus! {\nproof fn p(a: Seq<u8>)\n    ${clauses}\n{\n}\n}\n`;

test('a grouped negation in a spec clause is not a macro call', () => {
  for (const clauses of [
    'ensures !lex_lt(a, a),',
    'ensures !(lex_lt(a, a)),',
    'ensures!(lex_lt(a, a)),',
    'requires !(a.len() == 0), ensures !{ a.len() == 0 },',
    'recommends !(a.len() == 0), decreases !(true) as int,',
    'ensures a.len() == 0 || !(a.len() == 1), !(a.len() == 2),',
  ]) {
    assert.deepEqual(sourceProblems(proofFn(clauses)), [], clauses);
  }
  assert.deepEqual(
    sourceProblems('verus! {\nfn f() {\n    loop invariant !(true), invariant_except_break !(true), ensures !(true), {}\n}\n}\n'),
    [],
  );
});

test('a macro call is still refused, in a spec clause too', () => {
  const cases = [
    ['ensures cfg!(x),', 'macro not allowed: core/src/a.rs:3: cfg!'],
    ['ensures !env!("X").is_empty(),', 'macro not allowed: core/src/a.rs:3: env!'],
    ['ensures r#ensures!(x),', 'macro not allowed: core/src/a.rs:3: ensures!'],
    ['ensures vstd::ensures!(x),', 'macro not allowed: core/src/a.rs:3: ensures!'],
    ['ensures ::ensures!(x),', 'macro not allowed: core/src/a.rs:3: ensures!'],
    ['ensures x, ensures!(include!("a.rs")),', 'macro not allowed: core/src/a.rs:3: include!'],
  ];
  for (const [clauses, problem] of cases) {
    assert.deepEqual(sourceProblems(proofFn(clauses)), [problem], clauses);
  }
});

test('a clause keyword is a macro call outside verus!', () => {
  assert.deepEqual(sourceProblems('fn f() {\n    ensures!(x);\n}\n'), [
    'macro not allowed: core/src/a.rs:2: ensures!',
  ]);
  assert.deepEqual(sourceProblems('verus! {\n}\nfn f() ensures !(x) {\n}\n'), [
    'macro not allowed: core/src/a.rs:3: ensures!',
  ]);
});

test('an import of a clause keyword is refused', () => {
  for (const [stmt, shown] of [
    ['use vstd::ensures;', 'use vstd::ensures;'],
    ['use vstd::{seq, requires};', 'use vstd::{seq,requires};'],
    ['use vstd::r#invariant;', 'use vstd::invariant;'],
  ]) {
    assert.deepEqual(sourceProblems(`${stmt}\n`), [`import of a Verus clause keyword not allowed: core/src/a.rs:1: ${shown}`]);
  }
  assert.deepEqual(sourceProblems('use vstd::invariant::AtomicInvariant;\n'), []);
});

// The problems check_bodies reports for the ordinary build's methods
// `bodies` ([name, vir-path, span]) and Verus's VIR functions `functions`
// ({vir-path: span}), in the mode `mode` gives or else Spec if named
// `arrow_*` and Exec if not; Verus verified every body by name.
function bodyProblems(t, bodies, functions, mode = {}) {
  const anon = path.join(scratch(t), 'anon.txt');
  writeFileSync(anon, '');
  const modes = Object.fromEntries(
    Object.keys(functions).map((p) => [p, mode[p] ?? (/::arrow_\w+$/.test(p) ? 'Spec' : 'Exec')]),
  );
  const input = JSON.stringify({ anon, bodies, functions, modes });
  return checkProblems(
    `
a = json.loads(arg)
bodies = [[n, "AssocFn", p, n, s] for n, p, s in a["bodies"]]
vir = check.Vir(a["functions"], a["modes"], set(), [])
check.check_bodies(bodies, {n: [True] for n, _, _ in a["bodies"]}, vir, a["anon"])
`,
    input,
  );
}

// Two impls of a module, as the ordinary build numbers them.
const impls = [
  ['m::A::f', 't%m::impl&%0::f', 'core/src/m.rs:5:5: 5:20'],
  ['m::A::g', 't%m::impl&%0::g', 'core/src/m.rs:6:5: 6:20'],
  ['m::B::f', 't%m::impl&%1::f', 'core/src/m.rs:9:5: 9:20'],
  ['m::free', 't%m::free', 'core/src/m.rs:12:1: 12:20'],
];
// Verus's VIR functions for them, where Verus has impls of its own, of an
// enum's field accessors, at the numbers `extra`.
function verusImpls(extra) {
  const numbers = [...Array(10).keys()].filter((n) => !extra.includes(n));
  const out = {};
  for (const e of extra) out[`t%m::impl&%${e}::arrow_x`] = 'core/src/m.rs:1:1: 3:2';
  for (const [, p, s] of impls) out[p.replace(/impl&%(\d+)/, (_, n) => `impl&%${numbers[Number(n)]}`)] = s;
  return out;
}

test('a method pairs with its VIR function when Verus numbers its impl higher', (t) => {
  assert.deepEqual(bodyProblems(t, impls, verusImpls([])), []);
  for (const extra of [[0], [1], [2], [0, 2], [0, 1, 2, 3]]) {
    const functions = verusImpls(extra);
    assert.deepEqual(bodyProblems(t, impls, functions), [], JSON.stringify(functions));
  }
});

test('a body from another span is still refused, in a renumbered impl too', (t) => {
  const twin = impls.map((b) => (b[0] === 'm::B::f' ? [b[0], b[1], 'core/src/m.rs:20:5: 20:20'] : b));
  assert.deepEqual(bodyProblems(t, twin, verusImpls([])), [
    'span mismatch: m::B::f is built from core/src/m.rs:20:5: 20:20 but Verus verified core/src/m.rs:5:5: 5:20, core/src/m.rs:9:5: 9:20',
  ]);
  assert.deepEqual(bodyProblems(t, twin, verusImpls([0])), [
    'span mismatch: m::B::f is built from core/src/m.rs:20:5: 20:20 but Verus verified core/src/m.rs:5:5: 5:20, core/src/m.rs:9:5: 9:20',
  ]);
  const free = impls.map((b) => (b[0] === 'm::free' ? [b[0], b[1], 'core/src/m.rs:30:1: 30:20'] : b));
  assert.deepEqual(bodyProblems(t, free, verusImpls([0])), [
    'span mismatch: m::free is built from core/src/m.rs:30:1: 30:20 but Verus verified core/src/m.rs:12:1: 12:20',
  ]);
  const missing = verusImpls([0]);
  delete missing['t%m::impl&%2::f'];
  assert.deepEqual(bodyProblems(t, impls, missing), [
    'span mismatch: m::B::f is built from core/src/m.rs:9:5: 9:20 but Verus verified core/src/m.rs:5:5: 5:20',
  ]);
  const extra = [...impls, ['m::B::k', 't%m::impl&%1::k', 'core/src/m.rs:10:5: 10:20']];
  assert.deepEqual(bodyProblems(t, extra, verusImpls([0])), [
    'no verified VIR function for m::B::k (DefPath t%m::impl&%1::k)',
  ]);
});

test('the impls pair one to one', (t) => {
  const at = (paths) => Object.fromEntries(impls.map(([, p, s], i) => [paths[i], s]));
  // A's methods in two of Verus's impls.
  assert.deepEqual(bodyProblems(t, impls, at(['t%m::impl&%1::f', 't%m::impl&%2::g', 't%m::impl&%3::f', 't%m::free'])), [
    "impl t%m::impl&%0 of the ordinary build is more than one of Verus's: t%m::impl&%1, t%m::impl&%2",
    "impl t%m::impl&%1 of the ordinary build is Verus's t%m::impl&%3, but Verus has 0 impl(s) of field accessors before it",
  ]);
  // B before A.
  assert.deepEqual(bodyProblems(t, impls, at(['t%m::impl&%2::f', 't%m::impl&%2::g', 't%m::impl&%1::f', 't%m::free'])), [
    "impl t%m::impl&%0 of the ordinary build is Verus's t%m::impl&%2, but Verus has 0 impl(s) of field accessors before it",
  ]);
  // Two functions of Verus's from A::f's span.
  const both = { ...verusImpls([]), 't%m::impl&%2::f': impls[0][2] };
  delete both['t%m::impl&%1::f'];
  both['t%m::impl&%3::f'] = impls[2][2];
  assert.deepEqual(bodyProblems(t, impls, both), [
    'more than one VIR function for m::A::f (DefPath t%m::impl&%0::f) from core/src/m.rs:5:5: 5:20: t%m::impl&%0::f, t%m::impl&%2::f',
    "impl t%m::impl&%1 of the ordinary build is Verus's t%m::impl&%3, but Verus has 0 impl(s) of field accessors before it",
  ]);
  // A's and B's methods in one of Verus's impls.
  const two = [impls[0], ['m::B::h', 't%m::impl&%1::h', 'core/src/m.rs:9:5: 9:20']];
  assert.deepEqual(bodyProblems(t, two, { 't%m::impl&%1::f': two[0][2], 't%m::impl&%1::h': two[1][2] }), [
    "impl t%m::impl&%0 of the ordinary build is Verus's t%m::impl&%1, but Verus has 0 impl(s) of field accessors before it",
    "impls t%m::impl&%0 and t%m::impl&%1 of the ordinary build are both Verus's t%m::impl&%1",
  ]);
});

test('the gaps in Verus numbering are exactly its accessor impls', (t) => {
  // An impl of the ordinary build that Verus lacks, before a bodied one.
  const ordinaryOnly = impls.map(([n, p, s]) => [n, p.replace(/impl&%(\d+)/, (_, k) => `impl&%${Number(k) + 1}`), s]);
  assert.deepEqual(bodyProblems(t, ordinaryOnly, verusImpls([])), [
    "impl t%m::impl&%1 of the ordinary build is Verus's t%m::impl&%0, but Verus has 0 impl(s) of field accessors before it",
    "impl t%m::impl&%2 of the ordinary build is Verus's t%m::impl&%1, but Verus has 0 impl(s) of field accessors before it",
  ]);
  // An impl of Verus's own that is not of field accessors: a function of
  // another name, one in another mode, or an accessor beside another function.
  const span = 'core/src/m.rs:1:1: 3:2';
  for (const [own, mode] of [
    [{ 't%m::impl&%0::helper': span }, { 't%m::impl&%0::helper': 'Spec' }],
    [{ 't%m::impl&%0::arrow_x': span }, { 't%m::impl&%0::arrow_x': 'Exec' }],
    [{ 't%m::impl&%0::arrow_x': span }, { 't%m::impl&%0::arrow_x': 'Proof' }],
    [{ 't%m::impl&%0::arrow_x': span, 't%m::impl&%0::y': span }, { 't%m::impl&%0::y': 'Spec' }],
  ]) {
    const functions = { ...verusImpls([0]), ...own };
    assert.deepEqual(bodyProblems(t, impls, functions, mode), [
      "impl t%m::impl&%0 of the ordinary build is Verus's t%m::impl&%1, but Verus has 0 impl(s) of field accessors before it",
      "impl t%m::impl&%1 of the ordinary build is Verus's t%m::impl&%2, but Verus has 0 impl(s) of field accessors before it",
    ], JSON.stringify({ own, mode }));
  }
  // A body of the ordinary build paired with an accessor impl.
  const intoAccessor = [['m::A::arrow_y', 't%m::impl&%0::arrow_y', 'core/src/m.rs:5:5: 5:20']];
  assert.deepEqual(bodyProblems(t, intoAccessor, { 't%m::impl&%0::arrow_y': intoAccessor[0][2] }), [
    "impl t%m::impl&%0 of the ordinary build is Verus's t%m::impl&%0, but Verus has 0 impl(s) of field accessors before it",
  ]);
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

// A copy of the gate's script in a new git checkout, run with stubs of
// rustup, python3 and cargo first on PATH, which say they were called and fail.
function fakeCheckout(t) {
  const dir = scratch(t);
  const repo = path.join(dir, 'repo');
  const ci = path.join(repo, 'scripts', 'ci');
  const stubs = path.join(dir, 'stubs');
  mkdirSync(ci, { recursive: true });
  mkdirSync(stubs);
  for (const f of ['verus-gate.sh', 'verus-pins.env']) {
    writeFileSync(path.join(ci, f), readFileSync(path.join(here, f)));
  }
  execFileSync('git', ['init', '--quiet', repo]);
  for (const tool of ['rustup', 'python3', 'cargo']) {
    writeFileSync(path.join(stubs, tool), `#!/bin/sh\necho "called ${tool}"\nexit 1\n`);
    chmodSync(path.join(stubs, tool), 0o755);
  }
  const run = (args, env = {}) =>
    spawnSync('bash', [path.join(ci, 'verus-gate.sh'), ...args], {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${stubs}:${process.env.PATH}`, ...env },
    });
  return { dir, repo, run };
}

const linuxX64 = process.platform === 'linux' && process.arch === 'x64';

test('tools refuses a directory inside the checkout before it installs anything', { skip: !linuxX64 }, (t) => {
  const { dir, repo, run } = fakeCheckout(t);
  for (const inside of [path.join(repo, '.verus-tools'), path.join(repo, 'scripts', 'x', 'y'), repo]) {
    const r = run(['tools', inside]);
    assert.equal(r.status, 1, inside);
    assert.match(r.stderr, inside === repo ? /is not empty/ : /is inside the checkout .*: give a directory outside it/);
    assert.doesNotMatch(r.stdout + r.stderr, /called /, inside);
  }
  // Through a symlink to the checkout too.
  symlinkSync(repo, path.join(dir, 'link'));
  const linked = run(['tools', path.join(dir, 'link', 'tools')]);
  assert.match(linked.stderr, /is inside the checkout/);
  assert.doesNotMatch(linked.stdout, /called /);
  // The default run's temporary directory.
  const temp = path.join(repo, 'tmp');
  mkdirSync(temp);
  const defaultRun = run([], { RUNNER_TEMP: temp });
  assert.equal(defaultRun.status, 1);
  assert.match(defaultRun.stderr, /repo\/tmp is inside the checkout/);
  assert.doesNotMatch(defaultRun.stdout + defaultRun.stderr, /called /);
  assert.deepEqual(readdirSync(temp), []);
  // Outside it, tools starts with rustup (the stub fails).
  const outside = run(['tools', path.join(dir, 'tools')]);
  assert.equal(outside.status, 1);
  assert.match(outside.stdout + outside.stderr, /called rustup/);
});

test('gate refuses tools or a work directory inside the checkout', { skip: !linuxX64 }, (t) => {
  const { dir, repo, run } = fakeCheckout(t);
  mkdirSync(path.join(repo, 'tools'));
  const tools = run(['gate', path.join(repo, 'tools')]);
  assert.equal(tools.status, 1);
  assert.match(tools.stderr, /tools is inside the checkout/);
  // The work directory: gate with check_tools stubbed out.
  const temp = path.join(repo, 'tmp');
  mkdirSync(temp);
  const script = `
set -euo pipefail
say() { printf 'verus-gate: %s\\n' "$*"; }
die() { printf 'verus-gate: error: %s\\n' "$*" >&2; exit 1; }
timed() { echo "ran: $1"; }
check_tools() { :; }
rustc() { echo /sysroot; }
repo=$1 here=$1/scripts/ci temp=$RUNNER_TEMP temps=()
${shellFunction('outside_checkout')}
${shellFunction('gate')}
gate "$2"
`;
  mkdirSync(path.join(dir, 'tools'));
  const work = spawnSync('bash', ['-c', script, 'bash', repo, path.join(dir, 'tools')], {
    encoding: 'utf8',
    env: { ...process.env, RUNNER_TEMP: temp },
  });
  assert.equal(work.status, 1);
  assert.match(work.stderr, /repo\/tmp is inside the checkout/);
  assert.doesNotMatch(work.stdout, /work directory|ran: /);
  assert.deepEqual(readdirSync(temp), []);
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
