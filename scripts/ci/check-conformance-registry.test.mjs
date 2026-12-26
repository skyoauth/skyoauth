// Self-test for check-conformance-registry.mjs:
//   node --test scripts/ci/check-conformance-registry.test.mjs
//
// Each case copies the three specs and the two registry files into a
// temporary root, changes one thing, and runs the check there. Every rule has
// a passing case (the repository itself, or a valid edit) and failing ones.
// Waiver cases build a throwaway git repository with a local
// refs/remotes/origin/main; nothing touches the network. The repository
// itself is only read.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { parse as parseStrict, TomlDate } from 'smol-toml';

import { checkGatePr, checkRegistry, FIXTURES, formatError, GIT_LOCATION, history, locate, NO_GRAFTS, OWN_LIST_JOBS, plain, q, run, SCHEMAS, USAGE, WAIVERS } from './check-conformance-registry.mjs';
import { GIT_LOCATION as DOCS_GIT_LOCATION, NO_GRAFTS as DOCS_NO_GRAFTS } from './docs-check.mjs';
import { DESIGN, FEATURES, JOB_FROM, LAYOUT, LocalDate, parseConditional, parseToml, run as generateRun, SCENARIOS, sha256, stageStamp, SUBCASES, TASKS } from './gen-conformance-registry.mjs';
import { assertGitImmune, GIT_ENV, normaliseRegistry, reLiteral, scenarioValue, valueSwaps } from './registry-fixtures.mjs';
import { TEST_JOBS } from './report-conformance.mjs';

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), 'check-conformance-registry.mjs');
const REPO = join(dirname(SCRIPT), '..', '..');
const FILES = [TASKS, DESIGN, LAYOUT, SCENARIOS, SUBCASES];

const roots = [];
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true });
});

const rawRepoText = (rel) => readFileSync(join(REPO, rel), 'utf8');
// Fixtures start from the registry with every stage planned and no gate
// passed (registry-fixtures.mjs), however far the real registry has got.
const repoText = (rel) => (rel === SCENARIOS || rel === SUBCASES ? normaliseRegistry(rawRepoText(rel)) : rawRepoText(rel));

// A temporary root holding copies of FILES. `edits` maps a file to a function
// of its text (null drops the file); `extra` maps more files to their text.
function fixture(edits = {}, extra = {}) {
  const root = mkdtempSync(join(tmpdir(), 'check-registry-'));
  roots.push(root);
  const files = { ...Object.fromEntries(FILES.map((rel) => [rel, (edits[rel] ?? ((t) => t))(repoText(rel))])), ...extra };
  for (const [rel, text] of Object.entries(files)) {
    if (text === null) continue;
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}

const check = (root, opts) => checkRegistry(root, opts);
const read = (root, rel) => readFileSync(join(root, rel), 'utf8');
const dump = (res) => res.errors.map(formatError).join('\n') || '(no errors)';

function expectOk(res) {
  assert.deepEqual(res.errors.map(formatError), []);
}

// Some error has `rule` and its formatted text matches `re`.
function expectError(res, rule, re) {
  assert.ok(
    res.errors.some((e) => e.rule === rule && re.test(formatError(e))),
    `no [${rule}] error matching ${re}; got:\n${dump(res)}`,
  );
}

// The only error is the one described.
function expectOnly(res, rule, re) {
  assert.equal(res.errors.length, 1, dump(res));
  expectError(res, rule, re);
}

function replaceOnce(text, from, to) {
  const i = text.indexOf(from);
  assert.ok(i >= 0, `fixture text not found: ${from}`);
  assert.equal(text.indexOf(from, i + 1), -1, `fixture text not unique: ${from}`);
  return text.slice(0, i) + to + text.slice(i + from.length);
}

// 1-based line of `needle`, searching from the first occurrence of `from`.
function lineOf(text, needle, from = '') {
  const start = text.indexOf(from);
  assert.ok(start >= 0, `not found: ${from}`);
  const i = text.indexOf(needle, start);
  assert.ok(i >= 0, `not found: ${needle}`);
  return text.slice(0, i).split('\n').length;
}

const head = (table, id) => `[[${table}]]\nid = "${id}"`;
const entryLine = (text, table, id) => lineOf(text, head(table, id));
const stageLine = (text, table, id, m) => lineOf(text, `[[${table}.stage]]\nmilestone = "${m}"`, head(table, id));
const specLine = (text, id) => lineOf(text, `| ${id} |`);

// The block of entry `id`, from its header to the next entry header.
function entryBlock(text, table, id) {
  const start = text.indexOf(head(table, id));
  assert.ok(start >= 0, `no ${table} ${id}`);
  const next = text.indexOf(`[[${table}]]\n`, start + 1);
  return text.slice(start, next < 0 ? text.length : next);
}

// Replaces `from` with `to` once inside entry `id`, or inside its stage `m`.
function editEntry(text, table, id, from, to) {
  const block = entryBlock(text, table, id);
  return replaceOnce(text, block, replaceOnce(block, from, to));
}
function editStage(text, table, id, m, from, to) {
  const block = entryBlock(text, table, id);
  const at = block.indexOf(`[[${table}.stage]]\nmilestone = "${m}"`);
  assert.ok(at >= 0, `no stage ${m} of ${id}`);
  const next = block.indexOf(`[[${table}.stage]]`, at + 1);
  const end = next < 0 ? block.length : next;
  return replaceOnce(text, block, block.slice(0, at) + replaceOnce(block.slice(at, end), from, to) + block.slice(end));
}
const sc = (id, from, to) => (t) => editEntry(t, 'scenario', id, from, to);
const st = (id, m, from, to) => (t) => editStage(t, 'scenario', id, m, from, to);
const su = (id, from, to) => (t) => editEntry(t, 'subcase', id, from, to);

const failing = (rel, edit) => check(fixture({ [rel]: edit }));

// A24's M1a stage, implemented: stamp and tests. The hash is derived from the
// tasks §8 row, and the stage's scope and the entry's texts from the
// registry, so an amended row or a re-scoped stage needs no change here.
const A24_HASH = sha256(repoText(TASKS).split('\n').find((l) => l.startsWith('| A24 |')));
const A24_SCOPE = scenarioValue(rawRepoText(SCENARIOS), 'A24', 'scope', 'M1a');
const A24_POSITIVE = scenarioValue(rawRepoText(SCENARIOS), 'A24', 'positive');
const A24_NEGATIVE = scenarioValue(rawRepoText(SCENARIOS), 'A24', 'negative');
const A24_NEG = 'nextest:skyoauth-scenarios/pg/security::a24::a24_neg_y';
const A24_TESTS = `tests = ["nextest:skyoauth-scenarios/pg/security::a24::a24_pos_x", "${A24_NEG}"]`;
const implementedA24 = (t, { stamp = stageStamp('A24', 'M1a', A24_SCOPE, A24_HASH), tests = A24_TESTS } = {}) =>
  editStage(t, 'scenario', 'A24', 'M1a', 'status = "planned"\ntests = []', `status = "implemented"\n${stamp === null ? '' : `implemented_sha256 = "${stamp}"\n`}${tests}`);

// A required A58 sub-ID, with the matrix_sha256 of its first owner T32.3.
const T32_3 = repoText(TASKS).split('\n').find((l) => l.startsWith('- [ ] **T32.3** '));
const requiredA58 = (id, extra = '') => `
[[subcase]]
id = "${id}"
kind = "subcase"
parent = "A58"
${extra}layers = ["integration"]
envs = ["pg"]
harness = ["PG", "UC"]
owners = ["T32.3"]
positive = "approved prepare persists"
negative = "stale approval rejected"
matrix_sha256 = "${sha256(T32_3)}"

[[subcase.stage]]
milestone = "M1b"
scope = "full row"
legs = ["scenarios-pg/x86_64"]
status = "planned"
tests = []
`;
// Inserts `entry` (a [[subcase]] block for `id`) before the first entry with a
// greater ID, so that the order rule holds.
function insertSub(t, id, entry) {
  const next = [...t.matchAll(/^\[\[subcase\]\]\nid = "([^"]+)"/gm)].find((m) => m[1] > id);
  return next ? `${t.slice(0, next.index)}${entry.trimStart()}\n${t.slice(next.index)}` : t + entry;
}
const withSub = (id, extra) => (t) => insertSub(t, id, requiredA58(id, extra));

// Every `m` stage of the `table` entries (except entry `except`), implemented
// with its stamp and one test.
function implementAll(t, table, m, except = null) {
  let id;
  let matrix;
  return t
    .split('\n\n')
    .map((b) => {
      const e = new RegExp(`^\\[\\[${table}\\]\\]\\nid = "([^"]+)"`).exec(b);
      if (e) {
        id = e[1];
        matrix = /^matrix_sha256 = "([0-9a-f]+)"$/m.exec(b)[1];
        return b;
      }
      if (id === except || !b.startsWith(`[[${table}.stage]]\nmilestone = "${m}"\n`)) return b;
      const scope = JSON.parse(/^scope = (".*")$/m.exec(b)[1]);
      return replaceOnce(b, 'status = "planned"\ntests = []', `status = "implemented"\nimplemented_sha256 = "${stageStamp(id, m, scope, matrix)}"\ntests = ["nextest:gate::${id.toLowerCase()}_pos_x"]`);
    })
    .join('\n\n');
}

const A03_LEGS = '"scenarios-hermetic/x86_64", "scenarios-hermetic/aarch64", "scenarios-pg/x86_64"';
const HISTORY_ERROR = (reason) => `error [waivers] --require-history: cannot check waiver commits against origin/main: ${reason} (CI checks out with fetch-depth: 0)`;

// ---------------------------------------------------------------------------

describe('the repository', () => {
  test('passes, with the entry counts in the summary', () => {
    const res = check(REPO);
    expectOk(res);
    assert.deepEqual(res.notes, []);
    assert.equal(res.summary, '65 scenarios, 10 contracts, 4 subcases, 0 fixtures, 0 waivers');
  });

  test('a copy of the registry files passes', () => {
    expectOk(check(fixture()));
  });
});

describe('cli', () => {
  const cli = (...args) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8' });

  test('run() returns 0, 1 and 2', () => {
    const quiet = () => {};
    assert.equal(run(['--root', REPO], quiet, quiet), 0);
    assert.equal(run(['--root', fixture({ [SUBCASES]: () => null })], quiet, quiet), 1);
    assert.equal(run(['--nope'], quiet, quiet), 2);
  });

  test('--require-history turns the skipped commit check into an error', () => {
    const root = fixture({ [SCENARIOS]: implementedA24 }, { [WAIVERS]: waiver({ commit: `"${'a'.repeat(40)}"` }) });
    const soft = cli('--root', root);
    assert.equal(soft.status, 0, soft.stderr);
    assert.match(soft.stdout, /^note: waivers: commit reachability not checked: the root is not a git checkout\ncheck-conformance-registry: OK \(.*, 1 waivers\)\n$/);
    const strict = cli('--require-history', '--root', root);
    assert.equal(strict.status, 1);
    assert.equal(strict.stderr, `${HISTORY_ERROR('the root is not a git checkout')}\ncheck-conformance-registry: 1 error(s)\n`);
  });

  test('--require-history fails without the history even with no waivers', () => {
    const root = fixture();
    assert.equal(cli('--root', root).status, 0);
    const strict = cli('--require-history', '--root', root);
    assert.equal(strict.status, 1);
    assert.equal(strict.stderr, `${HISTORY_ERROR('the root is not a git checkout')}\ncheck-conformance-registry: 1 error(s)\n`);
    assert.equal(strict.stdout, '');
  });

  test('exit 0 and OK on the repository (default root)', () => {
    const r = cli();
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, 'check-conformance-registry: OK (65 scenarios, 10 contracts, 4 subcases, 0 fixtures, 0 waivers)\n');
    assert.equal(r.stderr, '');
  });

  test('exit 1 with file:line errors and a count', () => {
    const root = fixture({ [SCENARIOS]: sc('A24', `matrix_sha256 = "${A24_HASH}"`, `matrix_sha256 = "${'0'.repeat(64)}"`) });
    // --require-history on a root that is not a git checkout: the history
    // error does not hide the registry errors.
    const r = cli('--root', root, '--require-history');
    assert.equal(r.status, 1);
    const line = entryLine(read(root, SCENARIOS), 'scenario', 'A24');
    assert.match(r.stderr, new RegExp(`^tests/conformance/scenarios\\.toml:${line}: error \\[hash\\] A24: matrix_sha256 is 0{64}, but docs/skyoauth-tasks\\.md:\\d+ hashes to ${A24_HASH}`, 'm'));
    assert.ok(r.stderr.startsWith(`${HISTORY_ERROR('the root is not a git checkout')}\n`), r.stderr);
    assert.match(r.stderr, /^check-conformance-registry: 2 error\(s\)$/m);
    assert.equal(r.stdout, '');
  });

  test('notes go to stdout', () => {
    const root = fixture({}, { [WAIVERS]: waiver({ commit: `"${'a'.repeat(40)}"` }) });
    const out = [];
    const err = [];
    assert.equal(run(['--root', root], (m) => out.push(m), (m) => err.push(m)), 1);
    assert.ok(out.includes('note: waivers: commit reachability not checked: the root is not a git checkout'), out.join('\n'));
  });

  for (const args of [['--bogus'], ['--root'], ['extra']]) {
    test(`usage error exits 2: ${args.join(' ')}`, () => {
      const r = cli(...args);
      assert.equal(r.status, 2);
      assert.equal(r.stderr, `${USAGE}\n`);
    });
  }

  test('formatError', () => {
    assert.equal(formatError({ file: 'f', line: 3, rule: 'r', msg: 'm' }), 'f:3: error [r] m');
    assert.equal(formatError({ file: 'f', line: null, rule: 'r', msg: 'm' }), 'f: error [r] m');
    assert.equal(formatError({ file: null, line: null, rule: 'r', msg: 'm' }), 'error [r] m');
  });
});

describe('locate', () => {
  test('entries, stages and waivers by header line', () => {
    const text = [
      'id = "Z"', // before any header: not located
      '[[scenario]]', // 1
      'id = "A01"',
      '[[scenario.stage]]', // 3
      'milestone = "M1a"',
      '[[scenario.stage]]', // 5
      'id = "Q"', // not an entry ID inside a stage
      'milestone = "M2"',
      '[[subcase]]', // 7
      'id = "A02.90"',
      'parent = "A02"',
      '[[subcase.stage]]', // 10
      'milestone = "M3"',
      '[[waiver]]', // 12
      'commit = "x"',
      '[[waiver]]', // 14
      '[[scenario]]', // 15
      'id = "A01"',
      'milestone = "M9"',
    ].join('\n');
    assert.deepEqual(
      [...locate(text)],
      [
        ['A01', 2],
        ['A01/M1a', 4],
        ['A01/M2', 6],
        ['A02.90', 9],
        ['A02.90/M3', 12],
        ['waiver/0', 14],
        ['waiver/1', 16],
      ],
    );
  });
});

describe('rule toml', () => {
  test('invalid TOML, with the smol-toml line and the first line of its message', () => {
    const text = `${repoText(SUBCASES)}broken = \n`;
    let first;
    assert.throws(() => parseStrict(text), (ex) => ((first = ex.message.split('\n')[0]), true));
    assert.ok(first.length > 0 && !first.includes('\n'));
    const res = failing(SUBCASES, () => text);
    expectOnly(res, 'toml', new RegExp(`^tests/conformance/subcases\\.toml:${text.split('\n').length - 1}: error \\[toml\\] not valid TOML: ${first.replace(/[|.*+?()[\]\\^$]/g, '\\$&')}$`));
  });

  test('valid TOML outside the generator subset', () => {
    const res = failing(SUBCASES, (t) => `x = 'literal'\n${t}`);
    expectOnly(res, 'toml', /^error \[toml\] tests\/conformance\/subcases\.toml:1: unsupported value \(outside the TOML subset that gen-conformance-registry\.mjs reads\)$/);
  });

  test('an impossible date, which smol-toml would roll over, is rejected', () => {
    // smol-toml 1.9.1 turns 2026-02-30 into 2026-03-02; the subset reader and
    // Python tomllib reject it.
    assert.equal(parseStrict('d = 2026-02-30').d.toISOString(), '2026-03-02');
    const res = check(fixture({}, { [WAIVERS]: waiver({ expires: '2026-02-30' }) }));
    expectOnly(res, 'toml', /tests\/conformance\/waivers\.toml:8: invalid date 2026-02-30 \(outside the TOML subset/);
  });

  test('a date-time is rejected', () => {
    const res = check(fixture({}, { [WAIVERS]: waiver({ expires: '2026-12-31T00:00:00' }) }));
    expectOnly(res, 'toml', /only local dates are supported, not date-times/);
  });

  test('the two readers disagree', () => {
    // The subset reader takes a [[header]] key verbatim, quotes included, so
    // [["x"]] is the table x to smol-toml but the table "x" to the subset reader.
    const text = '[["x"]]\n';
    assert.equal(JSON.stringify(plain(parseStrict(text))), '{"x":[{}]}');
    assert.equal(JSON.stringify(plain(parseToml(text))), '{"\\"x\\"":[{}]}');
    const res = failing(SUBCASES, (t) => `${t}\n${text}`);
    expectOnly(res, 'toml', /^tests\/conformance\/subcases\.toml: error \[toml\] smol-toml and the gen-conformance-registry\.mjs reader return different data$/);
  });

  test('keys named after Object.prototype members: both readers agree, and the fields rule reports them', () => {
    for (const k of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
      for (const text of [`${k} = 1\n`, `x = { ${k} = { ${k} = "y" } }\n`, `[[${k}]]\n${k} = 2\n`, `[[t]]\n[[t.${k}]]\n`]) {
        assert.equal(JSON.stringify(plain(parseToml(text))), JSON.stringify(plain(parseStrict(text))), text);
      }
      expectOnly(failing(SUBCASES, (t) => `${k} = { ${k} = "y" }\n${t}`), 'fields', new RegExp(`^tests/conformance/subcases\\.toml: error \\[fields\\] unknown field ${k}$`));
      expectOnly(failing(SUBCASES, (t) => `${t}\n[[${k}]]\n`), 'fields', new RegExp(`^tests/conformance/subcases\\.toml: error \\[fields\\] unknown field ${k}$`));
      const res = failing(SCENARIOS, (t) => `${t}\n[[scenario.${k}]]\n`);
      expectOnly(res, 'fields', new RegExp(`^tests/conformance/scenarios\\.toml:\\d+: error \\[fields\\] C10: unknown field ${k}$`));
    }
  });

  test('a waivers.toml error does not hide the registry checks', () => {
    const root = fixture({ [SCENARIOS]: sc('A24', 'owners = ["T10.9",', 'owners = ["T99.9", "T10.9",') }, { [WAIVERS]: 'x = \n' });
    const res = check(root);
    expectError(res, 'toml', /waivers\.toml:1: error \[toml\] not valid TOML/);
    expectError(res, 'owners', /owner T99\.9/);
  });
});

describe('rule fields', () => {
  for (const rel of FILES) {
    test(`missing ${rel}`, () => {
      expectOnly(check(fixture({ [rel]: () => null })), 'fields', new RegExp(`^${rel.replaceAll('.', '\\.')}: error \\[fields\\] not found$`));
    });
  }

  test('unknown top-level keys', () => {
    expectOnly(failing(SCENARIOS, (t) => replaceOnce(t, 'gates_passed = []', 'gates_passed = []\nextra = 1')), 'fields', /^tests\/conformance\/scenarios\.toml: error \[fields\] unknown field extra$/);
    expectOnly(failing(SUBCASES, (t) => `extra = 1\n${t}`), 'fields', /^tests\/conformance\/subcases\.toml: error \[fields\] unknown field extra$/);
  });

  test('gates_passed', () => {
    expectOk(check(fixture({ [SCENARIOS]: (t) => implementAll(replaceOnce(t, 'gates_passed = []', 'gates_passed = ["M0", "M1a"]'), 'scenario', 'M1a') })));
    for (const v of ['["M9"]', '["M0", "M0"]', '"M0"']) {
      expectOnly(failing(SCENARIOS, (t) => replaceOnce(t, 'gates_passed = []', `gates_passed = ${v}`)), 'fields', /gates_passed must be a list of distinct milestones \(M0, M1a, M1b, M2, M3, M4, M5\)/);
    }
    expectOnly(failing(SCENARIOS, (t) => replaceOnce(t, 'gates_passed = []\n', '')), 'fields', /gates_passed must be a list/);
  });

  test('scenario must be an array of tables', () => {
    const res = failing(SCENARIOS, () => 'gates_passed = []\nscenario = 1\n');
    expectError(res, 'fields', /^tests\/conformance\/scenarios\.toml: error \[fields\] scenario must be an array of tables/);
    expectError(res, 'ids', /^docs\/skyoauth-tasks\.md:\d+: error \[ids\] tasks §8 scenario A01 has no registry entry/);
  });

  test('subcase must be an array of tables; no [[subcase]] is allowed', () => {
    expectError(failing(SUBCASES, () => 'subcase = 1\n'), 'fields', /subcases\.toml: error \[fields\] subcase must be an array of tables/);
    const res = failing(SUBCASES, () => '');
    // Only the conditional sub-IDs that the §2 table names go missing.
    assert.ok(res.errors.every((e) => e.rule === 'subcases' || e.rule === 'table'), dump(res));
    expectError(res, 'subcases', /A27\.90 \(device-flow, T40\.6\) is named in docs\/testing\/conformance-layout\.md §2 row A27 but missing/);
  });

  test('unknown kind', () => {
    const t = sc('A24', 'kind = "scenario"', 'kind = "scenari"')(repoText(SCENARIOS));
    const res = failing(SCENARIOS, () => t);
    expectError(res, 'fields', new RegExp(`^tests/conformance/scenarios\\.toml:${entryLine(t, 'scenario', 'A24')}: error \\[fields\\] A24: kind must be scenario or contract$`));
    expectError(res, 'ids', /scenario A24 has no registry entry/);
  });

  test('unknown entry fields', () => {
    const t = sc('A24', 'kind = "scenario"\n', 'kind = "scenario"\nfoo = "x"\n')(repoText(SCENARIOS));
    expectOnly(failing(SCENARIOS, () => t), 'fields', new RegExp(`scenarios\\.toml:${entryLine(t, 'scenario', 'A24')}: error \\[fields\\] A24: unknown field foo$`));
    expectOnly(failing(SCENARIOS, (x) => editEntry(x, 'scenario', 'C07', 'kind = "contract"\n', 'kind = "contract"\nnote = "x"\n')), 'fields', /C07: unknown field note$/);
    expectOnly(failing(SUBCASES, su('A33.90', 'kind = "subcase"\n', 'kind = "subcase"\nnote = "x"\n')), 'fields', /A33\.90: unknown field note$/);
  });

  test('contract covered_by', () => {
    for (const v of ['[]', '["A99"]', '"A01"']) {
      const t = editEntry(repoText(SCENARIOS), 'scenario', 'C07', /covered_by = .*/.exec(entryBlock(repoText(SCENARIOS), 'scenario', 'C07'))[0], `covered_by = ${v}`);
      expectOnly(failing(SCENARIOS, () => t), 'fields', new RegExp(`scenarios\\.toml:${entryLine(t, 'scenario', 'C07')}: error \\[fields\\] C07: covered_by must be a non-empty list of registered scenarios`));
    }
  });

  const columns = [
    ['layers unknown', 'layers = ["security"]', 'layers = ["securty"]', /A24: layers must be a non-empty list of conformance, security, integration, package/],
    ['layers empty', 'layers = ["security"]', 'layers = []', /A24: layers must be a non-empty list/],
    ['envs unknown', 'envs = ["pg"]', 'envs = ["pgsql"]', /A24: envs must be a non-empty list of [a-z]/],
    ['envs not a list', 'envs = ["pg"]', 'envs = "pg"', /A24: envs must be a non-empty list/],
    ['harness with |', 'harness = ["REP",', 'harness = ["R|P",', /A24: harness must be a non-empty list of table text/],
    ['harness empty string', 'harness = ["REP",', 'harness = ["",', /A24: harness must be a non-empty list of table text/],
    ['owners empty', 'owners = ["T10.9", "T21.6", "T21.8", "T52.7"]', 'owners = []', /A24: owners must be a non-empty list of task IDs/],
    ['positive empty', `positive = "${A24_POSITIVE}"`, 'positive = ""', /A24: positive must be non-empty table text/],
    ['negative with a line break', `negative = "${A24_NEGATIVE}"`, 'negative = "missing jti\\nreplay"', /A24: negative must be non-empty table text/],
    ['note empty', 'kind = "scenario"\n', 'kind = "scenario"\nnote = ""\n', /A24: note must be non-empty table text when present/],
    ['no stage tables', /\n\[\[scenario\.stage\]\][^]*$/, '\nstage = ["x"]\n', /A24: needs at least one stage/],
  ];
  for (const [name, from, to, re] of columns) {
    test(`column: ${name}`, () => {
      const edit = (t) => {
        const block = entryBlock(t, 'scenario', 'A24');
        return replaceOnce(t, block, typeof from === 'string' ? replaceOnce(block, from, to) : block.replace(from, to));
      };
      const res = failing(SCENARIOS, edit);
      expectOnly(res, 'fields', re);
      assert.deepEqual(res.notes, ['table: not compared, because some scenario or subcase fields are invalid']);
    });
  }

  test('a valid note is kept', () => {
    const res = failing(SCENARIOS, sc('A24', 'kind = "scenario"\n', 'kind = "scenario"\nnote = "Some note:"\n'));
    expectOnly(res, 'table', new RegExp(`row A24 differs .*Expected: \\| A24 \\|.*\\| Some note: \\+ ${reLiteral(A24_POSITIVE)}; − `));
  });

  test('subcase kind', () => {
    const res = failing(SUBCASES, su('A33.90', 'kind = "subcase"', 'kind = "scenario"'));
    expectOnly(res, 'fields', /subcases\.toml:\d+: error \[fields\] A33\.90: kind must be subcase$/);
  });

  test('waivers.toml shape', () => {
    expectOnly(check(fixture({}, { [WAIVERS]: 'extra = 1\n' })), 'fields', /^tests\/conformance\/waivers\.toml: error \[fields\] unknown field extra$/);
    const notArray = check(fixture({}, { [WAIVERS]: 'waiver = 1\n' }));
    expectOnly(notArray, 'fields', /waivers\.toml: error \[fields\] waiver must be an array of tables/);
    assert.match(notArray.summary, /, 0 waivers$/);
    const empty = check(fixture({}, { [WAIVERS]: '# no waivers\n' }));
    expectOk(empty);
    assert.match(empty.summary, /, 0 waivers$/);
  });
});

describe('rule ids', () => {
  test('a tasks §8 row without an entry', () => {
    const block = entryBlock(repoText(SCENARIOS), 'scenario', 'A24');
    const res = failing(SCENARIOS, (t) => replaceOnce(t, block, ''));
    expectError(res, 'ids', new RegExp(`^docs/skyoauth-tasks\\.md:${specLine(repoText(TASKS), 'A24')}: error \\[ids\\] tasks §8 scenario A24 has no registry entry in tests/conformance/scenarios\\.toml$`));
  });

  test('an entry without a tasks §8 row', () => {
    const t = repoText(SCENARIOS);
    const a65 = entryBlock(t, 'scenario', 'A65');
    const edited = replaceOnce(t, a65, a65 + a65.replace('id = "A65"', 'id = "A99"'));
    const res = failing(SCENARIOS, () => edited);
    expectError(res, 'ids', new RegExp(`scenarios\\.toml:${entryLine(edited, 'scenario', 'A99')}: error \\[ids\\] A99 is not a tasks §8 scenario row of docs/skyoauth-tasks\\.md$`));
  });

  test('an entry registered twice', () => {
    const t = repoText(SCENARIOS);
    const a24 = entryBlock(t, 'scenario', 'A24');
    const res = failing(SCENARIOS, () => replaceOnce(t, a24, a24 + a24));
    expectError(res, 'ids', /^tests\/conformance\/scenarios\.toml: error \[ids\] A24 is registered more than once$/);
    expectError(res, 'order', /A24 follows A24: IDs must increase/);
  });

  test('a malformed scenario or contract ID', () => {
    const r1 = failing(SCENARIOS, sc('A24', 'id = "A24"', 'id = "A2"'));
    expectError(r1, 'ids', /"A2": a scenario ID looks like A24$/);
    expectError(r1, 'ids', /scenario A24 has no registry entry/);
    // The malformed entry is not matched against the spec rows.
    assert.equal(r1.errors.filter((e) => e.rule === 'ids').length, 2, dump(r1));
    const r2 = failing(SCENARIOS, (t) => editEntry(t, 'scenario', 'C07', 'id = "C07"', 'id = "C7"'));
    expectError(r2, 'ids', /"C7": a contract ID looks like C07$/);
    expectError(r2, 'ids', new RegExp(`^docs/skyoauth-design\\.md:${specLine(repoText(DESIGN), 'C07')}: error \\[ids\\] design §2 contract C07 has no registry entry`));
  });

  test('a contract without a design §2 row', () => {
    const t = repoText(SCENARIOS);
    const c10 = entryBlock(t, 'scenario', 'C10');
    const res = failing(SCENARIOS, () => replaceOnce(t, c10, c10 + c10.replace('id = "C10"', 'id = "C11"')));
    expectOnly(res, 'ids', /C11 is not a design §2 contract row of docs\/skyoauth-design\.md$/);
  });

  test('tasks §8 row errors', () => {
    const row = repoText(TASKS).split('\n').find((l) => l.startsWith('| A24 |'));
    const res = failing(TASKS, (t) => replaceOnce(t, row, `${row}\n${row}`));
    expectError(res, 'ids', /docs\/skyoauth-tasks\.md:\d+: duplicate scenario row A24/);
  });

  test('a spec section that is missing', () => {
    expectOnly(failing(TASKS, (t) => t.replace(/^## 8\. /m, '## 8x ')), 'ids', /^error \[ids\] docs\/skyoauth-tasks\.md: section "## 8\." not found$/);
    expectOnly(failing(DESIGN, (t) => t.replace(/^## 2\. /m, '## 2x ')), 'ids', /^error \[ids\] docs\/skyoauth-design\.md: section "## 2\." not found$/);
  });

  test('a malformed sub-ID', () => {
    const res = failing(SUBCASES, su('A33.90', 'id = "A33.90"', 'id = "A33.9"'));
    expectError(res, 'ids', /A33\.9: a sub-ID looks like A58\.07$/);
  });
});

describe('rule order', () => {
  const swap = (t, table, x, y) => {
    const bx = entryBlock(t, table, x);
    const by = entryBlock(t, table, y);
    return replaceOnce(t, bx + by, by + bx);
  };
  test('scenarios', () => {
    const t = swap(repoText(SCENARIOS), 'scenario', 'A24', 'A25');
    const res = failing(SCENARIOS, () => t);
    expectError(res, 'order', new RegExp(`scenarios\\.toml:${entryLine(t, 'scenario', 'A24')}: error \\[order\\] A24 follows A25: IDs must increase$`));
    assert.equal(res.errors.filter((e) => e.rule === 'order').length, 1);
  });
  test('contracts', () => {
    const t = swap(repoText(SCENARIOS), 'scenario', 'C01', 'C02');
    expectOnly(failing(SCENARIOS, () => t), 'order', /C01 follows C02: IDs must increase$/);
  });
  test('subcases', () => {
    const t = swap(repoText(SUBCASES), 'subcase', 'A18.90', 'A27.90');
    expectOnly(failing(SUBCASES, () => t), 'order', new RegExp(`subcases\\.toml:${entryLine(t, 'subcase', 'A18.90')}: error \\[order\\] A18\\.90 follows A27\\.90`));
  });
});

describe('rule hash', () => {
  test('a hand-edited scenario matrix_sha256', () => {
    const res = failing(SCENARIOS, sc('A24', A24_HASH, 'f'.repeat(64)));
    expectOnly(res, 'hash', new RegExp(`A24: matrix_sha256 is f{64}, but docs/skyoauth-tasks\\.md:${specLine(repoText(TASKS), 'A24')} hashes to ${A24_HASH}; review the entry and run the generator$`));
  });

  test('an edited tasks §8 row', () => {
    const row = repoText(TASKS).split('\n').find((l) => l.startsWith('| A24 |'));
    const edited = row.replace(/ \|$/, ' x |');
    const res = failing(TASKS, (t) => replaceOnce(t, row, edited));
    expectOnly(res, 'hash', new RegExp(`A24: matrix_sha256 is ${A24_HASH}, but docs/skyoauth-tasks\\.md:\\d+ hashes to ${sha256(edited)}`));
  });

  test('a contract matrix_sha256', () => {
    const t = repoText(SCENARIOS);
    const h = /matrix_sha256 = "([0-9a-f]+)"/.exec(entryBlock(t, 'scenario', 'C07'))[1];
    expectOnly(failing(SCENARIOS, (x) => editEntry(x, 'scenario', 'C07', h, '0'.repeat(64))), 'hash', /C07: matrix_sha256 is 0{64}, but docs\/skyoauth-design\.md:\d+ hashes to/);
  });

  test('a subcase matrix_sha256', () => {
    const h = /matrix_sha256 = "([0-9a-f]+)"/.exec(entryBlock(repoText(SUBCASES), 'subcase', 'A33.90'))[1];
    const res = failing(SUBCASES, su('A33.90', `matrix_sha256 = "${h}"`, 'matrix_sha256 = "x"'));
    expectOnly(res, 'hash', new RegExp(`A33\\.90: matrix_sha256 is x, but the docs/skyoauth-tasks\\.md line of T30\\.6 hashes to ${h}; review`));
  });

  test('a subcase whose first owner is not a task', () => {
    const res = failing(SUBCASES, su('A33.90', 'owners = ["T30.6"]', 'owners = ["T99.9"]'));
    expectError(res, 'hash', /A33\.90: the first owner must be a task, whose tasks\.md line matrix_sha256 hashes$/);
    expectError(res, 'owners', /A33\.90: owner T99\.9 is not a task/);
  });

  test('a subcase without owners', () => {
    const res = failing(SUBCASES, su('A33.90', 'owners = ["T30.6"]', 'owners = []'));
    expectError(res, 'hash', /A33\.90: the first owner must be a task/);
    expectError(res, 'fields', /A33\.90: owners must be a non-empty list/);
  });
});

describe('rule owners', () => {
  test('an owner that is not a task', () => {
    const t = sc('A24', 'owners = ["T10.9",', 'owners = ["T99.9", "T10.9",')(repoText(SCENARIOS));
    const res = failing(SCENARIOS, () => t);
    expectError(res, 'owners', new RegExp(`scenarios\\.toml:${entryLine(t, 'scenario', 'A24')}: error \\[owners\\] A24: owner T99\\.9 is not a task in docs/skyoauth-tasks\\.md$`));
    assert.equal(res.errors.filter((e) => e.rule === 'owners').length, 1);
  });
});

describe('rule stages', () => {
  const stageCase = (name, edit, re, { only = true, rel = SCENARIOS, line } = {}) =>
    test(name, () => {
      const t = edit(repoText(rel));
      const res = failing(rel, () => t);
      if (only) expectOnly(res, 'stages', re);
      else expectError(res, 'stages', re);
      if (line) assert.ok(res.errors.some((e) => e.rule === 'stages' && e.line === line(t)), dump(res));
    });

  stageCase('unknown milestone', st('A24', 'M1a', 'milestone = "M1a"', 'milestone = "M9"'), /A24 M9: unknown milestone \(known: M0, M1a, M1b, M2, M3, M4, M5\)$/, {
    only: false,
    line: (t) => stageLine(t, 'scenario', 'A24', 'M9'),
  });
  stageCase(
    'milestones out of order',
    (t) => st('A24', 'M1a', 'milestone = "M1a"', 'milestone = "M2"')(st('A24', 'M2', 'milestone = "M2"', 'milestone = "M1a"')(t)),
    /A24 M1a: stage milestones must increase, so that the last stage is the full milestone$/,
    { only: false },
  );
  stageCase('the same milestone twice', st('A24', 'M2', 'milestone = "M2"', 'milestone = "M1a"'), /A24 M1a: stage milestones must increase/, { only: false });
  stageCase('"full row" in a multi-stage entry', st('A24', 'M1a', `scope = "${A24_SCOPE}"`, 'scope = "full row"'), /A24 M1a: scope "full row" is the scope of a single-stage entry, and only of one$/, {
    only: false,
    line: (t) => stageLine(t, 'scenario', 'A24', 'M1a'),
  });
  stageCase('a single-stage entry that is not "full row"', (t) => editStage(t, 'scenario', 'A01', 'M2', 'scope = "full row"', 'scope = "part"'), /A01 M2: scope "full row" is the scope of a single-stage entry/, { only: false });
  stageCase('empty scope', st('A24', 'M1a', `scope = "${A24_SCOPE}"`, 'scope = ""'), /A24 M1a: scope must be non-empty table text$/, { only: false });
  stageCase('scope with |', st('A24', 'M1a', `scope = "${A24_SCOPE}"`, 'scope = "consume | primitive"'), /A24 M1a: scope must be non-empty table text$/, { only: false });
  stageCase('unknown status', st('A24', 'M1a', 'status = "planned"', 'status = "done"'), /A24 M1a: status must be one of planned, implemented$/);
  test('legs not a list', () => {
    const res = failing(SCENARIOS, st('A24', 'M1a', 'legs = ["scenarios-pg/x86_64"]', 'legs = "scenarios-pg/x86_64"'));
    expectError(res, 'stages', /A24 M1a: legs must be a non-empty list of leg strings$/);
    // The string's characters are not checked as legs, and pg keeps its leg
    // through the M2 stage, so there is no legs error at all.
    assert.ok(!res.errors.some((e) => e.rule === 'legs'), dump(res));
    assert.equal(res.errors.length, 1, dump(res));
  });
  stageCase('empty legs', st('A24', 'M1a', 'legs = ["scenarios-pg/x86_64"]', 'legs = []'), /A24 M1a: legs must be a non-empty list of leg strings$/);
  stageCase('a leg twice', st('A24', 'M1a', 'legs = ["scenarios-pg/x86_64"]', 'legs = ["scenarios-pg/x86_64", "scenarios-pg/x86_64"]'), /A24 M1a: legs lists a leg twice$/);
  stageCase('tests not a list', st('A24', 'M1a', 'tests = []', 'tests = "a24_pos_x"'), /A24 M1a: tests must be a list of test IDs$/);
  stageCase('an empty test ID', st('A24', 'M1a', 'tests = []', 'tests = [""]'), /A24 M1a: tests must be a list of test IDs$/);
  stageCase('unknown stage field', st('A24', 'M1a', 'tests = []', 'tests = []\nowner = "x"'), /A24 M1a: unknown field owner$/);

  test('an implemented stage with its stamp and tests passes', () => {
    const res = check(fixture({ [SCENARIOS]: implementedA24 }));
    expectOk(res);
    // The stamp formula of layout §3.
    assert.equal(stageStamp('A24', 'M1a', 'consume primitive', A24_HASH), sha256(['A24', 'M1a', 'consume primitive', A24_HASH].join('\n')));
  });

  stageCase('an implemented stage without tests', (t) => implementedA24(t, { tests: 'tests = []' }), /A24 M1a: an implemented stage must list its tests$/);
  stageCase('an implemented stage without a stamp', (t) => implementedA24(t, { stamp: null }), /A24 M1a: implemented_sha256 is missing, but the stage's \(id, milestone, scope, matrix_sha256\) stamps to [0-9a-f]{64}; a changed scope/);
  stageCase('an implemented stage whose scope changed', (t) => st('A24', 'M1a', `scope = "${A24_SCOPE}"`, `scope = "${A24_SCOPE} v2"`)(implementedA24(t)), /A24 M1a: implemented_sha256 is [0-9a-f]{64}, but .* stamps to/, { only: false });
  stageCase('an implemented stage moved to another milestone', (t) => st('A24', 'M1a', 'milestone = "M1a"', 'milestone = "M1b"')(implementedA24(t)), /A24 M1b: implemented_sha256 is [0-9a-f]{64}, but/, { only: false });

  test('an implemented stage whose tasks §8 row changed', () => {
    const row = repoText(TASKS).split('\n').find((l) => l.startsWith('| A24 |'));
    const edited = row.replace(/ \|$/, ' x |');
    const res = check(fixture({ [SCENARIOS]: (t) => sc('A24', A24_HASH, sha256(edited))(implementedA24(t)), [TASKS]: (t) => replaceOnce(t, row, edited) }));
    expectOnly(res, 'stages', /A24 M1a: implemented_sha256 is [0-9a-f]{64}, but/);
  });

  stageCase('a stamp on a planned stage', st('A24', 'M1a', 'status = "planned"', 'status = "planned"\nimplemented_sha256 = "x"'), /A24 M1a: implemented_sha256 is only for an implemented stage$/);

  test('an implemented subcase stage', () => {
    const h = /matrix_sha256 = "([0-9a-f]+)"/.exec(entryBlock(repoText(SUBCASES), 'subcase', 'A33.90'))[1];
    const impl = (stamp) => su('A33.90', 'status = "planned"\ntests = []', `status = "implemented"\nimplemented_sha256 = "${stamp}"\ntests = ["vitest:a33"]`);
    expectOk(check(fixture({ [SUBCASES]: impl(stageStamp('A33.90', 'M3', 'full row', h)) })));
    expectOnly(failing(SUBCASES, impl(stageStamp('A33', 'M3', 'full row', h))), 'stages', /A33\.90 M3: implemented_sha256 is/);
  });
});

describe('rule legs', () => {
  test('a leg that is not in the catalogue', () => {
    const t = st('A24', 'M1a', 'legs = ["scenarios-pg/x86_64"]', 'legs = ["scenarios-pg/arm64"]')(repoText(SCENARIOS));
    const res = failing(SCENARIOS, () => t);
    expectOnly(res, 'legs', new RegExp(`scenarios\\.toml:${stageLine(t, 'scenario', 'A24', 'M1a')}: error \\[legs\\] A24 M1a: leg "scenarios-pg/arm64" is not in the layout §1\\.1 Leg strings column$`));
  });

  test('a leg of an env the entry does not list', () => {
    const res = failing(SCENARIOS, st('A24', 'M1a', 'legs = ["scenarios-pg/x86_64"]', 'legs = ["scenarios-pg/x86_64", "scenarios-envoy-k3s/x86_64"]'));
    expectOnly(res, 'legs', /A24 M1a: leg "scenarios-envoy-k3s\/x86_64" runs in job scenarios-envoy-k3s of env envoy-k3s, which is not one of envs$/);
  });

  test('a leg whose job does not exist yet at the stage milestone', () => {
    // clients-rust (env hermetic) exists from M2: not in A03's M1a stage, but in its M2 stage.
    const t = st('A03', 'M1a', `legs = [${A03_LEGS}]`, `legs = [${A03_LEGS}, "clients-rust/x86_64"]`)(repoText(SCENARIOS));
    expectOnly(failing(SCENARIOS, () => t), 'legs', new RegExp(`scenarios\\.toml:${stageLine(t, 'scenario', 'A03', 'M1a')}: error \\[legs\\] A03 M1a: leg "clients-rust/x86_64" runs in job clients-rust, which exists only from M2$`));
    expectOk(check(fixture({ [SCENARIOS]: st('A03', 'M2', `legs = [${A03_LEGS}]`, `legs = [${A03_LEGS}, "clients-rust/x86_64"]`) })));
    // A job that exists from M0 is fine in a stage of any milestone.
    expectOk(check(fixture({ [SCENARIOS]: st('A03', 'M1a', `legs = [${A03_LEGS}]`, `legs = [${A03_LEGS}, "typescript/node22"]`) })));
  });

  test('an M0 stage, the first milestone, is checked too', () => {
    const t = st('A03', 'M1a', 'milestone = "M1a"', 'milestone = "M0"')(repoText(SCENARIOS));
    const res = failing(SCENARIOS, () => t);
    const legs = res.errors.filter((e) => e.rule === 'legs').map(formatError);
    const at = stageLine(t, 'scenario', 'A03', 'M0');
    assert.deepEqual(legs, ['scenarios-hermetic/x86_64', 'scenarios-hermetic/aarch64', 'scenarios-pg/x86_64'].map((leg) => `tests/conformance/scenarios.toml:${at}: error [legs] A03 M0: leg "${leg}" runs in job ${leg.split('/')[0]}, which exists only from M1a`));
  });

  test('a leg of a stage with an unknown milestone is not checked against JOB_FROM', () => {
    const res = failing(SCENARIOS, st('A03', 'M1a', 'milestone = "M1a"', 'milestone = "M9"'));
    // The table rule fires too (the rendered row shows M9); no legs error does.
    assert.ok(!res.errors.some((e) => e.rule === 'legs'), dump(res));
    expectError(res, 'stages', /A03 M9: unknown milestone/);
  });

  test('an env without a leg', () => {
    const t = sc('A24', 'envs = ["pg"]', 'envs = ["pg", "envoy-k3s"]')(repoText(SCENARIOS));
    const res = failing(SCENARIOS, () => t);
    expectError(res, 'legs', new RegExp(`scenarios\\.toml:${entryLine(t, 'scenario', 'A24')}: error \\[legs\\] A24: env envoy-k3s has no leg in any stage$`));
    assert.equal(res.errors.filter((e) => e.rule === 'legs').length, 1);
  });

  test('the split live WIF legs', () => {
    const legs = (id) => parseToml(repoText(SCENARIOS)).scenario.find((e) => e.id === id).stage.flatMap((s) => s.legs);
    assert.ok(legs('A01').includes('live-wif-push'));
    assert.ok(legs('A02').includes('live-wif-negative'));
    assert.ok(legs('A36').includes('live-wif-push'));
    const res = failing(SCENARIOS, (t) => editStage(t, 'scenario', 'A01', 'M2', '"live-wif-push"', '"live-wif"'));
    expectError(res, 'legs', /A01 M2: leg "live-wif" is not in the layout §1\.1 Leg strings column/);
    expectError(res, 'legs', /A01: env live has no leg in any stage$/);
  });

  test('a malformed leg string in layout §1.1', () => {
    const res = failing(LAYOUT, (t) => replaceOnce(t, '`scenarios-envoy-k3s/x86_64`, `scenarios-envoy-k3s-nightly`, `migration', '`scenarios-envoy-k3s/x86_64`, `Bad Leg`, `scenarios-envoy-k3s-nightly`, `migration'));
    expectError(res, 'legs', /^error \[legs\] docs\/testing\/conformance-layout\.md:\d+: malformed leg string "Bad Leg"$/);
    assert.ok(res.errors.every((e) => e.rule === 'legs'), dump(res));
  });

  test('layout §1.1 missing', () => {
    const res = failing(LAYOUT, (t) => replaceOnce(t, '### 1.1', '### 1.x'));
    expectOnly(res, 'legs', /^error \[legs\] docs\/testing\/conformance-layout\.md: subsection "### 1\.1" not found$/);
  });
});

describe('rule gates', () => {
  const gate = (v) => (t) => replaceOnce(t, 'gates_passed = []', `gates_passed = ${v}`);
  const stagesAt = (t, m) => (t.match(new RegExp(`^\\[\\[scenario\\.stage\\]\\]\\nmilestone = "${m}"$`, 'gm')) ?? []).length;
  const m1aStages = (t) => stagesAt(t, 'M1a');

  test('an empty gates_passed (the normalised fixtures) and a gate without stages pass', () => {
    assert.equal(m1aStages(repoText(SCENARIOS)) > 1, true);
    assert.deepEqual(parseStrict(repoText(SCENARIOS)).gates_passed, []);
    expectOk(check(fixture({ [SCENARIOS]: gate('["M0"]') })));
  });

  test('a gate whose stages are all implemented passes', () => {
    expectOk(check(fixture({ [SCENARIOS]: (t) => implementAll(gate('["M1a"]')(t), 'scenario', 'M1a') })));
  });

  test('a gate with one planned stage', () => {
    const t = implementAll(gate('["M0", "M1a"]')(repoText(SCENARIOS)), 'scenario', 'M1a', 'A24');
    const res = failing(SCENARIOS, () => t);
    expectOnly(res, 'gates', new RegExp(`^tests/conformance/scenarios\\.toml:${stageLine(t, 'scenario', 'A24', 'M1a')}: error \\[gates\\] A24 M1a: gates_passed lists M1a, but this stage is planned, not implemented$`));
  });

  test('a gate with every stage planned reports each stage', () => {
    const res = failing(SCENARIOS, gate('["M1a"]'));
    assert.equal(res.errors.length, m1aStages(repoText(SCENARIOS)), dump(res));
    assert.ok(res.errors.every((e) => e.rule === 'gates' && /: gates_passed lists M1a, but this stage is planned, not implemented$/.test(e.msg)), dump(res));
    expectError(res, 'gates', /scenarios\.toml:\d+: error \[gates\] A64 M1a: /);
  });

  test('planned stages of conditional subcases do not block a gate (no release manifest yet)', () => {
    // The four conditional sub-IDs: three planned M3 stages, one planned M4 stage.
    const conditional = parseStrict(repoText(SUBCASES)).subcase.filter((s) => s.conditional_on !== undefined);
    const planned = (m) => conditional.filter((s) => s.stage.some((x) => x.milestone === m && x.status === 'planned')).map((s) => s.id);
    assert.deepEqual([planned('M3').length, planned('M4').length, conditional.length], [3, 1, 4]);
    for (const m of ['M3', 'M4']) {
      expectOk(check(fixture({ [SCENARIOS]: (t) => implementAll(gate(`["${m}"]`)(t), 'scenario', m) })));
    }
    // A scenario stage at that gate still counts.
    const res = check(fixture({ [SCENARIOS]: (t) => implementAll(gate('["M4"]')(t), 'scenario', 'M4', 'A27') }));
    expectOnly(res, 'gates', /scenarios\.toml:\d+: error \[gates\] A27 M4: gates_passed lists M4, but this stage is planned, not implemented$/);
  });

  test('a failing gate that is not the last one in gates_passed', () => {
    const res = failing(SCENARIOS, (t) => implementAll(gate('["M1b", "M1a"]')(t), 'scenario', 'M1a'));
    assert.equal(res.errors.length, stagesAt(repoText(SCENARIOS), 'M1b'), dump(res));
    assert.ok(res.errors.every((e) => e.rule === 'gates' && / M1b: gates_passed lists M1b, but this stage is planned, not implemented$/.test(e.msg)), dump(res));
  });

  test('an M2 gate reports each planned M2 stage and no other', () => {
    const res = failing(SCENARIOS, gate('["M2"]'));
    const n = stagesAt(repoText(SCENARIOS), 'M2');
    assert.ok(n > m1aStages(repoText(SCENARIOS)), `${n} M2 stages`);
    assert.equal(res.errors.length, n, dump(res));
    assert.ok(res.errors.every((e) => e.rule === 'gates' && /^A\d\d M2: gates_passed lists M2, but this stage is planned, not implemented$/.test(e.msg)), dump(res));
    expectError(res, 'gates', /scenarios\.toml:\d+: error \[gates\] A01 M2: /);
  });

  test('a scenario with a stray conditional_on key is still gated', () => {
    const t = sc('A24', 'kind = "scenario"\n', 'kind = "scenario"\nconditional_on = "forwardauth"\n')(implementAll(gate('["M1a"]')(repoText(SCENARIOS)), 'scenario', 'M1a', 'A24'));
    const res = failing(SCENARIOS, () => t);
    expectError(res, 'fields', /A24: unknown field conditional_on$/);
    expectError(res, 'gates', /A24 M1a: gates_passed lists M1a, but this stage is planned, not implemented$/);
    assert.equal(res.errors.length, 2, dump(res));
  });

  test('the fixtures do not depend on implemented stages or passed gates in the real registry', () => {
    // A first real stage PR (A02 M1a implemented, as the generator writes it)
    // and a gate-only PR (gates_passed = ["M0"]) are valid registries...
    const real = rawRepoText(SCENARIOS);
    // A02's M1a stage implemented with its stamp and a test; every other stage as committed.
    const a02 = replaceOnce(real, entryBlock(real, 'scenario', 'A02'), entryBlock(implementAll(normaliseRegistry(real), 'scenario', 'M1a'), 'scenario', 'A02'));
    const variants = { 'A02 M1a implemented': a02, 'gates_passed = ["M0"]': real.replace(/^gates_passed = \[.*\]$/m, 'gates_passed = ["M0"]') };
    for (const [name, text] of Object.entries(variants)) {
      const root = fixture({}, { [SCENARIOS]: text });
      assert.equal(generateRun(['--root', root], () => {}, () => {}), 0, name);
      const committed = read(root, SCENARIOS);
      expectOk(check(root));
      // ...and every fixture built from them is the one built from the real registry.
      assert.equal(normaliseRegistry(committed), repoText(SCENARIOS), name);
    }
    assert.equal(normaliseRegistry(rawRepoText(SUBCASES)), repoText(SUBCASES));
  });

  test('a subcase stage counts too', () => {
    const res = check(fixture({ [SCENARIOS]: (t) => implementAll(gate('["M1b"]')(t), 'scenario', 'M1b'), [SUBCASES]: withSub('A58.07') }));
    expectOnly(res, 'gates', new RegExp(`^tests/conformance/subcases\\.toml:\\d+: error \\[gates\\] A58\\.07 M1b: gates_passed lists M1b, but this stage is planned, not implemented$`));
  });
});

describe('rule table', () => {
  const layoutRow = (id) => repoText(LAYOUT).split('\n').find((l) => l.startsWith(`| ${id} |`));

  test('an edited row', () => {
    const row = layoutRow('A24');
    const res = failing(LAYOUT, (t) => replaceOnce(t, row, row.replace(' | S | ', ' | C | ')));
    expectOnly(res, 'table', new RegExp(`^docs/testing/conformance-layout\\.md:${specLine(repoText(LAYOUT), 'A24')}: error \\[table\\] the §2 table row A24 differs from the one rendered from the registry; run node scripts/ci/gen-conformance-registry\\.mjs\\. Expected: ${row.replace(/[|.*+?()[\]\\]/g, '\\$&')}$`));
  });

  test('an edited registry column', () => {
    const res = failing(SCENARIOS, sc('A24', `negative = "${A24_NEGATIVE}"`, 'negative = "missing jti, replay"'));
    expectOnly(res, 'table', /row A24 differs .*Expected: .*− missing jti, replay \|$/);
  });

  test('an edited header', () => {
    const res = failing(LAYOUT, (t) => replaceOnce(t, '| --- | --- | --- | --- | --- | --- | --- |', '| --- | --- | --- | --- | --- | --- | :-- |'));
    expectOnly(res, 'table', /:\d+: error \[table\] the §2 table header differs from the one rendered from the registry/);
  });

  test('a missing table header', () => {
    const res = failing(LAYOUT, (t) => replaceOnce(t, '| ID | Layer | Env | Harness | Stages | Owners | + / − required |', '| ID | Layer |'));
    expectOnly(res, 'table', /^error \[table\] docs\/testing\/conformance-layout\.md: layout §2 scenario table header not found/);
  });

  test('a row the registry does not render', () => {
    const row = layoutRow('A65');
    const t = replaceOnce(repoText(LAYOUT), row, `${row}\n${row.replace('| A65 |', '| A99 |')}`);
    const res = failing(LAYOUT, () => t);
    expectOnly(res, 'table', new RegExp(`conformance-layout\\.md:${specLine(t, 'A99')}: error \\[table\\] the §2 table has a row that the registry does not render$`));
  });

  test('a missing row', () => {
    const res = failing(LAYOUT, (t) => replaceOnce(t, `${layoutRow('A24')}\n`, ''));
    expectError(res, 'table', new RegExp(`conformance-layout\\.md:${specLine(repoText(LAYOUT), 'A24')}: error \\[table\\] the §2 table row A24 differs`));
  });

  test('stale counts', () => {
    const counts = /^Counts by first stage: .*$/m.exec(repoText(LAYOUT))[0];
    const res = failing(LAYOUT, (t) => replaceOnce(t, 'Counts by first stage: M1a 20', 'Counts by first stage: M1a 21'));
    const want = /^Counts by first stage: [^.]*\. Counts by final stage: [^.]*\. \d+ rows have more than one stage\./.exec(counts)[0];
    expectOnly(res, 'table', new RegExp(`conformance-layout\\.md:${lineOf(repoText(LAYOUT), 'Counts by first stage')}: error \\[table\\] the counts sentences differ from the registry; expected: ${want.replace(/[|.*+?()[\]\\]/g, '\\$&')}$`));
  });

  test('missing counts', () => {
    const res = failing(LAYOUT, (t) => replaceOnce(t, 'Counts by first stage: ', 'Counts by first stage (sic): '));
    expectOnly(res, 'table', /^docs\/testing\/conformance-layout\.md: error \[table\] the counts sentences after the §2 table are missing; expected: Counts by first stage: M1a 20 /);
  });

  test('moving a stage changes the expected counts', () => {
    const res = failing(SCENARIOS, st('A24', 'M2', 'milestone = "M2"', 'milestone = "M3"'));
    expectError(res, 'table', new RegExp(`row A24 differs .*Expected: .*M1a: ${reLiteral(A24_SCOPE)} · M3: exchange`));
    expectError(res, 'table', /counts sentences differ .*Counts by final stage: M1a 4 · M1b 3 · M2 20 · M3 14 /);
  });

  test('not compared when a subcase table_text is malformed', () => {
    const res = failing(SUBCASES, su('A33.90', /table_text = .*/.exec(entryBlock(repoText(SUBCASES), 'subcase', 'A33.90'))[0], 'table_text = "something else"'));
    expectError(res, 'subcases', /A33\.90: table_text must be a "Conditional sub-ID A33\.90 \(<feature>, Txx\.y\): \.\.\." sentence$/);
    assert.deepEqual(res.notes, ['table: not compared, because some scenario or subcase fields are invalid']);
    assert.ok(!res.errors.some((e) => e.rule === 'table'), dump(res));
  });

  // The comparison is skipped only for a table_text that is invalid (not table
  // text, or not a sentence that parseConditional() reads). A valid sentence
  // with a wrong number is still rendered into its row and compared, so the
  // table rule fails on it too, independently of the subcases rule.
  for (const [what, from, to, re] of [
    ['sub-ID', 'Conditional sub-ID A33.90 (', 'Conditional sub-ID A33.91 (', /A33\.90: table_text names A33\.91$/],
    ['task', '(back-channel logout, T30.6)', '(back-channel logout, T30.5)', /A33\.90: table_text names T30\.5, but the first owner is T30\.6$/],
  ]) {
    test(`a valid table_text with the wrong ${what} still fails the table rule: a failing check cannot pass silently`, () => {
      const res = failing(SUBCASES, su('A33.90', from, to));
      expectError(res, 'subcases', re);
      const row = repoText(LAYOUT).split('\n').find((l) => l.startsWith('| A33 |')).replace(from, to);
      expectError(res, 'table', new RegExp(`conformance-layout\\.md:${specLine(repoText(LAYOUT), 'A33')}: error \\[table\\] the §2 table row A33 differs from the one rendered from the registry; run node scripts/ci/gen-conformance-registry\\.mjs\\. Expected: ${row.replace(/[|.*+?()[\]\\]/g, '\\$&')}$`));
      assert.deepEqual(res.notes, []);
    });
  }
});

describe('rule subcases', () => {
  const tt = (id) => /table_text = .*/.exec(entryBlock(repoText(SUBCASES), 'subcase', id))[0];

  test('parent', () => {
    const t = su('A33.90', 'parent = "A33"', 'parent = "A34"')(repoText(SUBCASES));
    const res = failing(SUBCASES, () => t);
    expectError(res, 'subcases', new RegExp(`subcases\\.toml:${entryLine(t, 'subcase', 'A33.90')}: error \\[subcases\\] A33\\.90: parent must be the registered scenario A33$`));
  });

  test('a conditional sub-ID numbered outside .90–.99', () => {
    const res = failing(SUBCASES, (t) => t.replaceAll('A27.90', 'A27.05'));
    expectError(res, 'subcases', /A27\.05: a conditional sub-ID is numbered A27\.90–A27\.99$/);
    expectError(res, 'subcases', /^error \[subcases\] A27\.90 \(device-flow, T40\.6\) is named in docs\/testing\/conformance-layout\.md §2 row A27 but missing from tests\/conformance\/subcases\.toml$/);
  });

  test('.99 is a conditional number, .89 is not', () => {
    expectError(failing(SUBCASES, (t) => t.replaceAll('A27.90', 'A27.89')), 'subcases', /A27\.89: a conditional sub-ID is numbered/);
    const res = failing(SUBCASES, (t) => t.replaceAll('A27.90', 'A27.99'));
    assert.ok(!res.errors.some((e) => /is numbered/.test(e.msg)), dump(res));
  });

  test('unknown conditional_on', () => {
    const res = failing(SUBCASES, su('A27.90', 'conditional_on = "device-flow"', 'conditional_on = "magic"'));
    expectError(res, 'subcases', /A27\.90: conditional_on must be one of device-flow, back-channel-logout, forwardauth$/);
    expectError(res, 'subcases', /A27\.90: conditional_on is magic, but the layout doc names device-flow$/);
  });

  test('table_text naming another sub-ID, feature or task', () => {
    expectError(failing(SUBCASES, su('A27.90', 'Conditional sub-ID A27.90 (', 'Conditional sub-ID A27.91 (')), 'subcases', /A27\.90: table_text names A27\.91$/);
    expectError(failing(SUBCASES, su('A27.90', 'conditional_on = "device-flow"', 'conditional_on = "forwardauth"')), 'subcases', /A27\.90: table_text names feature device-flow, but conditional_on is forwardauth$/);
    expectError(failing(SUBCASES, su('A27.90', '(device flow, T40.6)', '(device flow, T40.5)')), 'subcases', /A27\.90: table_text names T40\.5, but the first owner is T40\.6$/);
  });

  test('a table_text without an ID matches its own entry', () => {
    assert.doesNotMatch(tt('A18.90'), /A18\.90/);
    expectOk(check(fixture()));
  });

  test('table_text with a |', () => {
    const res = failing(SUBCASES, su('A27.90', 'table_text = "Conditional sub-ID A27.90 (device flow, T40.6): user-code approval,', 'table_text = "Conditional sub-ID A27.90 (device flow, T40.6): user-code | approval,'));
    expectError(res, 'subcases', /A27\.90: table_text must be a "Conditional sub-ID/);
  });

  test('a conditional sub-ID that layout §2 does not name', () => {
    const t = repoText(SUBCASES);
    const b = entryBlock(t, 'subcase', 'A27.90');
    const extra = b.replaceAll('A27.90', 'A27.91');
    // The rendered table would name it, but the committed one does not.
    const res = failing(SUBCASES, () => replaceOnce(t, b, b + extra));
    expectError(res, 'subcases', /^error \[subcases\] tests\/conformance\/subcases\.toml: A27\.91 is a conditional sub-ID not named in docs\/testing\/conformance-layout\.md §2$/);
    expectError(res, 'table', /row A27 differs/);
  });

  test('a required sub-ID inside the annex range is accepted, boundaries included', () => {
    for (const id of ['A58.01', 'A58.02', 'A58.89']) {
      const res = check(fixture({ [SUBCASES]: withSub(id) }));
      expectOk(res);
      assert.match(res.summary, /, 5 subcases,/);
    }
  });

  // A required sub-ID has no table_text and none is rendered for it, so it must
  // not switch the table comparison off (conditional_on in the rendered check).
  test('a required sub-ID leaves the table compared: no note, and a stale table still fails', () => {
    const res = check(fixture({ [SUBCASES]: withSub('A58.05') }));
    expectOk(res);
    assert.deepEqual(res.notes, []);
    const stale = check(fixture({ [SUBCASES]: withSub('A58.05'), [LAYOUT]: (t) => replaceOnce(t, 'Counts by first stage: M1a 20', 'Counts by first stage: M1a 21') }));
    expectOnly(stale, 'table', /error \[table\] the counts sentences differ from the registry; expected: Counts by first stage: M1a 20 /);
    assert.deepEqual(stale.notes, []);
  });

  for (const id of ['A58.00', 'A58.91', 'A58.99']) {
    test(`a required sub-ID outside the annex range: ${id}`, () => {
      expectOnly(failing(SUBCASES, withSub(id)), 'subcases', new RegExp(`${id.replace('.', '\\.')}: required sub-ID is outside the annex range A58\\.01–A58\\.89 that the note of A58 declares$`));
    });
  }

  test('a required sub-ID under a parent without an annex range', () => {
    const res = failing(SUBCASES, (t) => insertSub(t, 'A33.02', requiredA58('A33.02').replace('parent = "A58"', 'parent = "A33"')));
    expectOnly(res, 'subcases', /A33\.02: required sub-ID, but the note of A33 declares no annex range$/);
  });

  test('table_text on a required sub-ID', () => {
    expectOnly(failing(SUBCASES, withSub('A58.02', 'table_text = "x"\n')), 'subcases', /A58\.02: table_text is only for a conditional sub-ID$/);
  });

  test('a scenario annex range must lie within .01–.89', () => {
    for (const [range, ok] of [
      ['A58.01–A58.89', true],
      ['A58.10–A58.20', true],
      ['A58.10–A58.10', true],
      ['A58.00–A58.89', false],
      ['A58.01–A58.90', false],
      ['A58.20–A58.10', false],
    ]) {
      const res = failing(SCENARIOS, sc('A58', 'A58.01–A58.89', range));
      const hit = res.errors.filter((e) => e.rule === 'subcases');
      if (ok) assert.deepEqual(hit, []);
      else assert.match(formatError(hit[0] ?? { rule: '-', msg: dump(res) }), new RegExp(`scenarios\\.toml:\\d+: error \\[subcases\\] A58: annex range ${range} must lie within A58\\.01–A58\\.89$`));
    }
  });

  test('two unnumbered named sub-IDs that both match', () => {
    const t = repoText(SUBCASES);
    const b = entryBlock(t, 'subcase', 'A18.90');
    const res = failing(SUBCASES, () => replaceOnce(t, b, b + b.replaceAll('A18.90', 'A18.91')));
    expectError(res, 'subcases', /sub-ID of A18 \(forwardauth, T32\.9\) is named in .* without an ID, but A18\.90 and A18\.91 all match it/);
  });
});

describe('rule fixtures', () => {
  const layoutJson = /```json\n([^]*?)\n```/.exec(repoText(LAYOUT))[1];
  const good = (over = {}) => JSON.stringify({ ...JSON.parse(layoutJson), ...over });
  const at = (...p) => [FIXTURES, ...p].join('/');

  test('no fixtures directory is fine (the repository)', () => {
    assert.match(check(REPO).summary, /, 0 fixtures,/);
  });

  test('the layout §1.3 example passes; _ directories are skipped', () => {
    const res = check(fixture({}, { [at('a61', 'query_reordered_mismatch.json')]: layoutJson, [at('_wire', 'errors.v1.json')]: '{not json', [at('_note.txt')]: 'x' }));
    expectOk(res);
    assert.match(res.summary, /, 1 fixtures,/);
  });

  test('a sub-ID case', () => {
    expectOk(check(fixture({ [SUBCASES]: withSub('A58.07') }, { [at('a58', 'x.json')]: good({ scenario: 'A58', subcase: 'A58.07' }) })));
    for (const subcase of ['A58.08', 'A27.90', 7]) {
      expectOnly(check(fixture({ [SUBCASES]: withSub('A58.07') }, { [at('a58', 'x.json')]: good({ scenario: 'A58', subcase }) })), 'fixtures', /a58\/x\.json: error \[fixtures\] subcase must be a registered sub-ID of A58$/);
    }
  });

  for (const [name, rel] of [
    ['a file in the fixtures root', at('a61.json')],
    ['an unregistered scenario', at('a99', 'x.json')],
    ['an upper-case directory', at('A61', 'x.json')],
    ['a file named after a scenario', at('a61')],
    ['a directory not named after a scenario', at('wire', 'x.json')],
  ]) {
    test(`fixtures layout: ${name}`, () => {
      const top = rel.split('/').slice(0, 4).join('/');
      expectOnly(check(fixture({}, { [rel]: good() })), 'fixtures', new RegExp(`^${top.replaceAll('.', '\\.')}: error \\[fixtures\\] every entry not starting with "_" must be a directory named after a registered scenario, such as a61$`));
    });
  }

  test('a non-JSON file in a scenario directory', () => {
    expectOnly(check(fixture({}, { [at('a61', 'x.yaml')]: 'x' })), 'fixtures', /a61\/x\.yaml: error \[fixtures\] a scenario fixture directory holds only \.json case files$/);
    expectOnly(check(fixture({}, { [at('a61', 'sub.json', 'x.json')]: good() })), 'fixtures', /a61\/sub\.json: error \[fixtures\] a scenario fixture directory holds only/);
  });

  test('invalid JSON and non-objects', () => {
    expectOnly(check(fixture({}, { [at('a61', 'x.json')]: '{' })), 'fixtures', /a61\/x\.json: error \[fixtures\] not valid JSON: /);
    for (const v of ['[]', 'null', '1']) expectOnly(check(fixture({}, { [at('a61', 'x.json')]: v })), 'fixtures', /a61\/x\.json: error \[fixtures\] a fixture is a JSON object$/);
  });

  const envelope = [
    [{ fixture_version: 0 }, /fixture_version must be a positive integer/],
    [{ fixture_version: '1' }, /fixture_version must be a positive integer/],
    [{ fixture_version: 1.5 }, /fixture_version must be a positive integer/],
    [{ kind: '' }, /kind must be a non-empty string/],
    [{ scenario: 'A62' }, /scenario must be A61, the directory's scenario/],
    [{ case: 'Bad-Case' }, /case must match \^\[a-z0-9_\]\+\$/],
    [{ case: 7 }, /case must match/],
    [{ polarity: 'positive' }, /polarity must be pos or neg/],
    [{ consumers: [] }, /consumers must be distinct values of service, rust-client, ts-client, backend-verifier/],
    [{ consumers: ['service', 'service'] }, /consumers must be distinct values/],
    [{ consumers: ['browser'] }, /consumers must be distinct values/],
    [{ input: null }, /input must be an object/],
    [{ expected: 'deny' }, /expected must be an object/],
  ];
  for (const [over, re] of envelope) {
    test(`envelope: ${JSON.stringify(over)}`, () => {
      expectOnly(check(fixture({}, { [at('a61', 'x.json')]: good(over) })), 'fixtures', re);
    });
  }

  test('each envelope field is required', () => {
    for (const k of ['fixture_version', 'kind', 'scenario', 'case', 'polarity', 'consumers', 'input', 'expected']) {
      const c = JSON.parse(layoutJson);
      delete c[k];
      const res = check(fixture({}, { [at('a61', 'x.json')]: JSON.stringify(c) }));
      assert.equal(res.errors.length, 1, `${k}: ${dump(res)}`);
    }
  });

  test('both polarities and a case unique per scenario', () => {
    expectOk(check(fixture({}, { [at('a61', 'a.json')]: good({ case: 'a', polarity: 'pos' }), [at('a61', 'b.json')]: good({ case: 'b' }), [at('a62', 'a.json')]: good({ scenario: 'A62', case: 'a' }) })));
    expectOnly(check(fixture({}, { [at('a61', 'a.json')]: good({ case: 'same' }), [at('a61', 'b.json')]: good({ case: 'same' }) })), 'fixtures', /a61\/b\.json: error \[fixtures\] case same is not unique within A61$/);
  });

  test('schema files fail closed; an empty schema directory does not', () => {
    expectOnly(check(fixture({}, { [`${SCHEMAS}/fixture.v1.json`]: '{}' })), 'fixtures', /^tests\/conformance\/schema: error \[fixtures\] JSON Schema validation of fixtures is not implemented yet/);
    const root = fixture();
    mkdirSync(join(root, SCHEMAS), { recursive: true });
    expectOk(check(root));
  });
});

// ---------------------------------------------------------------------------
// Waivers

// waivers.toml text with one [[waiver]]; `over` replaces raw TOML values,
// null drops a key.
function waiver(over = {}) {
  const w = {
    commit: `"${'0'.repeat(40)}"`,
    test: `"${A24_NEG}"`,
    leg: '"scenarios-pg/x86_64"',
    run_id: '12345678901',
    run_attempt: '1',
    reason: '"runner fault"',
    expires: '2026-12-31',
    ...over,
  };
  return `[[waiver]]\n${Object.entries(w)
    .filter(([, v]) => v !== null)
    .map(([k, v]) => `${k} = ${v}`)
    .join('\n')}\n`;
}

function git(root, ...args) {
  const r = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8', env: GIT_ENV });
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

// Writes the commit-graph file of `root` for `commits` and rewrites it to
// give `child` the first parent `parent`, with the checksum at its end made
// right again: a file the repository itself can hold. git reads a commit's
// parents from it in place of the commit object, and --no-replace-objects
// and GIT_GRAFT_FILE do not turn it off; asserted here with a git run as
// gitIn ran it before core.commitGraph=false.
function forgeCommitGraph(root, commits, child, parent) {
  const w = spawnSync('git', ['-C', root, 'commit-graph', 'write', '--stdin-commits'], { input: `${commits.join('\n')}\n`, encoding: 'utf8', env: GIT_ENV });
  assert.equal(w.status, 0, w.stderr);
  const path = join(root, '.git', 'objects', 'info', 'commit-graph');
  const b = readFileSync(path);
  assert.deepEqual([b.toString('latin1', 0, 4), b[4], b[5]], ['CGPH', 1, 1], 'a version 1 SHA-1 commit-graph');
  const chunks = new Map();
  for (let i = 0; i < b[6]; i++) chunks.set(b.toString('latin1', 8 + 12 * i, 12 + 12 * i), Number(b.readBigUInt64BE(12 + 12 * i)));
  const count = b.readUInt32BE(chunks.get('OIDF') + 255 * 4);
  const oids = Array.from({ length: count }, (_, i) => b.toString('hex', chunks.get('OIDL') + 20 * i, chunks.get('OIDL') + 20 * i + 20));
  assert.ok(oids.includes(child) && oids.includes(parent), 'both commits are in the graph');
  // A commit's entry in CDAT: its tree, then the indexes of its first two parents.
  b.writeUInt32BE(oids.indexOf(parent), chunks.get('CDAT') + 36 * oids.indexOf(child) + 20);
  createHash('sha1').update(b.subarray(0, -20)).digest().copy(b, b.length - 20);
  rmSync(path);
  writeFileSync(path, b);
  const r = spawnSync('git', ['--no-replace-objects', '-C', root, 'rev-list', '--parents', '-n', '1', child], { encoding: 'utf8', env: { ...GIT_ENV, GIT_GRAFT_FILE: NO_GRAFTS } });
  assert.equal(r.stdout.trim(), `${child} ${parent}`, 'git --no-replace-objects without grafts reads the forged parent');
}

// A git root with the registry (A24 M1a implemented) committed on main; with
// `originMain`, refs/remotes/origin/main points at that commit.
function gitRoot({ originMain = true } = {}) {
  const root = fixture({ [SCENARIOS]: implementedA24 });
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '-A');
  git(root, '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'registry');
  if (originMain) git(root, 'update-ref', 'refs/remotes/origin/main', 'HEAD');
  return { root, head: git(root, 'rev-parse', 'HEAD') };
}
const withWaiver = (root, text) => {
  writeFileSync(join(root, WAIVERS), text);
  return root;
};

describe('rule waivers', () => {
  test('a waiver for a commit on main passes, with and without --require-history', () => {
    const { root, head } = gitRoot();
    withWaiver(root, waiver({ commit: `"${head}"` }));
    for (const requireHistory of [false, true]) {
      const res = check(root, { requireHistory });
      expectOk(res);
      assert.deepEqual(res.notes, []);
      assert.match(res.summary, /, 1 waivers$/);
    }
  });

  test('the layout §3 example waiver is valid apart from its commit', () => {
    const block = /```toml\n((?: {2}.*\n)*?) {2}```/.exec(repoText(LAYOUT).slice(repoText(LAYOUT).indexOf('[[waiver]]') - 20))[1].replace(/^ {2}/gm, '');
    const { root, head } = gitRoot();
    const t = block
      .replace(/commit = "[0-9a-f]+"/, `commit = "${head}"`)
      .replace(/test = ".*"/, `test = "${A24_NEG}"`);
    expectOk(check(withWaiver(root, t), { requireHistory: true }));
  });

  test('a commit that is not on main', () => {
    const { root, head } = gitRoot();
    const side = git(root, 'commit-tree', 'HEAD^{tree}', '-p', head, '-m', 'side');
    const res = check(withWaiver(root, waiver({ commit: `"${side}"` })));
    expectOnly(res, 'waivers', new RegExp(`^tests/conformance/waivers\\.toml:1: error \\[waivers\\] commit ${side} is not on main \\(not an ancestor of origin/main\\)$`));
  });

  // A replace ref (refs/replace/<oid>) makes git read another object in place
  // of the one named, so it can rewrite the history git walks. gitIn runs
  // git with --no-replace-objects.
  test('a replace ref that puts a side commit into the history of origin/main does not put it on main', () => {
    const { root, head } = gitRoot();
    const side = git(root, 'commit-tree', 'HEAD^{tree}', '-m', 'side');
    // origin/main's commit replaced by one with the same tree on top of side.
    git(root, 'replace', head, git(root, 'commit-tree', 'HEAD^{tree}', '-p', side, '-m', 'registry'));
    assert.equal(spawnSync('git', ['-C', root, 'merge-base', '--is-ancestor', side, 'refs/remotes/origin/main'], { env: GIT_ENV }).status, 0, 'git itself sees side on main');
    withWaiver(root, waiver({ commit: `"${side}"` }));
    for (const requireHistory of [false, true]) {
      expectOnly(check(root, { requireHistory }), 'waivers', new RegExp(`^tests/conformance/waivers\\.toml:1: error \\[waivers\\] commit ${side} is not on main \\(not an ancestor of origin/main\\)$`));
    }
    const r = spawnSync(process.execPath, [SCRIPT, '--require-history', '--root', root], { encoding: 'utf8', env: GIT_ENV });
    assert.equal(r.status, 1, r.stdout);
  });

  // A graft (a line `<commit> <parent>...` in .git/info/grafts) gives a
  // commit other parents wherever git reads it, and --no-replace-objects
  // does not turn it off; gitIn points GIT_GRAFT_FILE at a path that does
  // not exist, so git reads no grafts.
  test('a graft that puts a side commit into the history of origin/main does not put it on main', () => {
    const { root, head } = gitRoot();
    const side = git(root, 'commit-tree', 'HEAD^{tree}', '-m', 'side');
    // origin/main's commit grafted on top of side.
    writeFileSync(join(root, '.git', 'info', 'grafts'), `${head} ${side}\n`);
    writeFileSync(join(root, '.git', 'other-grafts'), `${head} ${side}\n`);
    assert.equal(spawnSync('git', ['-C', root, 'merge-base', '--is-ancestor', side, 'refs/remotes/origin/main'], { env: GIT_ENV }).status, 0, 'git itself sees side on main');
    assert.equal(spawnSync('git', ['--no-replace-objects', '-C', root, 'merge-base', '--is-ancestor', side, 'refs/remotes/origin/main'], { env: GIT_ENV }).status, 0, 'so does git --no-replace-objects');
    withWaiver(root, waiver({ commit: `"${side}"` }));
    for (const requireHistory of [false, true]) {
      expectOnly(check(root, { requireHistory }), 'waivers', new RegExp(`^tests/conformance/waivers\\.toml:1: error \\[waivers\\] commit ${side} is not on main \\(not an ancestor of origin/main\\)$`));
    }
    // Nor does an inherited GIT_GRAFT_FILE that names a grafts file.
    for (const env of [{}, { GIT_GRAFT_FILE: join(root, '.git', 'other-grafts') }]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--require-history', '--root', root], { encoding: 'utf8', env: { ...GIT_ENV, ...env } });
      assert.equal(r.status, 1, `${Object.keys(env)}: ${r.stdout}`);
      assert.match(r.stderr, new RegExp(`commit ${side} is not on main`), Object.keys(env).join(', '));
    }
  });

  // A commit-graph file (.git/objects/info/commit-graph, in the repository
  // itself) gives a commit the parents it lists wherever git walks history,
  // and neither --no-replace-objects nor GIT_GRAFT_FILE turns it off; gitIn
  // runs git with core.commitGraph=false, so git reads the commit objects.
  test('a commit-graph that puts a side commit into the history of origin/main does not put it on main', () => {
    const { root, head } = gitRoot();
    // Committed before head, so that the generation numbers in the graph do
    // not stop git from walking from head to it.
    const s = spawnSync('git', ['-C', root, 'commit-tree', 'HEAD^{tree}', '-m', 'side'], { encoding: 'utf8', env: { ...GIT_ENV, GIT_COMMITTER_DATE: '@1000000000 +0000' } });
    assert.equal(s.status, 0, s.stderr);
    const side = s.stdout.trim();
    // origin/main one commit on, and its parent given side as its parent:
    // git reads the commit it is given from the object itself, and the
    // commits it walks to from the graph.
    git(root, '-c', 'commit.gpgsign=false', 'commit', '-q', '--allow-empty', '-m', 'second');
    git(root, 'update-ref', 'refs/remotes/origin/main', 'HEAD');
    forgeCommitGraph(root, [git(root, 'rev-parse', 'HEAD'), side], head, side);
    assert.equal(spawnSync('git', ['--no-replace-objects', '-C', root, 'merge-base', '--is-ancestor', side, 'refs/remotes/origin/main'], { env: { ...GIT_ENV, GIT_GRAFT_FILE: NO_GRAFTS } }).status, 0, 'git without grafts or replace objects sees side on main');
    withWaiver(root, waiver({ commit: `"${side}"` }));
    for (const requireHistory of [false, true]) {
      expectOnly(check(root, { requireHistory }), 'waivers', new RegExp(`^tests/conformance/waivers\\.toml:1: error \\[waivers\\] commit ${side} is not on main \\(not an ancestor of origin/main\\)$`));
    }
    // Nor does an inherited configuration that turns the commit-graph on, or
    // GIT_TEST_COMMIT_GRAPH, which turns it on whatever the configuration says.
    for (const env of [{}, { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.commitGraph', GIT_CONFIG_VALUE_0: 'true' }, { GIT_CONFIG_PARAMETERS: "'core.commitgraph'='true'" }, { GIT_TEST_COMMIT_GRAPH: '1' }]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--require-history', '--root', root], { encoding: 'utf8', env: { ...GIT_ENV, ...env } });
      assert.equal(r.status, 1, `${Object.keys(env)}: ${r.stdout}`);
      assert.match(r.stderr, new RegExp(`commit ${side} is not on main`), Object.keys(env).join(', '));
    }
  });

  test('a commit that is not in the repository', () => {
    const { root } = gitRoot();
    const res = check(withWaiver(root, waiver({ commit: `"${'f'.repeat(40)}"` })));
    expectOnly(res, 'waivers', /commit f{40} is not in this repository's history$/);
  });

  test('the line of the n-th waiver', () => {
    const { root, head } = gitRoot();
    const res = check(withWaiver(root, `${waiver({ commit: `"${head}"` })}\n${waiver({ commit: `"${head}"`, reason: '""' })}`));
    expectOnly(res, 'waivers', /waivers\.toml:10: error \[waivers\] reason must be a non-empty string$/);
  });

  for (const [name, setup, reason] of [
    ['not a git checkout', () => fixture({ [SCENARIOS]: implementedA24 }), 'the root is not a git checkout'],
    ['a subdirectory of a git checkout', () => {
      const { root } = gitRoot();
      const sub = join(root, 'nested');
      for (const rel of FILES) {
        mkdirSync(dirname(join(sub, rel)), { recursive: true });
        writeFileSync(join(sub, rel), read(root, rel));
      }
      return sub;
    }, 'the root is not a git checkout'],
    ['no origin/main', () => gitRoot({ originMain: false }).root, 'there is no refs/remotes/origin/main'],
    ['a shallow clone', () => {
      const { root } = gitRoot();
      git(root, '-c', 'commit.gpgsign=false', 'commit', '-q', '--allow-empty', '-m', 'second');
      const clone = mkdtempSync(join(tmpdir(), 'check-registry-clone-'));
      roots.push(clone);
      const r = spawnSync('git', ['clone', '-q', '--depth', '1', '--no-local', `file://${root}`, clone], { encoding: 'utf8', env: GIT_ENV });
      assert.equal(r.status, 0, r.stderr);
      return clone;
    }, 'the checkout is shallow'],
  ]) {
    test(`history unavailable: ${name}`, () => {
      const root = setup();
      assert.equal(history(root).reason, reason);
      withWaiver(root, waiver({ commit: `"${'a'.repeat(40)}"` }));
      const soft = check(root);
      expectOk(soft);
      assert.deepEqual(soft.notes, [`waivers: commit reachability not checked: ${reason}`]);
      const strict = check(root, { requireHistory: true });
      assert.deepEqual(strict.errors.map(formatError), [HISTORY_ERROR(reason)]);
      assert.deepEqual(strict.notes, []);
      // The probe does not wait for a waiver: a lost fetch-depth: 0 fails at once.
      rmSync(join(root, WAIVERS));
      assert.deepEqual(check(root, { requireHistory: true }).errors.map(formatError), [HISTORY_ERROR(reason)]);
      expectOk(check(root));
    });
  }

  // A git hook or `git rebase --exec` exports GIT_DIR and its kin; git -C
  // obeys them, so a plain directory would borrow another repository's
  // history (and its origin/main) for the waiver rule.
  test('an inherited GIT_DIR does not make a plain directory a checkout', () => {
    assert.deepEqual(GIT_LOCATION, ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_NAMESPACE', 'GIT_PREFIX', 'GIT_CEILING_DIRECTORIES', 'GIT_SHALLOW_FILE', 'GIT_GRAFT_FILE', 'GIT_REPLACE_REF_BASE', 'GIT_NO_REPLACE_OBJECTS']);
    assert.deepEqual(DOCS_GIT_LOCATION, GIT_LOCATION, 'docs-check.mjs keeps its own copy of the list');
    // GIT_GRAFT_FILE is dropped and then forced to a path that does not exist.
    assert.equal(NO_GRAFTS, '/nonexistent/skyoauth-no-grafts');
    assert.equal(DOCS_NO_GRAFTS, NO_GRAFTS, 'docs-check.mjs keeps its own copy of the path');
    assert.equal(existsSync(NO_GRAFTS), false, `${NO_GRAFTS} does not exist`);
    const other = gitRoot();
    const plainRoot = withWaiver(fixture({ [SCENARIOS]: implementedA24 }), waiver({ commit: `"${other.head}"` }));
    const gitDir = join(other.root, '.git');
    for (const env of [{ GIT_DIR: gitDir }, { GIT_DIR: gitDir, GIT_WORK_TREE: plainRoot }, { GIT_DIR: gitDir, GIT_COMMON_DIR: gitDir, GIT_INDEX_FILE: join(gitDir, 'index'), GIT_OBJECT_DIRECTORY: join(gitDir, 'objects') }]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--require-history', '--root', plainRoot], { encoding: 'utf8', env: { ...GIT_ENV, ...env } });
      assert.equal(r.status, 1, `${Object.keys(env)}: ${r.stdout}`);
      assert.equal(r.stderr, `${HISTORY_ERROR('the root is not a git checkout')}\ncheck-conformance-registry: 1 error(s)\n`);
    }
  });

  // GIT_SHALLOW_FILE names the file git reads the shallow commits from in
  // place of .git/shallow: a missing one makes a shallow clone look complete,
  // and the history checks would run on its truncated history.
  test('an inherited GIT_SHALLOW_FILE does not hide a shallow clone from --require-history', () => {
    const { root } = gitRoot();
    git(root, '-c', 'commit.gpgsign=false', 'commit', '-q', '--allow-empty', '-m', 'second');
    const clone = mkdtempSync(join(tmpdir(), 'check-registry-clone-'));
    roots.push(clone);
    const c = spawnSync('git', ['clone', '-q', '--depth', '1', '--no-local', `file://${root}`, clone], { encoding: 'utf8', env: GIT_ENV });
    assert.equal(c.status, 0, c.stderr);
    for (const env of [{}, { GIT_SHALLOW_FILE: '/nonexistent' }, { GIT_SHALLOW_FILE: join(clone, 'no-such-shallow') }]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--require-history', '--root', clone], { encoding: 'utf8', env: { ...GIT_ENV, ...env } });
      assert.equal(r.status, 1, `${Object.keys(env)}: ${r.stdout}`);
      assert.equal(r.stderr, `${HISTORY_ERROR('the checkout is shallow')}\ncheck-conformance-registry: 1 error(s)\n`);
    }
  });

  // The git fixtures here with an absolute GIT_DIR exported (as in a git
  // hook): they pass and leave that repository alone.
  test('the git fixtures are immune to an inherited GIT_DIR', () => {
    assertGitImmune(fileURLToPath(import.meta.url), ['^a waiver for a commit on main passes', '^a commit that is not on main$', '^history unavailable: a shallow clone$', '^an inherited GIT_DIR does not make', '^a gate PR: one commit on the merge-base', '^cli: exit 0 with the merge-base', '^an inherited GIT_DIR and its kin do not change the --gate-pr', '^a replace ref that puts a side commit', '^a replace ref that gives the gate commit', '^a graft that puts a side commit', '^a graft that gives the gate commit']);
  });

  test('--require-history passes with the history and no waivers', () => {
    const { root } = gitRoot();
    const res = check(root, { requireHistory: true });
    expectOk(res);
    assert.deepEqual(res.notes, []);
  });

  test('history() of the repository answers yes for origin/main itself when available', () => {
    const h = history(REPO);
    if (h.reason) return assert.ok(typeof h.reason === 'string');
    assert.equal(h.onMain(git(REPO, 'rev-parse', 'refs/remotes/origin/main')), 'yes');
  });

  const fieldCases = [
    ['missing commit', { commit: null }, /missing required field commit$/],
    ['missing test', { test: null }, /missing required field test$/],
    ['missing leg', { leg: null }, /missing required field leg$/],
    ['missing run_id', { run_id: null }, /missing required field run_id$/],
    ['missing run_attempt', { run_attempt: null }, /missing required field run_attempt$/],
    ['missing reason', { reason: null }, /missing required field reason$/],
    ['missing expires', { expires: null }, /missing required field expires$/],
    ['unknown field', { approver: '"lead"' }, /unknown field approver$/],
    ['short commit', { commit: '"0123456"' }, /commit must be a full 40-character lowercase hex SHA$/],
    ['upper-case commit', { commit: `"${'A'.repeat(40)}"` }, /commit must be a full 40-character lowercase hex SHA$/],
    ['commit with a suffix', { commit: `"${'a'.repeat(41)}"` }, /commit must be a full 40-character lowercase hex SHA$/],
    ['commit not a string', { commit: '1' }, /commit must be a full 40-character lowercase hex SHA$/],
    ['unregistered test', { test: '"nextest:other"' }, /test "nextest:other" is not registered in any stage's tests$/],
    ['test not a string', { test: '1' }, /test 1 is not registered in any stage's tests$/],
    ['leg of another stage', { leg: '"scenarios-envoy-k3s/x86_64"' }, /leg "scenarios-envoy-k3s\/x86_64" is not a leg of a stage that lists nextest:skyoauth-scenarios\/pg\/security::a24::a24_neg_y$/],
    ['run_id zero', { run_id: '0' }, /run_id must be a positive integer$/],
    ['run_attempt a string', { run_attempt: '"1"' }, /run_attempt must be a positive integer$/],
    ['empty reason', { reason: '""' }, /reason must be a non-empty string$/],
    ['expires a string', { expires: '"2026-12-31"' }, /expires must be a TOML local date such as 2026-12-31$/],
  ];
  for (const [name, over, re] of fieldCases) {
    test(`field: ${name}`, () => {
      const { root, head } = gitRoot();
      const res = check(withWaiver(root, waiver({ commit: `"${head}"`, ...over })));
      expectOnly(res, 'waivers', re);
    });
  }

  test('a test listed by a planned stage is registered too', () => {
    const { root, head } = gitRoot();
    writeFileSync(join(root, SCENARIOS), st('A24', 'M2', 'tests = []', 'tests = ["nextest:a24_m2"]')(read(root, SCENARIOS)));
    expectOk(check(withWaiver(root, waiver({ commit: `"${head}"`, test: '"nextest:a24_m2"' }))));
  });

  test('the leg may come from any stage that lists the test', () => {
    const { root, head } = gitRoot();
    const t = read(root, SCENARIOS);
    const a01 = (x) => editStage(x, 'scenario', 'A01', 'M2', 'tests = []', `tests = ["${A24_NEG}"]`);
    writeFileSync(join(root, SCENARIOS), a01(t));
    expectOk(check(withWaiver(root, waiver({ commit: `"${head}"`, leg: '"live-wif-push"' }))));
  });
});

// ---------------------------------------------------------------------------
// Test IDs in stages (static part, rule stages): no duplicates, and nothing
// that could break an output line.

describe('rule stages: test IDs', () => {
  const A24_POS = 'nextest:skyoauth-scenarios/pg/security::a24::a24_pos_x';
  // A24's M1a stage implemented with `tests` given as TOML text.
  const withTests = (toml) => (t) => implementedA24(t, { tests: `tests = [${toml}]` });

  test('a test listed twice in one stage', () => {
    expectOnly(failing(SCENARIOS, withTests(`"${A24_POS}", "${A24_NEG}", "${A24_POS}"`)), 'stages', /error \[stages\] A24 M1a: tests lists a test twice: "nextest:skyoauth-scenarios\/pg\/security::a24::a24_pos_x"$/);
  });

  test('a test listed twice in a planned stage, too', () => {
    expectOnly(failing(SCENARIOS, st('A24', 'M2', 'tests = []', `tests = ["${A24_NEG}", "${A24_NEG}"]`)), 'stages', /A24 M2: tests lists a test twice/);
  });

  test('a test ID with a line break in a planned stage, too', () => {
    expectOnly(failing(SCENARIOS, st('A24', 'M2', 'tests = []', `tests = ["${A24_NEG}\\n::error::x"]`)), 'stages', /A24 M2: test ID "nextest:skyoauth-scenarios\/pg\/security::a24::a24_neg_\w+\\n::error::x" holds a control character/);
  });

  test('the same test in two stages is not a duplicate', () => {
    expectOk(check(fixture({ [SCENARIOS]: (t) => st('A24', 'M2', 'tests = []', `tests = ["${A24_NEG}"]`)(implementedA24(t)) })));
  });

  // [label, TOML string body, escaped form in the message]
  const BAD = [
    ['a line feed with a workflow command', 'nextest:skyoauth-scenarios/pg/a24_pos_x\\n::error::x', '"nextest:skyoauth-scenarios/pg/a24_pos_x\\n::error::x"'],
    ['a carriage return', 'nextest:skyoauth-scenarios/pg/a24_pos_x\\r::error::x', '"nextest:skyoauth-scenarios/pg/a24_pos_x\\r::error::x"'],
    ['a tab', 'nextest:skyoauth-scenarios/pg/a24_pos_x\\tz', '"nextest:skyoauth-scenarios/pg/a24_pos_x\\tz"'],
    ['NEL (U+0085)', 'nextest:skyoauth-scenarios/pg/a24_pos_x\\u0085::error::x', '"nextest:skyoauth-scenarios/pg/a24_pos_x\\u0085::error::x"'],
    ['U+2028', 'nextest:skyoauth-scenarios/pg/a24_pos_x\\u2028::error::x', '"nextest:skyoauth-scenarios/pg/a24_pos_x\\u2028::error::x"'],
    ['a no-break space', 'nextest:skyoauth-scenarios/pg/a24_pos_x\\u00a0z', '"nextest:skyoauth-scenarios/pg/a24_pos_x\u00a0z"'],
    ['a space in a nextest ID', 'nextest:skyoauth-scenarios/pg/a24_pos_x z', '"nextest:skyoauth-scenarios/pg/a24_pos_x z"'],
    ['a leading space', ' vitest:a.test.ts/A24 pos: x', '" vitest:a.test.ts/A24 pos: x"'],
    ['a trailing space', 'vitest:a.test.ts/A24 pos: x ', '"vitest:a.test.ts/A24 pos: x "'],
    ['two spaces in a row', 'vitest:a.test.ts/A24 pos:  x', '"vitest:a.test.ts/A24 pos:  x"'],
  ];
  for (const [what, body, shown] of BAD) {
    test(`a test ID with ${what}`, () => {
      const res = failing(SCENARIOS, withTests(`"${A24_POS}", "${A24_NEG}", "${body}"`));
      expectOnly(res, 'stages', /holds a control character, a line break or whitespace other than single inner spaces/);
      assert.ok(formatError(res.errors[0]).includes(`A24 M1a: test ID ${shown} holds`), formatError(res.errors[0]));
      assert.equal(formatError(res.errors[0]).split(/[\n\r\u0085\u2028\u2029]/).length, 1, 'one line');
    });
  }

  test('vitest and Playwright titles keep their single inner spaces', () => {
    expectOk(check(fixture({ [SCENARIOS]: withTests(`"${A24_POS}", "${A24_NEG}", "vitest:test/a.test.ts/A24 pos: same origin", "playwright:test/browser/a.spec.ts/x › A24 neg: foreign origin"`) })));
  });

  test('the newline injection does not reach the output as a line of its own', () => {
    const root = fixture({ [SCENARIOS]: withTests(`"${A24_POS}", "${A24_NEG}", "nextest:skyoauth-scenarios/pg/a24_neg_z\\n::error::injected"`) });
    const r = spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' });
    assert.equal(r.status, 1, r.stderr);
    const lines = `${r.stdout}${r.stderr}`.split('\n');
    assert.ok(!lines.some((l) => l.startsWith('::')), `${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /test ID "nextest:skyoauth-scenarios\/pg\/a24_neg_z\\n::error::injected" holds/);
  });

  test('formatError escapes any control character or line separator that reaches a message', () => {
    assert.equal(formatError({ file: 'f', line: 1, rule: 'r', msg: 'a\n::error::x\r\u0085\u2028\u2029\u0007' }), 'f:1: error [r] a\\u000a::error::x\\u000d\\u0085\\u2028\\u2029\\u0007');
    assert.equal(q('a\n"b"\u0085'), '"a\\n\\"b\\"\\u0085"');
  });
});

// ---------------------------------------------------------------------------
// The import cycle with report-conformance.mjs (TEST_JOBS stays there): each
// module, loaded first in a fresh process, loads, and so does the other.

describe('the import cycle with report-conformance.mjs', () => {
  const REPORT = join(dirname(SCRIPT), 'report-conformance.mjs');
  for (const [first, second] of [
    [SCRIPT, REPORT],
    [REPORT, SCRIPT],
  ]) {
    test(`${first === SCRIPT ? 'check-conformance-registry.mjs' : 'report-conformance.mjs'} loaded first`, () => {
      const src = [
        `import * as a from ${JSON.stringify(pathToFileURL(first).href)};`,
        `import * as b from ${JSON.stringify(pathToFileURL(second).href)};`,
        `const [c, r] = ${first === SCRIPT ? '[a, b]' : '[b, a]'};`,
        'const out = {',
        '  check: ["checkRegistry", "checkGatePr", "run", "formatError", "parseNextestList", "parseLibtestList"].map((k) => [k, typeof c[k]]),',
        '  usage: typeof c.USAGE,',
        '  report: ["testInfo", "testId", "jobOf", "runnerOf", "judge", "run"].map((k) => [k, typeof r[k]]),',
        '  jobs: Array.isArray(r.TEST_JOBS) && r.TEST_JOBS.length,',
        // The bindings the check reads from the reporter work across the cycle.
        '  info: c.parseNextestList(JSON.stringify({ "rust-suites": {} })).size,',
        '  pg: r.testInfo("nextest:skyoauth-scenarios/pg/security::a29::a29_pos_x").jobs,',
        '};',
        'console.log(JSON.stringify(out));',
      ].join('\n');
      const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], { encoding: 'utf8', cwd: tmpdir() });
      assert.equal(r.status, 0, r.stderr);
      assert.equal(r.stderr, '');
      const out = JSON.parse(r.stdout);
      for (const [k, t] of [...out.check, ...out.report]) assert.equal(t, 'function', k);
      assert.equal(out.usage, 'string');
      assert.ok(out.jobs > 0);
      assert.equal(out.info, 0);
      assert.deepEqual(out.pg, ['scenarios-pg']);
    });
  }

  for (const script of ['check-conformance-registry.mjs', 'report-conformance.mjs']) {
    test(`${script} as the entry point`, () => {
      const r = spawnSync(process.execPath, [join(dirname(SCRIPT), script), '--no-such-option'], { encoding: 'utf8', cwd: tmpdir() });
      assert.equal(r.status, 2, r.stderr);
      assert.match(r.stderr, /^usage: /);
      assert.doesNotMatch(r.stderr, /internal error|ReferenceError|before initialization/);
    });
  }
});

// ---------------------------------------------------------------------------
// Resolution part (layout §3): --nextest-list and --libtest-list. The golden
// lists in scripts/ci/fixtures are real `cargo nextest list -p
// skyoauth-scenarios --profile ci --message-format json` and `cargo test -p
// skyoauth-scenarios --test pg -- --list` output of the A29 M1a tests, with
// the build paths replaced and the build metadata trimmed, made with
// cargo-nextest 0.9.151 (the version ci.yml pins) and cargo 1.100.0;
// regenerate them when the cargo-nextest pin is bumped
// (tests/conformance/README.md, "The resolution part"). The registry side
// implements A29 M1a on the normalised fixtures with exactly the tests of the
// golden list, so the cases do not depend on how far the real registry has
// got.

describe('resolution part', () => {
  const GOLDEN = join(dirname(SCRIPT), 'fixtures', 'nextest-list-scenarios.json');
  const GOLDEN_LIBTEST = join(dirname(SCRIPT), 'fixtures', 'libtest-list-scenarios-pg.txt');
  const golden = () => JSON.parse(readFileSync(GOLDEN, 'utf8'));
  const PG = 'skyoauth-scenarios::pg';
  const ID = (name, bin = 'skyoauth-scenarios/pg') => `nextest:${bin}/${name}`;
  const NAMES = Object.keys(golden()['rust-suites'][PG].testcases);
  const A29_IDS = NAMES.map((n) => ID(n));
  const POS = A29_IDS.filter((t) => /::a29_pos_/.test(t));
  const NEG = A29_IDS.filter((t) => /::a29_neg_/.test(t));
  const LIST = 'list.json';

  // Implements stage `m` of scenario `id` with its stamp and `tests`, reading
  // the scope and matrix_sha256 from the fixture text.
  const implement = (id, m, tests) => (t) => {
    const block = entryBlock(t, 'scenario', id);
    const matrix = /^matrix_sha256 = "([0-9a-f]+)"$/m.exec(block)[1];
    const at = block.indexOf(`[[scenario.stage]]\nmilestone = "${m}"`);
    const scope = JSON.parse(/^scope = (".*")$/m.exec(block.slice(at))[1]);
    return editStage(t, 'scenario', id, m, 'status = "planned"\ntests = []', `status = "implemented"\nimplemented_sha256 = "${stageStamp(id, m, scope, matrix)}"\ntests = ${JSON.stringify(tests)}`);
  };
  const a29 = (tests = A29_IDS) => implement('A29', 'M1a', tests);
  // Applies the scenarios.toml edits in order.
  const edits = (...fs) => (t) => fs.reduce((x, f) => f(x), t);
  // A nextest list: the golden one changed by `change` (a function of the
  // parsed JSON), as text.
  const list = (change = () => {}) => {
    const d = golden();
    change(d);
    return JSON.stringify(d);
  };
  const suite = (bin, names, extra = {}) => ({
    'package-name': bin.split('::')[0],
    'binary-id': bin,
    status: 'listed',
    testcases: Object.fromEntries(names.map((n) => [n, { kind: 'test', ignored: false, 'filter-match': { status: 'matches' } }])),
    ...extra,
  });
  const resolve = (scenarios, ...texts) => check(fixture({ [SCENARIOS]: scenarios }), { lists: texts.map((text, i) => ({ kind: 'nextest', file: i ? `list${i}.json` : LIST, text })) });
  // Every error has one of `rules`; each pattern matches some error.
  const expectErrors = (res, rules, ...res2) => {
    assert.ok(res.errors.length > 0, 'no errors');
    for (const e of res.errors) assert.ok(rules.includes(e.rule), `unexpected rule [${e.rule}]:\n${dump(res)}`);
    for (const [rule, re] of res2) expectError(res, rule, re);
  };

  test('the golden list is the real list of the A29 M1a tests: 25 tests, 5 pos and 20 neg, none ignored', () => {
    assert.equal(A29_IDS.length, 25);
    assert.equal(POS.length, 5);
    assert.equal(NEG.length, 20);
    assert.ok(Object.values(golden()['rust-suites'][PG].testcases).every((c) => c.ignored === false && c['filter-match'].status === 'matches'));
    assert.deepEqual(Object.keys(golden()['rust-suites']), ['skyoauth-scenarios', PG]);
  });

  test('every test present: no errors, and the summary counts the resolution', () => {
    const res = resolve(a29(), list());
    expectOk(res);
    assert.deepEqual(res.notes, []);
    assert.equal(res.summary, '65 scenarios, 10 contracts, 4 subcases, 0 fixtures, 0 waivers; resolution: 25 tests of 1 implemented stages against 25 listed tests');
  });

  test('without a list the resolution part does not run: an unlisted test passes the static part', () => {
    const res = check(fixture({ [SCENARIOS]: a29([...A29_IDS, ID('security::a29::a29_neg_not_written_yet')]) }));
    expectOk(res);
    assert.doesNotMatch(res.summary, /resolution/);
  });

  test('a registered test that is not in the list', () => {
    const name = 'security::a29::a29_neg_grant_audience_of_other_tenant';
    const root = fixture({ [SCENARIOS]: a29() });
    const res = check(root, { lists: [{ kind: 'nextest', file: LIST, text: list((d) => delete d['rust-suites'][PG].testcases[name]) }] });
    expectOnly(res, 'resolve', new RegExp(`^tests/conformance/scenarios\\.toml:${stageLine(read(root, SCENARIOS), 'scenario', 'A29', 'M1a')}: error \\[resolve\\] A29 M1a: "nextest:skyoauth-scenarios/pg/${name}": it is not in the test list of "skyoauth-scenarios::pg" \\(list\\.json\\)$`));
  });

  test('a renamed test: the registered ID does not resolve and the listed one is an orphan', () => {
    const old = ID('security::a29::a29_neg_binding_on_other_tenants_source');
    const res = resolve(a29(A29_IDS.map((t) => (t === old ? `${old}_renamed` : t))), list());
    expectErrors(res, ['resolve', 'orphans'], ['resolve', /a29_neg_binding_on_other_tenants_source_renamed": it is not in the test list/], ['orphans', /^list\.json: error \[orphans\] "nextest:skyoauth-scenarios\/pg\/security::a29::a29_neg_binding_on_other_tenants_source" is a listed scenario-named test/]);
    assert.equal(res.errors.length, 2, dump(res));
  });

  test('an #[ignore]d test, as nextest lists it', () => {
    const name = 'security::a29::a29_neg_keyset_version_on_other_tenants_keyset';
    const res = resolve(a29(), list((d) => (d['rust-suites'][PG].testcases[name] = { kind: 'test', ignored: true, 'filter-match': { status: 'mismatch', reason: 'ignored' } })));
    expectOnly(res, 'resolve', new RegExp(`${name}": it is #\\[ignore\\]d \\(list\\.json\\), so its job never runs it$`));
  });

  test('an #[ignore]d test listed with --run-ignored all still fails', () => {
    const name = POS[0].split('/').pop();
    const res = resolve(a29(), list((d) => (d['rust-suites'][PG].testcases[name].ignored = true)));
    expectOnly(res, 'resolve', /a29_pos_\w+": it is #\[ignore\]d/);
  });

  test('a test that a filter (such as a profile default-filter) leaves out', () => {
    const name = NEG[0].split('/').pop();
    const res = resolve(a29(), list((d) => (d['rust-suites'][PG].testcases[name]['filter-match'] = { status: 'mismatch', reason: 'default-filter' })));
    expectOnly(res, 'resolve', /it is filtered out of the list of "skyoauth-scenarios::pg" \("default-filter"\), so its job does not run it$/);
  });

  test('a binary that nextest skipped', () => {
    const res = resolve(a29(), list((d) => (d['rust-suites'][PG].status = 'skipped')));
    assert.equal(res.errors.length, 25, dump(res));
    expectError(res, 'resolve', /its binary "skyoauth-scenarios::pg" was not listed \(status skipped\)$/);
  });

  // nextest 0.9.151 writes this status for a binary that a profile's
  // default-filter leaves out (a real `cargo nextest list` run with
  // default-filter = "not binary(pg)" gave exactly this suite: no testcases).
  test('a binary that a default-filter skips (status skipped-default-filter) is a skipped binary, not a malformed list', () => {
    const res = resolve(
      a29(),
      list((d) => {
        d['rust-suites'][PG].status = 'skipped-default-filter';
        d['rust-suites'][PG].testcases = {};
      }),
    );
    assert.equal(res.errors.length, 25, dump(res));
    for (const e of res.errors) assert.match(formatError(e), /error \[resolve\] A29 M1a: "[^"]+": its binary "skyoauth-scenarios::pg" was not listed \(status skipped-default-filter\)$/);
  });

  test('a skipped binary that no stage references is fine', () => {
    expectOk(resolve(a29(), list((d) => (d['rust-suites']['skyoauth-scenarios::hermetic'] = suite('skyoauth-scenarios::hermetic', [], { status: 'skipped-default-filter' })))));
  });

  test('no neg test for the stage\'s job', () => {
    const res = resolve(a29(POS), list((d) => NEG.forEach((t) => delete d['rust-suites'][PG].testcases[t.split('/').pop()])));
    expectOnly(res, 'pos-neg', /error \[pos-neg\] A29 M1a: job scenarios-pg produces no neg test of this stage$/);
  });

  test('no pos test for the stage\'s job', () => {
    const res = resolve(a29(NEG), list((d) => POS.forEach((t) => delete d['rust-suites'][PG].testcases[t.split('/').pop()])));
    expectOnly(res, 'pos-neg', /A29 M1a: job scenarios-pg produces no pos test of this stage$/);
  });

  test('dropping the neg tests from the stage leaves them orphans and the job without a neg test', () => {
    const res = resolve(a29(POS), list());
    expectErrors(res, ['pos-neg', 'orphans'], ['pos-neg', /job scenarios-pg produces no neg test/]);
    assert.equal(res.errors.filter((e) => e.rule === 'orphans').length, 20, dump(res));
  });

  test('every job among the legs needs a pos and a neg test of its own (A12 M2: scenarios-pg and scenarios-envoy-k3s)', () => {
    const k3s = ['scenario::a12::a12_pos_bearer_reconnect', 'scenario::a12::a12_neg_expired_bearer'];
    const pg = ['scenario::a12::a12_pos_fresh_token', 'scenario::a12::a12_neg_past_exp'];
    const withLists = (d) => {
      d['rust-suites']['skyoauth-scenarios::envoy_k3s'] = suite('skyoauth-scenarios::envoy_k3s', k3s);
      Object.assign(d['rust-suites'][PG].testcases, suite(PG, pg).testcases);
    };
    const both = [...pg.map((n) => ID(n)), ...k3s.map((n) => ID(n, 'skyoauth-scenarios/envoy_k3s'))];
    expectOk(resolve(edits(a29(), implement('A12', 'M2', both)), list(withLists)));
    // The envoy_k3s neg test is dropped from the stage and the list: the pg
    // neg test does not stand in for it.
    const res = resolve(
      edits(a29(), implement('A12', 'M2', both.filter((t) => !t.endsWith('a12_neg_expired_bearer')))),
      list((d) => {
        withLists(d);
        delete d['rust-suites']['skyoauth-scenarios::envoy_k3s'].testcases[k3s[1]];
      }),
    );
    expectOnly(res, 'pos-neg', /A12 M2: job scenarios-envoy-k3s produces no neg test of this stage$/);
  });

  test('an orphan: a listed scenario-named test that no stage lists', () => {
    const res = resolve(a29(), list((d) => Object.assign(d['rust-suites'][PG].testcases, suite(PG, ['security::a29::a29_neg_extra_case']).testcases)));
    expectOnly(res, 'orphans', /^list\.json: error \[orphans\] "nextest:skyoauth-scenarios\/pg\/security::a29::a29_neg_extra_case" is a listed scenario-named test \(a\\d\\d_\) that no stage lists in its tests$/);
  });

  test('orphans: the last path segment decides, in any binary; a planned stage\'s test is registered', () => {
    const names = ['m::a61_neg_query_reordered_mismatch', 'helper_not_a_scenario', 'm::xa29_pos_prefixed', 'a29_pos::inner_not_last', 'm::a1_pos_one_digit'];
    // A top-level test of the pg binary, which the planned A24 M2 stage lists
    // (and which resolves: planned stages with tests are resolved too).
    const planned = st('A24', 'M2', 'tests = []', `tests = ["${ID('a24_pos_top_level')}"]`);
    const res = resolve(
      edits(a29(), planned),
      list((d) => {
        d['rust-suites']['skyoauth-scenarios'] = suite('skyoauth-scenarios', names);
        Object.assign(d['rust-suites'][PG].testcases, suite(PG, ['a24_pos_top_level']).testcases);
      }),
    );
    expectOnly(res, 'orphans', /^list\.json: error \[orphans\] "nextest:skyoauth-scenarios\/m::a61_neg_query_reordered_mismatch" is a listed/);
  });

  test('a test whose package is not in the list', () => {
    const bad = A29_IDS[0].replace('skyoauth-scenarios/', 'skyoauth-scenarioz/');
    const res = resolve(a29([bad, ...A29_IDS.slice(1)]), list((d) => delete d['rust-suites'][PG].testcases[NAMES[0]]));
    expectErrors(res, ['resolve', 'same-job'], ['resolve', /"nextest:skyoauth-scenarioz\/pg\/\S+": its package "skyoauth-scenarioz" is not in the test list \(which lists "skyoauth-scenarios"\); list it in the job that produces the test$/], ['same-job', /skyoauth-scenarioz\/pg\/\S+" is produced by no job \(TEST_JOBS\), not by the job of a leg of this stage \(scenarios-pg\)$/]);
    assert.equal(res.errors.length, 2, dump(res));
  });

  test('a test whose target is not in the list, and the lib form of a target test', () => {
    const name = NAMES[0];
    const res = resolve(a29([ID(name, 'skyoauth-scenarios/pgx'), ...A29_IDS.slice(1)]), list((d) => delete d['rust-suites'][PG].testcases[name]));
    expectErrors(res, ['resolve', 'same-job'], ['resolve', /: its target "pgx" of "skyoauth-scenarios" is not in the test list \(listed targets of "skyoauth-scenarios": \(lib\), "pg"\)$/], ['same-job', /produced by no job/]);
    const lib = resolve(a29([ID(name, 'skyoauth-scenarios'), ...A29_IDS.slice(1)]), list((d) => delete d['rust-suites'][PG].testcases[name]));
    expectErrors(lib, ['resolve', 'same-job'], ['resolve', /: it is not in the test list of "skyoauth-scenarios" \(list\.json\)$/], ['same-job', /produced by no job/]);
  });

  test('a test produced by a job that is not among the stage\'s legs (same-job)', () => {
    const name = 'security::a29::a29_pos_hermetic_only';
    const res = resolve(a29([...A29_IDS, ID(name, 'skyoauth-scenarios/hermetic')]), list((d) => (d['rust-suites']['skyoauth-scenarios::hermetic'] = suite('skyoauth-scenarios::hermetic', [name]))));
    expectOnly(res, 'same-job', /A29 M1a: "nextest:skyoauth-scenarios\/hermetic\/security::a29::a29_pos_hermetic_only" is produced by job scenarios-hermetic \(TEST_JOBS\), not by the job of a leg of this stage \(scenarios-pg\)$/);
  });

  test('a test of another entry in the stage', () => {
    const other = ID('security::a24::a24_pos_x');
    const res = resolve(a29([...A29_IDS, other]), list((d) => Object.assign(d['rust-suites'][PG].testcases, suite(PG, ['security::a24::a24_pos_x']).testcases)));
    expectOnly(res, 'pos-neg', /A29 M1a: "nextest:skyoauth-scenarios\/pg\/security::a24::a24_pos_x" is not a pos\/neg scenario test of A29$/);
  });

  test('a test ID that is not one', () => {
    const res = resolve(a29([...A29_IDS, 'cargo:pg/a29_pos_x']), list());
    expectOnly(res, 'resolve', /A29 M1a: "cargo:pg\/a29_pos_x" is not a test ID such as nextest:<package>\/<target>\/<path>$/);
  });

  test('vitest and Playwright IDs are not checked yet: an implemented stage that uses them fails closed', () => {
    const tests = ['vitest:test/csrf.test.ts/A40 pos: same origin', 'vitest:test/csrf.test.ts/A40 neg: foreign origin', 'playwright:test/browser/csrf.spec.ts/A40 pos: same origin', 'playwright:test/browser/csrf.spec.ts/A40 neg: foreign origin'];
    const res = resolve(edits(a29(), implement('A40', 'M3', tests)), list());
    expectErrors(res, ['resolve'], ['resolve', /A40 M3: job typescript reports vitest tests, whose test IDs are provisional \(layout §6 "Still open", item 5\): the tests-exist check cannot resolve them yet$/], ['resolve', /A40 M3: job typescript-browser reports playwright tests/], ['resolve', /A40 M3: "vitest:test\/csrf\.test\.ts\/A40 neg: foreign origin": vitest test IDs are provisional/], ['resolve', /A40 M3: "playwright:\S+ pos: same origin": playwright test IDs are provisional/]);
    assert.equal(res.errors.length, 6, dump(res));
    // The ID-level rules still hold for them: same job, pos and neg per job.
    assert.ok(!res.errors.some((e) => e.rule === 'same-job' || e.rule === 'pos-neg'), dump(res));
  });

  test('a leg of a job without a decided runner fails closed (bundle-check)', () => {
    const tests = ['vitest:test/bundle.test.ts/A39 pos: core', 'vitest:test/bundle.test.ts/A39 neg: node builtin', 'playwright:test/browser/b.spec.ts/A39 pos: core', 'playwright:test/browser/b.spec.ts/A39 neg: node builtin'];
    const res = resolve(edits(a29(), implement('A39', 'M3', tests)), list());
    expectError(res, 'resolve', /A39 M3: job bundle-check has no decided runner \(layout §6 "Still open", item 5\), so the tests of its legs cannot be resolved$/);
    expectError(res, 'pos-neg', /A39 M3: job bundle-check produces no pos test of this stage$/);
  });

  test('implemented subcase stages are resolved too (a required A58 sub-ID)', () => {
    const names = ['security::a58::a58_01_pos_approved', 'security::a58::a58_01_neg_stale'];
    const sub = (tests) => (t) =>
      insertSub(t, 'A58.01', requiredA58('A58.01').replace('status = "planned"\ntests = []', `status = "implemented"\nimplemented_sha256 = "${stageStamp('A58.01', 'M1b', 'full row', sha256(T32_3))}"\ntests = ${JSON.stringify(tests)}`));
    const lists = [{ kind: 'nextest', file: LIST, text: list((d) => Object.assign(d['rust-suites'][PG].testcases, suite(PG, names).testcases)) }];
    const ok = check(fixture({ [SCENARIOS]: a29(), [SUBCASES]: sub(names.map((n) => ID(n))) }), { lists });
    expectOk(ok);
    assert.match(ok.summary, /resolution: 27 tests of 2 implemented stages against 27 listed tests$/);
    const root = fixture({ [SCENARIOS]: a29(), [SUBCASES]: sub([ID(names[0])]) });
    const res = check(root, { lists });
    expectErrors(res, ['pos-neg', 'orphans'], ['pos-neg', new RegExp(`^tests/conformance/subcases\\.toml:${stageLine(read(root, SUBCASES), 'subcase', 'A58.01', 'M1b')}: error \\[pos-neg\\] A58\\.01 M1b: job scenarios-pg produces no neg test of this stage$`)], ['orphans', /a58_01_neg_stale" is a listed/]);
  });

  // A planned stage that lists tests (partial tests) is resolved too: resolve,
  // same-job and the own-entry half of pos-neg, but not a pos and a neg per
  // job or the runners of its legs. The stage stays planned; its errors name
  // it "planned stage, partial test".
  describe('planned stages with partial tests', () => {
    const PARTIAL = 'security::a24::a24_pos_partial';
    const partial = (tests, m = 'M2', id = 'A24') => st(id, m, 'tests = []', `tests = ${JSON.stringify(tests)}`);
    const withPartial = (d) => Object.assign(d['rust-suites'][PG].testcases, suite(PG, [PARTIAL]).testcases);
    const at = (root) => `^tests/conformance/scenarios\\.toml:${stageLine(read(root, SCENARIOS), 'scenario', 'A24', 'M2')}: error `;

    test('a partial test that resolves passes, and the summary counts it apart from the implemented stages', () => {
      const res = resolve(edits(a29(), partial([ID(PARTIAL)])), list(withPartial));
      expectOk(res);
      assert.equal(res.summary, '65 scenarios, 10 contracts, 4 subcases, 0 fixtures, 0 waivers; resolution: 25 tests of 1 implemented stages and 1 partial tests of 1 planned stages against 26 listed tests');
    });

    test('a planned stage with tests = [] is not resolved, whatever its legs (A40 M3: typescript, typescript-browser)', () => {
      const res = resolve(a29(), list());
      expectOk(res);
      assert.match(res.summary, /resolution: 25 tests of 1 implemented stages against 25 listed tests$/);
    });

    test('only the listed tests are checked: no pos and neg per job, and no runner check of legs without tests (A60 M3: scenarios-pg, typescript-browser)', () => {
      const name = 'security::a60::a60_pos_partial';
      expectOk(resolve(edits(a29(), partial([ID(name)], 'M3', 'A60')), list((d) => Object.assign(d['rust-suites'][PG].testcases, suite(PG, [name]).testcases))));
    });

    // Each must be a test of the stage's own entry: no other listed test (of
    // another entry, of an implemented stage, or not scenario-named at all)
    // can pad a planned stage's list and so also escape the orphans rule.
    for (const [what, name, also] of [
      ['a test of another entry (an a23_ test in A22 M1a)', 'security::a23::a23_pos_shared', false],
      ['a test of an implemented stage (A29 M1a)', 'security::a29::a29_pos_partial_elsewhere', true],
      ['a test that is not scenario-named', 'security::a22::helper_round_trip', false],
    ]) {
      test(`a partial test that is not one of its own entry fails: ${what}`, () => {
        const stages = also ? edits(a29([...A29_IDS, ID(name)]), partial([ID(name)], 'M1a', 'A22')) : edits(a29(), partial([ID(name)], 'M1a', 'A22'));
        const res = resolve(stages, list((d) => Object.assign(d['rust-suites'][PG].testcases, suite(PG, [name]).testcases)));
        expectOnly(res, 'pos-neg', new RegExp(`error \\[pos-neg\\] A22 M1a \\(planned stage, partial test\\): "nextest:skyoauth-scenarios/pg/${reLiteral(name)}" is not a pos/neg scenario test of A22$`));
      });
    }

    test('a planned subcase stage is resolved too (the conditional sub-ID A58.90)', () => {
      const names = ['security::a58::a58_90_pos_partial', 'security::a58::a58_90_neg_not_written'];
      const root = fixture({ [SCENARIOS]: a29(), [SUBCASES]: su('A58.90', 'tests = []', `tests = ${JSON.stringify(names.map((n) => ID(n)))}`) });
      const lists = (have) => [{ kind: 'nextest', file: LIST, text: list((d) => Object.assign(d['rust-suites'][PG].testcases, suite(PG, have).testcases)) }];
      const ok = check(root, { lists: lists(names) });
      expectOk(ok);
      assert.match(ok.summary, / and 2 partial tests of 1 planned stages against 27 listed tests$/);
      const res = check(root, { lists: lists(names.slice(0, 1)) });
      expectOnly(res, 'resolve', new RegExp(`^tests/conformance/subcases\\.toml:${stageLine(read(root, SUBCASES), 'subcase', 'A58.90', 'M3')}: error \\[resolve\\] A58\\.90 M3 \\(planned stage, partial test\\): "nextest:skyoauth-scenarios/pg/security::a58::a58_90_neg_not_written": it is not in the test list of "skyoauth-scenarios::pg" \\(list\\.json\\)$`));
    });

    test('a partial test of the lib form, which no job produces, fails (same-job)', () => {
      const res = resolve(edits(a29(), partial([ID('a24_pos_lib', 'skyoauth-scenarios')])), list((d) => (d['rust-suites']['skyoauth-scenarios'] = suite('skyoauth-scenarios', ['a24_pos_lib']))));
      expectOnly(res, 'same-job', /A24 M2 \(planned stage, partial test\): "nextest:skyoauth-scenarios\/a24_pos_lib" is produced by no job \(TEST_JOBS\), not by the job of a leg of this stage \(scenarios-pg\)$/);
    });

    test('a partial test that is not in the list fails', () => {
      const root = fixture({ [SCENARIOS]: edits(a29(), partial([ID(PARTIAL)])) });
      const res = check(root, { lists: [{ kind: 'nextest', file: LIST, text: list() }] });
      expectOnly(res, 'resolve', new RegExp(`${at(root)}\\[resolve\\] A24 M2 \\(planned stage, partial test\\): "nextest:skyoauth-scenarios/pg/${PARTIAL}": it is not in the test list of "skyoauth-scenarios::pg" \\(list\\.json\\)$`));
    });

    test('an #[ignore]d or filtered-out partial test fails', () => {
      const ignored = resolve(edits(a29(), partial([ID(PARTIAL)])), list((d) => (d['rust-suites'][PG].testcases[PARTIAL] = { kind: 'test', ignored: true, 'filter-match': { status: 'mismatch', reason: 'ignored' } })));
      expectOnly(ignored, 'resolve', /A24 M2 \(planned stage, partial test\): "[^"]+a24_pos_partial": it is #\[ignore\]d \(list\.json\), so its job never runs it$/);
      const filtered = resolve(edits(a29(), partial([ID(PARTIAL)])), list((d) => (d['rust-suites'][PG].testcases[PARTIAL] = { kind: 'test', ignored: false, 'filter-match': { status: 'mismatch', reason: 'default-filter' } })));
      expectOnly(filtered, 'resolve', /A24 M2 \(planned stage, partial test\): "[^"]+a24_pos_partial": it is filtered out of the list of "skyoauth-scenarios::pg" \("default-filter"\)/);
    });

    test('a partial test in a binary the list does not list, or one that nextest skipped, fails', () => {
      // Only the partial stage refers to the pg binary here (A29 stays planned).
      const noPg = resolve(
        partial([ID(PARTIAL)]),
        list((d) => {
          delete d['rust-suites'][PG];
          d['rust-suites']['skyoauth-scenarios::hermetic'] = suite('skyoauth-scenarios::hermetic', ['helper_not_a_scenario']);
        }),
      );
      expectOnly(noPg, 'resolve', /A24 M2 \(planned stage, partial test\): "[^"]+a24_pos_partial": its target "pg" of "skyoauth-scenarios" is not in the test list \(listed targets of "skyoauth-scenarios": \(lib\), "hermetic"\)$/);
      const skipped = resolve(
        partial([ID(PARTIAL)]),
        list((d) => {
          d['rust-suites'][PG].status = 'skipped-default-filter';
          d['rust-suites'][PG].testcases = {};
        }),
      );
      expectOnly(skipped, 'resolve', /A24 M2 \(planned stage, partial test\): "[^"]+a24_pos_partial": its binary "skyoauth-scenarios::pg" was not listed \(status skipped-default-filter\)$/);
    });

    test('a partial test produced by a job that is not among the stage\'s legs fails (same-job)', () => {
      const name = 'security::a24::a24_pos_hermetic';
      const res = resolve(edits(a29(), partial([ID(name, 'skyoauth-scenarios/hermetic')])), list((d) => (d['rust-suites']['skyoauth-scenarios::hermetic'] = suite('skyoauth-scenarios::hermetic', [name]))));
      expectOnly(res, 'same-job', /A24 M2 \(planned stage, partial test\): "nextest:skyoauth-scenarios\/hermetic\/security::a24::a24_pos_hermetic" is produced by job scenarios-hermetic \(TEST_JOBS\), not by the job of a leg of this stage \(scenarios-pg\)$/);
    });

    test('a vitest ID or a malformed ID in a planned stage fails closed', () => {
      const res = resolve(edits(a29(), partial([ID(PARTIAL), 'vitest:x.test.ts/A24 neg: y', 'cargo:pg/a24_pos_x'])), list(withPartial));
      expectErrors(res, ['resolve', 'same-job'], ['resolve', /A24 M2 \(planned stage, partial test\): "vitest:x\.test\.ts\/A24 neg: y": vitest test IDs are provisional/], ['resolve', /A24 M2 \(planned stage, partial test\): "cargo:pg\/a24_pos_x" is not a test ID such as/], ['same-job', /"vitest:x\.test\.ts\/A24 neg: y" is produced by job typescript/]);
      assert.equal(res.errors.length, 3, dump(res));
    });
  });

  const MALFORMED = [
    ['not JSON', '{"rust-suites": ', /nextest list: not valid JSON: /],
    ['an array', '[]', /no "rust-suites" object$/],
    ['no rust-suites', '{"test-count": 0}', /no "rust-suites" object$/],
    ['a suite that is not an object', list((d) => (d['rust-suites'][PG] = 1)), /rust-suites "skyoauth-scenarios::pg" is not an object$/],
    ['a binary-id that is not its key', list((d) => (d['rust-suites'][PG]['binary-id'] = 'skyoauth-scenarios::other')), /binary-id is "skyoauth-scenarios::other", not its key$/],
    ['a package-name that is not the binary\'s', list((d) => (d['rust-suites'][PG]['package-name'] = 'skyoauth')), /package-name "skyoauth" does not name the package of the binary$/],
    ['an unknown status', list((d) => (d['rust-suites'][PG].status = 'built')), /status must be one of "listed", "skipped", "skipped-default-filter", not "built"$/],
    ['no testcases', list((d) => delete d['rust-suites'][PG].testcases), /testcases is not an object$/],
    ['a testcase without ignored', list((d) => delete d['rust-suites'][PG].testcases[NAMES[0]].ignored), /needs a boolean "ignored" and a "filter-match"/],
    ['a testcase with a string ignored', list((d) => (d['rust-suites'][PG].testcases[NAMES[0]].ignored = 'false')), /needs a boolean "ignored"/],
    ['a testcase without filter-match', list((d) => delete d['rust-suites'][PG].testcases[NAMES[0]]['filter-match']), /needs a boolean "ignored" and a "filter-match"/],
    ['an unknown filter-match status', list((d) => (d['rust-suites'][PG].testcases[NAMES[0]]['filter-match'].status = 'yes')), /with status "matches" or "mismatch"$/],
    ['a mismatch without a reason', list((d) => (d['rust-suites'][PG].testcases[NAMES[0]]['filter-match'] = { status: 'mismatch' })), /a "filter-match" with status "mismatch" needs a non-empty string "reason"$/],
    ['a mismatch with an empty reason', list((d) => (d['rust-suites'][PG].testcases[NAMES[0]]['filter-match'] = { status: 'mismatch', reason: '' })), /needs a non-empty string "reason"$/],
    ['a mismatch with a number reason', list((d) => (d['rust-suites'][PG].testcases[NAMES[0]]['filter-match'] = { status: 'mismatch', reason: 1 })), /needs a non-empty string "reason"$/],
    // String() of this object throws a TypeError: it must be a list error.
    ['a mismatch with an object reason', list((d) => (d['rust-suites'][PG].testcases[NAMES[0]]['filter-match'] = { status: 'mismatch', reason: { toString: null } })), /needs a non-empty string "reason"$/],
    ['an unknown suite status', list((d) => (d['rust-suites'][PG].status = { toString: null })), /status must be one of "listed", "skipped", "skipped-default-filter", not \{"toString":null\}$/],
  ];
  for (const [what, text, re] of MALFORMED) {
    test(`a malformed list: ${what}`, () => {
      const res = resolve(a29(), text);
      expectOnly(res, 'list', /^list\.json: error \[list\] nextest list: /);
      expectError(res, 'list', re);
    });
  }

  test('a malformed list stops the resolution, but not the static part', () => {
    const res = resolve(edits(a29(), sc('A24', `matrix_sha256 = "${A24_HASH}"`, `matrix_sha256 = "${'0'.repeat(64)}"`)), '{');
    expectErrors(res, ['list', 'hash'], ['list', /not valid JSON/], ['hash', /A24: matrix_sha256 is 0{64}/]);
    assert.equal(res.errors.length, 2, dump(res));
  });

  for (const [what, change] of [
    ['no suites', (d) => (d['rust-suites'] = {})],
    ['suites without tests', (d) => (d['rust-suites'][PG].testcases = {})],
  ]) {
    test(`an empty list: ${what}`, () => {
      expectOnly(resolve(a29(), list(change)), 'list', /^list\.json: error \[list\] the test list lists no tests: was it built from the right packages and targets\?$/);
    });
  }

  test('several lists: each binary in one of them only', () => {
    const hermetic = list((d) => (d['rust-suites'] = { 'skyoauth-scenarios::hermetic': suite('skyoauth-scenarios::hermetic', ['security::a29::a29_pos_two']) }));
    // The second list's orphan shows that both lists are read.
    expectOnly(resolve(a29(), list(), hermetic), 'orphans', /^list1\.json: error \[orphans\] "nextest:skyoauth-scenarios\/hermetic\/security::a29::a29_pos_two" /);
    const twice = resolve(a29(), list(), list());
    expectErrors(twice, ['list'], ['list', /^list1\.json: error \[list\] binary "skyoauth-scenarios" is also in list\.json; give each binary in one list only$/], ['list', /binary "skyoauth-scenarios::pg" is also in list\.json/]);
    assert.equal(twice.errors.length, 2, dump(twice));
  });

  describe('the per-job mode (--job)', () => {
    const HERMETIC = 'skyoauth-scenarios::hermetic';
    const H = (name) => ID(`security::a65_hermetic::${name}`, 'skyoauth-scenarios/hermetic');
    const H_POS = H('a65_pos_h');
    const H_NEG = H('a65_neg_h');
    const PG_A65 = ID('security::a65::a65_pos_pg');
    // A65 M1a (legs scenarios-hermetic/x86_64, scenarios-hermetic/aarch64
    // and scenarios-pg/x86_64) lists two hermetic tests and one pg test, and
    // A29 M1a is implemented with its 25 pg tests.
    const a65 = (tests = [H_POS, H_NEG, PG_A65]) => st('A65', 'M1a', 'tests = []', `tests = ${JSON.stringify(tests)}`);
    const scenarios = edits(a29(), a65());
    // A list of the hermetic binary alone, as `cargo nextest list --test
    // hermetic` gives it; `more` adds suites.
    const hermetic = (names = [H_POS, H_NEG], more = {}) =>
      list((d) => (d['rust-suites'] = { [HERMETIC]: suite(HERMETIC, names.map((t) => t.slice(ID('', 'skyoauth-scenarios/hermetic').length))), ...more }));
    const perJob = (job, ...texts) => check(fixture({ [SCENARIOS]: scenarios }), { job, lists: texts.map((text, i) => ({ kind: 'nextest', file: `${['x86_64', 'aarch64', 'third'][i]}.json`, text })) });

    test('the same binary from two runners: each list resolves the job\'s tests; other jobs\' tests are counted in a note', () => {
      const res = perJob('scenarios-hermetic', hermetic(), hermetic());
      expectOk(res);
      assert.deepEqual(res.notes, ['resolution: 26 stage tests of other jobs than scenarios-hermetic are not resolved by its lists (the all-jobs run of scenarios-pg resolves them, and the own run of each of OWN_LIST_JOBS its own)']);
      assert.equal(res.summary, '65 scenarios, 10 contracts, 4 subcases, 0 fixtures, 0 waivers; resolution for job scenarios-hermetic: 2 stage tests against each of 2 lists (4 listed tests)');
    });

    test('the positive control: without --job the same two lists are one binary twice, and the pg tests do not resolve', () => {
      const res = check(fixture({ [SCENARIOS]: scenarios }), { lists: [{ kind: 'nextest', file: 'x86_64.json', text: hermetic() }, { kind: 'nextest', file: 'aarch64.json', text: hermetic() }] });
      expectErrors(res, ['list', 'resolve'], ['list', /^aarch64\.json: error \[list\] binary "skyoauth-scenarios::hermetic" is also in x86_64\.json/], ['resolve', /"nextest:skyoauth-scenarios\/pg\/security::a65::a65_pos_pg": its target "pg" of "skyoauth-scenarios" is not in the test list/]);
    });

    test('a test of the job missing from one list is an error naming that list only', () => {
      const res = perJob('scenarios-hermetic', hermetic(), hermetic([H_POS]));
      expectOnly(res, 'resolve', /error \[resolve\] A65 M1a \(planned stage, partial test\): "nextest:skyoauth-scenarios\/hermetic\/security::a65_hermetic::a65_neg_h": in aarch64\.json: it is not in the test list of "skyoauth-scenarios::hermetic" \(aarch64\.json\)$/);
    });

    test('a list without the job\'s binary: its tests are errors, not skipped', () => {
      const pgOnly = list((d) => delete d['rust-suites']['skyoauth-scenarios']);
      const res = perJob('scenarios-hermetic', hermetic(), pgOnly);
      expectErrors(res, ['resolve', 'list'], ['resolve', /a65_pos_h": in aarch64\.json: its target "hermetic" of "skyoauth-scenarios" is not in the test list \(listed targets of "skyoauth-scenarios": "pg"\)$/], ['resolve', /a65_neg_h": in aarch64\.json: its target "hermetic"/]);
    });

    test('a list holding a binary of another job is a list error', () => {
      const res = perJob('scenarios-hermetic', hermetic([H_POS, H_NEG], { [PG]: suite(PG, NAMES) }));
      expectOnly(res, 'list', /^x86_64\.json: error \[list\] binary "skyoauth-scenarios::pg" is produced by job scenarios-pg \(TEST_JOBS\), not by job scenarios-hermetic; a --job list holds only that job's binaries$/);
    });

    test('an orphan in a job\'s list is still an error', () => {
      const res = perJob('scenarios-hermetic', hermetic([H_POS, H_NEG, H('a65_neg_unregistered')]));
      expectOnly(res, 'orphans', /^x86_64\.json: error \[orphans\] "nextest:skyoauth-scenarios\/hermetic\/security::a65_hermetic::a65_neg_unregistered" is a listed/);
    });

    test('a test of a shared target is asked only of the jobs of its stage\'s legs', () => {
      // A01 M2 has a live-wif-push leg and no live-wif-negative one; both
      // jobs run the live target.
      const LIVE = 'skyoauth-scenarios::live';
      const id = ID('security::a01::a01_pos_live', 'skyoauth-scenarios/live');
      const listed = st('A01', 'M2', 'tests = []', `tests = ${JSON.stringify([id])}`);
      const empty = list((d) => (d['rust-suites'] = { [LIVE]: suite(LIVE, ['support::an_unrelated_test']) }));
      const run = (job) => check(fixture({ [SCENARIOS]: edits(a29(), listed) }), { job, lists: [{ kind: 'nextest', file: 'live.json', text: empty }] });
      expectOk(run('live-wif-negative'));
      expectOnly(run('live-wif-push'), 'resolve', /a01_pos_live": in live\.json: it is not in the test list/);
    });

    test('the pg job in this mode resolves its own tests and leaves the hermetic ones to their job', () => {
      const res = perJob('scenarios-pg', list((d) => (d['rust-suites'][PG].testcases = { ...d['rust-suites'][PG].testcases, ...suite(PG, ['security::a65::a65_pos_pg']).testcases })));
      expectErrors(res, ['list'], ['list', /^x86_64\.json: error \[list\] binary "skyoauth-scenarios" is produced by no job \(TEST_JOBS\), not by job scenarios-pg/]);
      assert.equal(res.errors.length, 1, dump(res));
      assert.match(res.summary ?? '', /resolution for job scenarios-pg: 26 stage tests against each of 1 lists/);
      assert.deepEqual(res.notes, ['resolution: 2 stage tests of other jobs than scenarios-pg are not resolved by its lists (the all-jobs run of scenarios-pg resolves them, and the own run of each of OWN_LIST_JOBS its own)']);
    });
  });

  // A64 M1a has a leg of the recovery-offline job, whose `recovery_offline`
  // target (`test = false`) is not in the all-jobs list of scenarios-pg.
  describe('jobs with their own list (OWN_LIST_JOBS)', () => {
    const RO = 'skyoauth-operator::recovery_offline';
    const OP = 'skyoauth-operator::operator';
    const R = (name) => ID(`applied::${name}`, 'skyoauth-operator/recovery_offline');
    const O = (name) => ID(`cli::a64::${name}`, 'skyoauth-operator/operator');
    const R_POS = R('a64_pos_r');
    const R_NEG = R('a64_neg_r');
    const O_POS = O('a64_pos_o');
    const a64 = (tests) => st('A64', 'M1a', 'tests = []', `tests = ${JSON.stringify(tests)}`);
    const names = (bin, ids) => ids.map((t) => t.slice(ID('', bin.replace('::', '/')).length));
    // The golden pg list with more suites, as the all-jobs run lists them.
    const allJobs = (more = {}) => list((d) => Object.assign(d['rust-suites'], more));
    const own = (ids = [R_POS, R_NEG], more = {}) => list((d) => (d['rust-suites'] = { [RO]: suite(RO, names(RO, ids)), ...more }));
    const NOTE = (n) => `resolution: ${n} stage tests of recovery-offline are not resolved here: their targets (test = false) leave this list, and each such job's own --job run resolves them`;

    test('recovery-offline is the one such job, and it produces only the recovery_offline target\'s tests', () => {
      assert.deepEqual(OWN_LIST_JOBS, ['recovery-offline']);
      assert.deepEqual(TEST_JOBS.filter((x) => x[3].includes('recovery-offline')), [['nextest', 'skyoauth-operator', 'recovery_offline', ['recovery-offline']]]);
    });

    test('without --job its tests are not resolved and a note counts them; the operator job\'s are', () => {
      const res = resolve(edits(a29(), a64([O_POS, R_POS, R_NEG])), allJobs({ [OP]: suite(OP, names(OP, [O_POS])) }));
      expectOk(res);
      assert.deepEqual(res.notes, [NOTE(2)]);
      assert.match(res.summary, /resolution: 25 tests of 1 implemented stages and 3 partial tests of 1 planned stages against 26 listed tests$/);
    });

    test('the positive control: a missing operator test of the same stage fails without --job', () => {
      const res = resolve(edits(a29(), a64([O_POS, R_POS])), allJobs({ [OP]: suite(OP, ['support::an_unrelated_test']) }));
      expectOnly(res, 'resolve', /error \[resolve\] A64 M1a \(planned stage, partial test\): "nextest:skyoauth-operator\/operator\/cli::a64::a64_pos_o": it is not in the test list of "skyoauth-operator::operator"/);
      assert.deepEqual(res.notes, [NOTE(1)]);
    });

    test('the other rules still apply to its tests without --job: own entry and same job', () => {
      const other = R('a65_pos_elsewhere');
      expectOnly(resolve(edits(a29(), a64([R_POS, other])), allJobs()), 'pos-neg', /"nextest:skyoauth-operator\/recovery_offline\/applied::a65_pos_elsewhere" is not a pos\/neg scenario test of A64$/);
      const a65 = st('A65', 'M1a', 'tests = []', `tests = ${JSON.stringify([R('a65_pos_r')])}`);
      expectOnly(resolve(edits(a29(), a65), allJobs()), 'same-job', /a65_pos_r" is produced by job recovery-offline \(TEST_JOBS\), not by the job of a leg of this stage/);
    });

    test('its own --job run resolves them against its own list, and a missing one fails', () => {
      const run = (text) => check(fixture({ [SCENARIOS]: edits(a29(), a64([O_POS, R_POS, R_NEG])) }), { job: 'recovery-offline', lists: [{ kind: 'nextest', file: 'ro.json', text }] });
      const ok = run(own());
      expectOk(ok);
      assert.match(ok.summary, /resolution for job recovery-offline: 2 stage tests against each of 1 lists \(2 listed tests\)$/);
      expectOnly(run(own([R_POS])), 'resolve', /a64_neg_r": in ro\.json: it is not in the test list of "skyoauth-operator::recovery_offline" \(ro\.json\)$/);
      // The operator target's list in its place: its tests are errors, never skipped.
      expectErrors(run(list((d) => (d['rust-suites'] = { [OP]: suite(OP, names(OP, [O_POS])) }))), ['resolve', 'list'], ['resolve', /a64_pos_r": in ro\.json: its target "recovery_offline" of "skyoauth-operator" is not in the test list \(listed targets of "skyoauth-operator": "operator"\)$/], ['resolve', /a64_neg_r": in ro\.json: its target "recovery_offline"/]);
      expectErrors(run(own([R_POS, R_NEG], { [OP]: suite(OP, names(OP, [O_POS])) })), ['list'], ['list', /binary "skyoauth-operator::operator" is produced by job operator \(TEST_JOBS\), not by job recovery-offline/]);
    });

    test('an orphan of its target in its own list is an error', () => {
      const res = check(fixture({ [SCENARIOS]: edits(a29(), a64([R_POS])) }), { job: 'recovery-offline', lists: [{ kind: 'nextest', file: 'ro.json', text: own([R_POS, R_NEG]) }] });
      expectOnly(res, 'orphans', /"nextest:skyoauth-operator\/recovery_offline\/applied::a64_neg_r" is a listed scenario-named test/);
    });
  });

  describe('the libtest fallback (--libtest-list)', () => {
    const libtest = (text, scenarios = a29()) => check(fixture({ [SCENARIOS]: scenarios }), { lists: [{ kind: 'libtest', file: 'pg.txt', text, pkg: 'skyoauth-scenarios', target: 'pg' }] });
    const GOLDEN_TEXT = readFileSync(GOLDEN_LIBTEST, 'utf8');

    test('the golden `cargo test -- --list` output resolves, with a note that #[ignore] is not checked', () => {
      assert.deepEqual(GOLDEN_TEXT.split('\n').filter((l) => l.endsWith(': test')).map((l) => l.slice(0, -': test'.length)).sort(), [...NAMES].sort());
      const res = libtest(GOLDEN_TEXT);
      expectOk(res);
      assert.deepEqual(res.notes, ['resolution: the libtest list pg.txt cannot show #[ignore], so its tests are not checked for it (CI uses --nextest-list)']);
      assert.match(res.summary, /resolution: 25 tests of 1 implemented stages against 25 listed tests$/);
    });

    test('CRLF line ends, no footer and benchmark lines are accepted', () => {
      expectOk(libtest(`${NAMES.map((n) => `${n}: test`).join('\r\n')}\r\nbench_x: benchmark\r\n`));
    });

    test('a missing test and an orphan', () => {
      const text = GOLDEN_TEXT.replace(`${NAMES[0]}: test\n`, '').replace('\n\n', '\nsecurity::a29::a29_neg_new: test\n\n');
      const res = libtest(text);
      expectErrors(res, ['resolve', 'orphans'], ['resolve', new RegExp(`${NAMES[0]}": it is not in the test list of "skyoauth-scenarios::pg" \\(pg\\.txt\\)$`)], ['orphans', /^pg\.txt: error \[orphans\] "nextest:skyoauth-scenarios\/pg\/security::a29::a29_neg_new" /]);
      assert.equal(res.errors.length, 2, dump(res));
    });

    test('a line that is not a test', () => {
      expectOnly(libtest(`${GOLDEN_TEXT}running 25 tests\n`), 'list', /^pg\.txt: error \[list\] libtest list: line 28 is not "<test name>: test": "running 25 tests"$/);
    });

    test('an empty list', () => {
      expectOnly(libtest('\n0 tests, 0 benchmarks\n'), 'list', /lists no tests/);
    });
  });

  describe('cli', () => {
    const cli = (...args) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8' });
    const file = (name, text) => {
      const dir = mkdtempSync(join(tmpdir(), 'check-registry-list-'));
      roots.push(dir);
      writeFileSync(join(dir, name), text);
      return join(dir, name);
    };

    test('--nextest-list: exit 0 with the summary, 1 with file:line errors', () => {
      const root = fixture({ [SCENARIOS]: a29() });
      const ok = cli('--root', root, '--nextest-list', GOLDEN);
      assert.equal(ok.status, 0, ok.stderr);
      assert.equal(ok.stdout, 'check-conformance-registry: OK (65 scenarios, 10 contracts, 4 subcases, 0 fixtures, 0 waivers; resolution: 25 tests of 1 implemented stages against 25 listed tests)\n');
      const missing = file('l.json', list((d) => delete d['rust-suites'][PG].testcases[NAMES[0]]));
      const bad = cli('--root', root, '--nextest-list', missing);
      assert.equal(bad.status, 1);
      assert.equal(bad.stderr, `tests/conformance/scenarios.toml:${stageLine(read(root, SCENARIOS), 'scenario', 'A29', 'M1a')}: error [resolve] A29 M1a: "${A29_IDS[0]}": it is not in the test list of "skyoauth-scenarios::pg" (${missing})\ncheck-conformance-registry: 1 error(s)\n`);
    });

    test('--nextest-list: a planned stage\'s missing partial test exits 1', () => {
      const r = cli('--root', fixture({ [SCENARIOS]: edits(a29(), st('A24', 'M2', 'tests = []', `tests = ["${ID('security::a24::a24_pos_partial')}"]`)) }), '--nextest-list', GOLDEN);
      assert.equal(r.status, 1, r.stderr);
      assert.match(r.stderr, /^tests\/conformance\/scenarios\.toml:\d+: error \[resolve\] A24 M2 \(planned stage, partial test\): "nextest:skyoauth-scenarios\/pg\/security::a24::a24_pos_partial": it is not in the test list of "skyoauth-scenarios::pg" \(\S+nextest-list-scenarios\.json\)\ncheck-conformance-registry: 1 error\(s\)\n$/);
    });

    test('--nextest-list with a malformed list exits 1', () => {
      const f = file('l.json', 'not json');
      const r = cli('--root', fixture({ [SCENARIOS]: a29() }), '--nextest-list', f);
      assert.equal(r.status, 1);
      assert.match(r.stderr, new RegExp(`^${f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}: error \\[list\\] nextest list: not valid JSON: `));
    });

    test('--libtest-list PKG/TARGET=FILE', () => {
      const r = cli('--root', fixture({ [SCENARIOS]: a29() }), '--libtest-list', `skyoauth-scenarios/pg=${GOLDEN_LIBTEST}`);
      assert.equal(r.status, 0, r.stderr);
      assert.match(r.stdout, /^note: resolution: the libtest list .*libtest-list-scenarios-pg\.txt cannot show #\[ignore\]/);
    });

    test('both kinds of list together', () => {
      const hermetic = file('h.txt', 'security::a29::a29_pos_h: test\n');
      const r = cli('--root', fixture({ [SCENARIOS]: a29() }), '--nextest-list', GOLDEN, '--libtest-list', `skyoauth-scenarios/hermetic=${hermetic}`);
      assert.equal(r.status, 1);
      assert.match(r.stderr, /error \[orphans\] "nextest:skyoauth-scenarios\/hermetic\/security::a29::a29_pos_h" /);
    });

    test('a malformed filter-match reason is a list error (exit 1), not an internal error (exit 2)', () => {
      const f = file('l.json', list((d) => (d['rust-suites'][PG].testcases[NAMES[0]]['filter-match'] = { status: 'mismatch', reason: { toString: null } })));
      const r = cli('--root', fixture({ [SCENARIOS]: a29() }), '--nextest-list', f);
      assert.equal(r.status, 1, r.stderr);
      assert.doesNotMatch(r.stderr, /internal error|TypeError/);
      assert.match(r.stderr, /error \[list\] nextest list: rust-suites "skyoauth-scenarios::pg": test "[^"]+": a "filter-match" with status "mismatch" needs a non-empty string "reason"\n/);
    });

    test('names from the list cannot inject output lines', () => {
      // The last :: segment is a scenario name, so both are orphans and their
      // whole IDs reach the messages.
      const evil = 'security::a29::a29_neg_x\n::error::a29_neg_injected';
      const f = file('l.json', list((d) => {
        Object.assign(d['rust-suites'][PG].testcases, suite(PG, [evil]).testcases);
        d['rust-suites']['skyoauth-scenarios::bad\n::error::bin'] = suite('skyoauth-scenarios::bad\n::error::bin', ['a24_pos_y\u2028::error::a24_pos_z']);
      }));
      const r = cli('--root', fixture({ [SCENARIOS]: a29() }), '--nextest-list', f);
      assert.equal(r.status, 1, r.stderr);
      const lines = `${r.stdout}${r.stderr}`.split('\n');
      assert.ok(!lines.some((l) => l.startsWith('::')), r.stderr);
      assert.ok(!/[\r\u0085\u2028\u2029]/.test(r.stderr), r.stderr);
      assert.match(r.stderr, /error \[orphans\] "nextest:skyoauth-scenarios\/pg\/security::a29::a29_neg_x\\n::error::a29_neg_injected" is a listed/);
      assert.match(r.stderr, /error \[orphans\] "nextest:skyoauth-scenarios\/bad\\n::error::bin\/a24_pos_y\\u2028::error::a24_pos_z" is a listed/);
    });

    test('a list that cannot be read exits 2', () => {
      const r = cli('--nextest-list', '/nonexistent/list.json');
      assert.equal(r.status, 2);
      assert.match(r.stderr, /^check-conformance-registry: cannot read the test list \/nonexistent\/list\.json: ENOENT/);
      assert.equal(r.stdout, '');
    });

    test('--job JOB --nextest-list: exit 0 with the per-job summary, 1 when a list lacks a test of the job', () => {
      const H = (name) => `nextest:skyoauth-scenarios/hermetic/security::a65_hermetic::${name}`;
      const root = fixture({ [SCENARIOS]: st('A65', 'M1a', 'tests = []', `tests = ${JSON.stringify([H('a65_pos_h'), H('a65_neg_h')])}`) });
      const hermetic = (names) => file('h.json', list((d) => (d['rust-suites'] = { 'skyoauth-scenarios::hermetic': suite('skyoauth-scenarios::hermetic', names) })));
      const both = hermetic(['security::a65_hermetic::a65_pos_h', 'security::a65_hermetic::a65_neg_h']);
      const ok = cli('--root', root, '--job', 'scenarios-hermetic', '--nextest-list', both, '--nextest-list', both);
      assert.equal(ok.status, 0, ok.stderr);
      assert.equal(ok.stdout, 'check-conformance-registry: OK (65 scenarios, 10 contracts, 4 subcases, 0 fixtures, 0 waivers; resolution for job scenarios-hermetic: 2 stage tests against each of 2 lists (4 listed tests))\n');
      const one = hermetic(['security::a65_hermetic::a65_pos_h']);
      const bad = cli('--root', root, '--job', 'scenarios-hermetic', '--nextest-list', one);
      assert.equal(bad.status, 1);
      assert.match(bad.stderr, /error \[resolve\] A65 M1a \(planned stage, partial test\): "nextest:skyoauth-scenarios\/hermetic\/security::a65_hermetic::a65_neg_h": in \S+h\.json: it is not in the test list/);
    });

    for (const [args, why] of [
      [['--job', 'scenarios-hermetic'], /--job takes at least one test list, and not --gate-pr$/],
      [['--job', 'scenarios-hermetic', '--gate-pr'], /--job takes at least one test list, and not --gate-pr$/],
      [['--job', 'ci-passed', '--nextest-list', 'l.json'], /--job ci-passed: not a job that produces tests \(TEST_JOBS in report-conformance\.mjs\)$/],
    ]) {
      test(`usage error exits 2: ${args.join(' ')}`, () => {
        const r = cli(...args);
        assert.equal(r.status, 2);
        assert.ok(r.stderr.startsWith(`${USAGE}\n`), r.stderr);
        assert.match(r.stderr.trimEnd(), why);
      });
    }

    for (const args of [['--nextest-list'], ['--libtest-list'], ['--libtest-list', 'pg.txt'], ['--libtest-list', 'skyoauth-scenarios=pg.txt'], ['--libtest-list', 'skyoauth-scenarios/pg='], ['--gate-pr', '--nextest-list', 'l.json'], ['--job'], ['--job', 'scenarios-pg', '--job', 'scenarios-hermetic', '--nextest-list', 'l.json']]) {
      test(`usage error exits 2: ${args.join(' ')}`, () => {
        const r = cli(...args);
        assert.equal(r.status, 2);
        assert.ok(r.stderr.startsWith(`${USAGE}\n`), r.stderr);
      });
    }
  });
});

// ---------------------------------------------------------------------------
// --gate-pr (layout §3 Gates): the judged commit is the merge-base of the PR
// head with origin/main. Each case builds a throwaway repository: main (and
// refs/remotes/origin/main) holds the registry, and the PR commits go on top.

describe('--gate-pr', () => {
  const commit = (root, msg) => {
    git(root, 'add', '-A');
    git(root, '-c', 'commit.gpgsign=false', 'commit', '-q', '--allow-empty', '-m', msg);
    return git(root, 'rev-parse', 'HEAD');
  };
  const edit = (root, rel, f) => writeFileSync(join(root, rel), f(read(root, rel)));
  const setGates = (v) => (t) => t.replace(/^gates_passed = \[.*\]$/m, `gates_passed = ${v}`);
  const allM1a = (t) => implementAll(t, 'scenario', 'M1a');
  // A24 M1a implemented on a registry where every other M1a stage already is.
  const lastA24 = (t) => implementedA24(t, { tests: 'tests = ["nextest:gate::a24_pos_x"]' });
  // A git root whose main is the registry edited by `base` (default: every
  // M1a scenario stage implemented), with origin/main at it: { root, mb }.
  function mainRoot(base = allM1a) {
    const root = fixture({ [SCENARIOS]: base });
    git(root, 'init', '-q', '-b', 'main');
    const mb = commit(root, 'main');
    git(root, 'update-ref', 'refs/remotes/origin/main', 'HEAD');
    return { root, mb };
  }
  // One gate PR commit on HEAD: `also` edits the tree, then gates_passed = v.
  const gateCommit = (root, v, also = () => {}) => {
    also(root);
    edit(root, SCENARIOS, setGates(v));
    return commit(root, 'gate');
  };
  const NOTE_AT = (mb) => `gate-pr: registry checked at the merge-base ${mb}, with the gates_passed of HEAD`;
  const NOT_A_GATE = (mb) => `gate-pr: gates_passed at HEAD adds no milestone to the merge-base ${mb}; not a gate PR`;
  const ONE_COMMIT = (head, mb, parents) =>
    `error [gate-pr] HEAD ${head} is not a single commit on top of the merge-base ${mb} with origin/main (its parents: ${parents}); a gate PR is one commit on the main commit it certifies`;
  const cli = (...args) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8' });

  test('a gate PR: one commit on the merge-base that only adds M1a to gates_passed, every M1a stage implemented there', () => {
    const { root, mb } = mainRoot();
    gateCommit(root, '["M1a"]');
    // Uncommitted changes are not the PR: only commits are read.
    writeFileSync(join(root, 'untracked.txt'), 'x');
    edit(root, LAYOUT, (t) => `${t}\nlocal edit\n`);
    const res = checkGatePr(root);
    expectOk(res);
    assert.equal(res.mergeBase, mb);
    assert.deepEqual(res.added, ['M1a']);
    assert.deepEqual(res.reporter, ['M1a']);
    assert.deepEqual(res.notes, [NOTE_AT(mb)]);
  });

  test('cli: exit 0 with the merge-base and the reporter milestones on stdout', () => {
    const { root, mb } = mainRoot();
    gateCommit(root, '["M1a"]');
    const r = cli('--gate-pr', '--root', root);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stderr, '');
    assert.equal(r.stdout, `note: ${NOTE_AT(mb)}\ncheck-conformance-registry --gate-pr: OK (adds M1a; judged commit: the merge-base ${mb})\nmerge_base=${mb}\nreporter_milestones=M1a\n`);
  });

  // A git hook or `git rebase --exec` exports GIT_DIR and its kin; git -C
  // obeys them, so --gate-pr would judge another repository's HEAD and
  // merge-base. Every git run of --gate-pr goes without them (gitIn).
  test('an inherited GIT_DIR and its kin do not change the --gate-pr result', () => {
    const { root } = mainRoot();
    gateCommit(root, '["M1a"]');
    const clean = spawnSync(process.execPath, [SCRIPT, '--gate-pr', '--root', root], { encoding: 'utf8', env: GIT_ENV });
    assert.equal(clean.status, 0, clean.stderr);
    // Another repository with an origin/main, whose HEAD is not a gate PR.
    const other = mainRoot((t) => t).root;
    const gitDir = join(other, '.git');
    for (const env of [{ GIT_DIR: gitDir }, { GIT_DIR: gitDir, GIT_WORK_TREE: other }, { GIT_DIR: gitDir, GIT_COMMON_DIR: gitDir, GIT_INDEX_FILE: join(gitDir, 'index'), GIT_OBJECT_DIRECTORY: join(gitDir, 'objects') }]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--gate-pr', '--root', root], { encoding: 'utf8', env: { ...GIT_ENV, ...env } });
      assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: clean.status, stdout: clean.stdout, stderr: clean.stderr }, Object.keys(env).join(', '));
    }
  });

  test('an inherited GIT_DIR of a passing gate PR does not make a failing --root pass', () => {
    const good = mainRoot().root;
    gateCommit(good, '["M1a"]');
    const bad = mainRoot();
    commit(bad.root, 'first');
    const head = gateCommit(bad.root, '["M1a"]');
    const expected = `${ONE_COMMIT(head, bad.mb, git(bad.root, 'rev-parse', 'HEAD^'))}\ncheck-conformance-registry --gate-pr: 1 error(s)\n`;
    for (const env of [{}, { GIT_DIR: join(good, '.git') }, { GIT_DIR: join(good, '.git'), GIT_WORK_TREE: good }]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--gate-pr', '--root', bad.root], { encoding: 'utf8', env: { ...GIT_ENV, ...env } });
      assert.equal(r.status, 1, `${Object.keys(env)}: ${r.stdout}`);
      assert.equal(r.stderr, expected);
    }
  });

  test('cli: exit 1 with the errors and a count', () => {
    const { root, mb } = mainRoot();
    commit(root, 'first');
    const head = gateCommit(root, '["M1a"]');
    const r = cli('--gate-pr', '--root', root);
    assert.equal(r.status, 1);
    assert.equal(r.stderr, `${ONE_COMMIT(head, mb, git(root, 'rev-parse', 'HEAD^'))}\ncheck-conformance-registry --gate-pr: 1 error(s)\n`);
    assert.equal(r.stdout, `note: ${NOTE_AT(mb)}\n`);
  });

  test('M0 only: passes with no reporter milestone (ADR ratification and the doc checks gate M0)', () => {
    const { root, mb } = mainRoot((t) => t);
    gateCommit(root, '["M0"]');
    const res = checkGatePr(root);
    expectOk(res);
    assert.deepEqual([res.added, res.reporter], [['M0'], []]);
    assert.deepEqual(res.notes, [NOTE_AT(mb), 'gate-pr: M0 has no stages: ADR ratification and the doc checks gate it, not the reporter']);
    const r = cli('--gate-pr', '--root', root);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /\nreporter_milestones=\n$/);
  });

  test('a later gate adds only the new milestone; the earlier one is re-checked at the merge-base too', () => {
    const { root, mb } = mainRoot((t) => setGates('["M0"]')(allM1a(t)));
    gateCommit(root, '["M0", "M1a"]');
    const res = checkGatePr(root);
    expectOk(res);
    assert.equal(res.mergeBase, mb);
    assert.deepEqual([res.added, res.reporter], [['M1a'], ['M1a']]);
  });

  // A gate PR only adds milestones: one that adds a milestone and drops
  // another would revoke a gate without its own review.
  test('a gate PR that adds a milestone and drops another', () => {
    const lineOf = (root) => read(root, SCENARIOS).split('\n').findIndex((l) => l.startsWith('gates_passed = ')) + 1;
    for (const [base, head, dropped] of [['["M1a"]', '["M0"]', 'M1a'], ['["M0", "M1a"]', '["M1a", "M1b"]', 'M0'], ['["M0", "M1a"]', '["M1b"]', 'M0, M1a']]) {
      const { root, mb } = mainRoot((t) => setGates(base)(implementAll(allM1a(t), 'scenario', 'M1b')));
      gateCommit(root, head);
      const res = checkGatePr(root);
      expectOnly(res, 'gate-pr', new RegExp(`^tests/conformance/scenarios\\.toml:${lineOf(root)}: error \\[gate-pr\\] the gate PR removes ${dropped} from gates_passed; a gate PR only adds milestones \\(a revocation is an ordinary reviewed PR, which --gate-pr does not check\\)$`));
      assert.equal(res.mergeBase, mb);
      const r = cli('--gate-pr', '--root', root);
      assert.equal(r.status, 1, `${base} -> ${head}: ${r.stdout}`);
    }
  });

  // A second commit on main, with origin/main at it: the new merge-base.
  const advanceMain = (root) => {
    const mb = commit(root, 'main moves on');
    git(root, 'update-ref', 'refs/remotes/origin/main', 'HEAD');
    return mb;
  };

  // ls-tree -z separates the path with the first tab; a path may hold more.
  test('a path with a tab under tests/conformance is copied from the merge-base whole', () => {
    const { root } = mainRoot();
    // Two stray fixture entries, one named with a tab after the other's name.
    mkdirSync(join(root, FIXTURES));
    writeFileSync(join(root, FIXTURES, 'zz'), 'x\n');
    writeFileSync(join(root, FIXTURES, 'zz\tmore'), 'y\n');
    const mb = advanceMain(root);
    const plainErrors = check(root).errors.map(formatError);
    assert.equal(plainErrors.length, 2, plainErrors.join('\n'));
    gateCommit(root, '["M1a"]');
    const res = checkGatePr(root);
    assert.deepEqual(res.errors.map(formatError), plainErrors);
    assert.deepEqual(res.notes, [NOTE_AT(mb)]);
  });

  // .gitmodules `ignore = all` hides a submodule (gitlink) change from
  // diff-tree unless --ignore-submodules=none overrides it.
  test('a gitlink change hidden by .gitmodules ignore = all', () => {
    const { root } = mainRoot();
    writeFileSync(join(root, '.gitmodules'), '[submodule "sub"]\n\tpath = sub\n\turl = ./nowhere\n\tignore = all\n');
    mkdirSync(join(root, 'sub'));
    git(root, 'update-index', '--add', '--cacheinfo', `160000,${'a'.repeat(40)},sub`);
    advanceMain(root);
    gateCommit(root, '["M1a"]', (r) => git(r, 'update-index', '--cacheinfo', `160000,${'b'.repeat(40)},sub`));
    assert.deepEqual([git(root, 'rev-parse', 'HEAD^:sub'), git(root, 'rev-parse', 'HEAD:sub')], ['a'.repeat(40), 'b'.repeat(40)]);
    expectOnly(checkGatePr(root), 'gate-pr', /^error \[gate-pr\] the gate PR changes sub; it may change only the gates_passed line of tests\/conformance\/scenarios\.toml$/);
  });

  // The gates_passed line is the one line the generator writes (GATES_LINE):
  // `gates_passed = [` and `]` around quoted milestones separated by ", ".
  // Any other form of it at HEAD, even one that parses to the same list, is a
  // change outside that line.
  test('gates_passed at HEAD not on one line as the generator writes it', () => {
    for (const line of ['gates_passed = [\n  "M1a",\n]', 'gates_passed = ["M1a"] # gated', 'gates_passed = [ "M1a" ]', 'gates_passed=["M1a"]', 'gates_passed = ["M1a",]', 'gates_passed = ["M0","M1a"]']) {
      const { root, mb } = mainRoot();
      const n = read(root, SCENARIOS).split('\n').indexOf('gates_passed = []') + 1;
      assert.ok(n > 0);
      edit(root, SCENARIOS, (t) => replaceOnce(t, 'gates_passed = []', line));
      commit(root, 'gate');
      const res = checkGatePr(root);
      assert.equal(res.mergeBase, mb);
      assert.ok(res.added.includes('M1a'), `${line}: a gate PR`);
      expectOnly(res, 'gate-pr', new RegExp(`^tests/conformance/scenarios\\.toml:${n}: error \\[gate-pr\\] the gate PR changes this file outside the gates_passed line; a gate PR changes only that line$`));
    }
  });

  // Forms that parse to the same list as the generator's line but are not it:
  // trailing whitespace, a CR, literal (single-quoted) strings, and escapes.
  test('gates_passed at HEAD with trailing whitespace, single quotes or a backslash escape', () => {
    const lines = ['gates_passed = ["M1a"] ', 'gates_passed = ["M1a"]\t', 'gates_passed = ["M1a"]\r', "gates_passed = ['M1a']", 'gates_passed = ["M0", \'M1a\']', 'gates_passed = ["M\\u0031a"]', 'gates_passed = ["M1\\u0061"]', 'gates_passed = ["\\u004D1a"]'];
    for (const line of lines) {
      const { root, mb } = mainRoot();
      const n = read(root, SCENARIOS).split('\n').indexOf('gates_passed = []') + 1;
      edit(root, SCENARIOS, (t) => replaceOnce(t, 'gates_passed = []', line));
      assert.ok(parseStrict(read(root, SCENARIOS)).gates_passed.includes('M1a'), `${JSON.stringify(line)} parses with M1a`);
      commit(root, 'gate');
      const res = checkGatePr(root);
      assert.equal(res.mergeBase, mb);
      assert.ok(res.added.includes('M1a'), `${JSON.stringify(line)}: a gate PR`);
      expectOnly(res, 'gate-pr', new RegExp(`^tests/conformance/scenarios\\.toml:${n}: error \\[gate-pr\\] the gate PR changes this file outside the gates_passed line; a gate PR changes only that line$`));
    }
  });

  // The rest of the file stays line for line; a gates_passed line at another
  // index than at the merge-base moves it, which is a change outside it.
  test('the gates_passed line moved to another line', () => {
    const top = '# Conformance scenario registry';
    for (const [name, move, line] of [
      ['to the first line', (t) => `gates_passed = ["M1a"]\n${replaceOnce(t, '\ngates_passed = []\n', '\n')}`, 1],
      ['one line up, over the blank line before it', (t) => replaceOnce(t, '\n\ngates_passed = []\n', '\ngates_passed = ["M1a"]\n\n'), null],
      ['one line down, under the blank line after it', (t) => replaceOnce(t, '\ngates_passed = []\n\n', '\n\ngates_passed = ["M1a"]\n'), null],
    ]) {
      const { root, mb } = mainRoot();
      const text = read(root, SCENARIOS);
      assert.ok(text.startsWith(top));
      const bi = text.split('\n').indexOf('gates_passed = []');
      edit(root, SCENARIOS, move);
      const after = read(root, SCENARIOS).split('\n');
      const hi = after.indexOf('gates_passed = ["M1a"]');
      assert.notEqual(hi, bi, name);
      // Without the gates_passed line, the two texts are the same.
      assert.deepEqual(after.filter((_, j) => j !== hi), text.split('\n').filter((_, j) => j !== bi), name);
      commit(root, 'gate');
      const res = checkGatePr(root);
      assert.equal(res.mergeBase, mb);
      assert.deepEqual(res.added, ['M1a'], name);
      // The first line where the two texts differ.
      const n = line ?? Math.min(bi, hi) + 1;
      expectOnly(res, 'gate-pr', new RegExp(`^tests/conformance/scenarios\\.toml:${n}: error \\[gate-pr\\] the gate PR changes this file outside the gates_passed line; a gate PR changes only that line$`));
    }
  });

  test('a comment that quotes a gates_passed line is not the gates_passed line', () => {
    const { root, mb } = mainRoot((t) => replaceOnce(allM1a(t), 'gates_passed = []', '# was: gates_passed = []\ngates_passed = []'));
    gateCommit(root, '["M1a"]');
    const res = checkGatePr(root);
    expectOk(res);
    assert.deepEqual(res.notes, [NOTE_AT(mb)]);
  });

  test('not a gate PR: gates_passed does not grow (unchanged, or a milestone dropped): nothing else is checked', () => {
    const { root, mb } = mainRoot((t) => setGates('["M0", "M1a"]')(allM1a(t)));
    writeFileSync(join(root, 'other.txt'), 'x');
    commit(root, 'first');
    commit(root, 'second');
    for (const res of [checkGatePr(root), (gateCommit(root, '["M0"]'), checkGatePr(root))]) {
      expectOk(res);
      assert.deepEqual(res.notes, [NOT_A_GATE(mb)]);
      assert.deepEqual([res.mergeBase, res.added, res.reporter], [mb, [], []]);
    }
    const r = cli('--gate-pr', '--root', root);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, `note: ${NOT_A_GATE(mb)}\ncheck-conformance-registry --gate-pr: OK (not a gate PR)\nmerge_base=${mb}\nreporter_milestones=\n`);
  });

  // Whether gates_passed grows is read from both sides' scenarios.toml; when
  // either does not parse, --gate-pr cannot tell, so it fails (it does not
  // pass the PR as "not a gate PR").
  const BROKEN = '\nnot toml\n';
  const NOT_TOML = (text, where) => {
    let ex;
    try {
      parseStrict(text);
    } catch (e) {
      ex = e;
    }
    assert.ok(ex, `${where}: the text does not parse`);
    return `${SCENARIOS}:${ex.line}: error [gate-pr] ${SCENARIOS} at ${where} is not valid TOML: ${ex.message.split('\n')[0]}; --gate-pr cannot tell whether gates_passed grows`;
  };
  for (const [name, base, headEdit, sides] of [
    ['at HEAD', allM1a, (t) => setGates('["M1a"]')(t) + BROKEN, ['head']],
    ['at the merge-base (HEAD fixes it)', (t) => allM1a(t) + BROKEN, (t) => t.replace(BROKEN, ''), ['mb']],
    ['on both sides', (t) => allM1a(t) + BROKEN, setGates('["M1a"]'), ['mb', 'head']],
  ]) {
    test(`scenarios.toml that does not parse ${name}`, () => {
      const { root, mb } = mainRoot(base);
      const mbText = read(root, SCENARIOS);
      edit(root, SCENARIOS, headEdit);
      const head = commit(root, 'gate');
      const headText = read(root, SCENARIOS);
      const res = checkGatePr(root);
      assert.equal(res.mergeBase, mb);
      assert.deepEqual(res.errors.map(formatError), sides.map((s) => (s === 'mb' ? NOT_TOML(mbText, `the merge-base ${mb}`) : NOT_TOML(headText, `HEAD ${head}`))));
      assert.deepEqual([res.added, res.reporter, res.notes], [[], [], []]);
      const r = cli('--gate-pr', '--root', root);
      assert.equal(r.status, 1, r.stdout);
      assert.equal(r.stdout, '');
      assert.equal(r.stderr, `${res.errors.map(formatError).join('\n')}\ncheck-conformance-registry --gate-pr: ${sides.length} error(s)\n`);
    });
  }

  test('two commits on top of the merge-base', () => {
    const { root, mb } = mainRoot();
    const first = commit(root, 'first');
    const head = gateCommit(root, '["M1a"]');
    expectOnly(checkGatePr(root), 'gate-pr', new RegExp(`^${ONE_COMMIT(head, mb, first).replace(/[()[\]]/g, '\\$&')}$`));
  });

  // A replace ref (refs/replace/<oid>) makes git read another commit in place
  // of the gate commit; gitIn runs git with --no-replace-objects.
  test('a replace ref that gives the gate commit the merge-base as its parent does not hide a second commit', () => {
    const { root, mb } = mainRoot();
    const first = commit(root, 'first');
    const head = gateCommit(root, '["M1a"]');
    git(root, 'replace', head, git(root, 'commit-tree', `${head}^{tree}`, '-p', mb, '-m', 'gate'));
    assert.equal(git(root, 'rev-list', '--parents', '-n', '1', head), `${head} ${mb}`, 'git itself sees the merge-base as the only parent');
    const res = checkGatePr(root);
    assert.equal(res.mergeBase, mb);
    expectOnly(res, 'gate-pr', new RegExp(`^${ONE_COMMIT(head, mb, first).replace(/[()[\]]/g, '\\$&')}$`));
    const r = cli('--gate-pr', '--root', root);
    assert.equal(r.status, 1, r.stdout);
  });

  // A graft (.git/info/grafts) gives the gate commit other parents, and
  // --no-replace-objects does not turn it off; gitIn points GIT_GRAFT_FILE
  // at a path that does not exist, so git reads no grafts.
  test('a graft that gives the gate commit the merge-base as its parent does not hide a second commit', () => {
    const { root, mb } = mainRoot();
    const first = commit(root, 'first');
    const head = gateCommit(root, '["M1a"]');
    writeFileSync(join(root, '.git', 'info', 'grafts'), `${head} ${mb}\n`);
    writeFileSync(join(root, '.git', 'other-grafts'), `${head} ${mb}\n`);
    assert.equal(git(root, 'rev-list', '--parents', '-n', '1', head), `${head} ${mb}`, 'git itself sees the merge-base as the only parent');
    assert.equal(git(root, '--no-replace-objects', 'rev-list', '--parents', '-n', '1', head), `${head} ${mb}`, 'so does git --no-replace-objects');
    const res = checkGatePr(root);
    assert.equal(res.mergeBase, mb);
    expectOnly(res, 'gate-pr', new RegExp(`^${ONE_COMMIT(head, mb, first).replace(/[()[\]]/g, '\\$&')}$`));
    // Nor does an inherited GIT_GRAFT_FILE that names a grafts file.
    for (const env of [{}, { GIT_GRAFT_FILE: join(root, '.git', 'other-grafts') }]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--gate-pr', '--root', root], { encoding: 'utf8', env: { ...GIT_ENV, ...env } });
      assert.equal(r.status, 1, `${Object.keys(env)}: ${r.stdout}`);
      assert.equal(r.stderr, `${ONE_COMMIT(head, mb, first)}\ncheck-conformance-registry --gate-pr: 1 error(s)\n`, Object.keys(env).join(', '));
    }
  });

  // A commit-graph file (.git/objects/info/commit-graph) gives the gate
  // commit the parents it lists, and neither --no-replace-objects nor
  // GIT_GRAFT_FILE turns it off; gitIn runs git with core.commitGraph=false.
  test('a commit-graph that gives the gate commit the merge-base as its parent does not hide a second commit', () => {
    const { root, mb } = mainRoot();
    const first = commit(root, 'first');
    const head = gateCommit(root, '["M1a"]');
    forgeCommitGraph(root, [mb, first, head], head, mb);
    const res = checkGatePr(root);
    assert.equal(res.mergeBase, mb);
    expectOnly(res, 'gate-pr', new RegExp(`^${ONE_COMMIT(head, mb, first).replace(/[()[\]]/g, '\\$&')}$`));
    // Nor does an inherited configuration that turns the commit-graph on, or
    // GIT_TEST_COMMIT_GRAPH, which turns it on whatever the configuration says.
    for (const env of [{}, { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.commitGraph', GIT_CONFIG_VALUE_0: 'true' }, { GIT_CONFIG_PARAMETERS: "'core.commitgraph'='true'" }, { GIT_TEST_COMMIT_GRAPH: '1' }]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--gate-pr', '--root', root], { encoding: 'utf8', env: { ...GIT_ENV, ...env } });
      assert.equal(r.status, 1, `${Object.keys(env)}: ${r.stdout}`);
      assert.equal(r.stderr, `${ONE_COMMIT(head, mb, first)}\ncheck-conformance-registry --gate-pr: 1 error(s)\n`, Object.keys(env).join(', '));
    }
  });

  test('a merge commit (main merged into the PR) is not one commit on the merge-base', () => {
    const { root } = mainRoot();
    const g = gateCommit(root, '["M1a"]');
    // main moves on: one more commit on origin/main, merged into the PR.
    const tip = git(root, 'commit-tree', 'HEAD~1^{tree}', '-p', 'HEAD~1', '-m', 'main moves on');
    git(root, 'update-ref', 'refs/remotes/origin/main', tip);
    git(root, '-c', 'commit.gpgsign=false', 'merge', '-q', '--no-ff', '--no-edit', tip);
    const head = git(root, 'rev-parse', 'HEAD');
    const res = checkGatePr(root);
    assert.equal(res.mergeBase, tip);
    expectOnly(res, 'gate-pr', new RegExp(`^error \\[gate-pr\\] HEAD ${head} is not a single commit on top of the merge-base ${tip} with origin/main \\(its parents: ${g}, ${tip}\\)`));
  });

  test('the diff touches another file', () => {
    const { root } = mainRoot();
    gateCommit(root, '["M1a"]', (r) => {
      writeFileSync(join(r, 'notes.txt'), 'x');
      edit(r, TASKS, (t) => `${t}\n`);
    });
    const res = checkGatePr(root);
    assert.deepEqual(res.errors.map(formatError), [
      `error [gate-pr] the gate PR changes ${TASKS}; it may change only the gates_passed line of ${SCENARIOS}`,
      `error [gate-pr] the gate PR changes notes.txt; it may change only the gates_passed line of ${SCENARIOS}`,
    ]);
  });

  // A mode or type change of scenarios.toml leaves its text, and so its
  // gates_passed line, as a gate PR may change it: the tree entry must not move.
  const MODE = (from, to) => `error [gate-pr] the gate PR changes the mode of ${SCENARIOS} from ${from} to ${to}; a gate PR changes only its gates_passed line`;

  test('an exec-bit flip on scenarios.toml', () => {
    const { root } = mainRoot((t) => t);
    gateCommit(root, '["M0"]', (r) => chmodSync(join(r, SCENARIOS), 0o755));
    assert.equal(git(root, 'ls-tree', 'HEAD', '--', SCENARIOS).split(' ')[0], '100755');
    assert.deepEqual(checkGatePr(root).errors.map(formatError), [MODE('100644', '100755')]);
  });

  test('scenarios.toml turned into a symbolic link whose target is the gated registry text', () => {
    const { root } = mainRoot((t) => t);
    // Plumbing: a symlink entry whose blob (its target) is the registry with
    // M0 gated, so the text of the entry differs only in gates_passed.
    const blob = git(root, 'rev-parse', `HEAD:${SCENARIOS}`);
    const text = setGates('["M0"]')(read(root, SCENARIOS));
    const file = join(root, 'gated.toml');
    writeFileSync(file, text);
    const sha = git(root, 'hash-object', '-w', file);
    rmSync(file);
    assert.notEqual(sha, blob);
    git(root, 'update-index', '--cacheinfo', `120000,${sha},${SCENARIOS}`);
    git(root, '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'gate');
    assert.equal(git(root, 'ls-tree', 'HEAD', '--', SCENARIOS).split(' ')[0], '120000');
    const res = checkGatePr(root);
    assert.deepEqual(res.added, ['M0']);
    assert.deepEqual(res.errors.map(formatError), [MODE('100644', '120000')]);
  });

  test('a rename, copy, deletion or mode change of another file', () => {
    const { root } = mainRoot();
    gateCommit(root, '["M1a"]', (r) => {
      renameSync(join(r, TASKS), join(r, 'docs/tasks-renamed.md'));
      copyFileSync(join(r, DESIGN), join(r, 'docs/design-copy.md'));
      rmSync(join(r, SUBCASES));
      chmodSync(join(r, LAYOUT), 0o755);
    });
    const changed = (p) => `error [gate-pr] the gate PR changes ${p}; it may change only the gates_passed line of ${SCENARIOS}`;
    assert.deepEqual(checkGatePr(root).errors.map(formatError), ['docs/design-copy.md', TASKS, 'docs/tasks-renamed.md', LAYOUT, SUBCASES].map(changed));
  });

  test('the PR implements a stage itself: the registry is read at the merge-base, where that stage is planned', () => {
    const { root, mb } = mainRoot((t) => implementAll(t, 'scenario', 'M1a', 'A24'));
    const mbText = read(root, SCENARIOS);
    gateCommit(root, '["M1a"]', (r) => edit(r, SCENARIOS, lastA24));
    const headText = read(root, SCENARIOS);
    // HEAD's own registry passes the static check...
    expectOk(check(root));
    // ...but the gate PR does not.
    const res = checkGatePr(root);
    assert.deepEqual(res.errors.map(formatError), [
      `${SCENARIOS}:${lineOf(headText, 'status = "implemented"', head('scenario', 'A24'))}: error [gate-pr] the gate PR changes this file outside the gates_passed line; a gate PR changes only that line`,
      `${SCENARIOS}:${stageLine(mbText, 'scenario', 'A24', 'M1a')}: error [gates] A24 M1a: gates_passed lists M1a, but this stage is planned, not implemented`,
    ]);
    assert.equal(res.mergeBase, mb);
  });

  test('a change above the gates_passed line (the header comment) is outside it too', () => {
    const { root } = mainRoot();
    gateCommit(root, '["M1a"]', (r) => edit(r, SCENARIOS, (t) => replaceOnce(t, '# Conformance scenario registry', '# The conformance scenario registry')));
    expectOnly(checkGatePr(root), 'gate-pr', /^tests\/conformance\/scenarios\.toml:1: error \[gate-pr\] the gate PR changes this file outside the gates_passed line; a gate PR changes only that line$/);
  });

  test('a later tip of main is not certified: the PR is rebased onto it to name it', () => {
    // A24 M1a is planned at the PR's merge-base and implemented on main's tip.
    const { root, mb } = mainRoot((t) => implementAll(t, 'scenario', 'M1a', 'A24'));
    git(root, 'checkout', '-q', '-b', 'tip');
    edit(root, SCENARIOS, lastA24);
    const tip = commit(root, 'implement A24');
    git(root, 'update-ref', 'refs/remotes/origin/main', tip);
    git(root, 'checkout', '-q', 'main');
    gateCommit(root, '["M1a"]');
    const res = checkGatePr(root);
    assert.equal(res.mergeBase, mb);
    expectOnly(res, 'gates', /A24 M1a: gates_passed lists M1a, but this stage is planned, not implemented$/);
    // Rebased onto the tip, the PR names the tip, and passes.
    git(root, 'reset', '-q', '--hard', tip);
    gateCommit(root, '["M1a"]');
    const rebased = checkGatePr(root);
    expectOk(rebased);
    assert.equal(rebased.mergeBase, tip);
  });

  test('a stage implemented at the merge-base with a stale stamp', () => {
    const { root, mb } = mainRoot((t) => implementedA24(implementAll(t, 'scenario', 'M1a', 'A24'), { stamp: '0'.repeat(64) }));
    const mbText = read(root, SCENARIOS);
    gateCommit(root, '["M1a"]');
    const res = checkGatePr(root);
    expectOnly(res, 'stages', new RegExp(`^tests/conformance/scenarios\\.toml:${stageLine(mbText, 'scenario', 'A24', 'M1a')}: error \\[stages\\] A24 M1a: implemented_sha256 is 0{64}, but`));
    assert.equal(res.mergeBase, mb);
  });

  test('an unknown milestone in gates_passed', () => {
    const { root } = mainRoot();
    gateCommit(root, '["M9"]');
    const res = checkGatePr(root);
    expectOnly(res, 'fields', /gates_passed must be a list of distinct milestones \(M0, M1a, M1b, M2, M3, M4, M5\)$/);
    assert.deepEqual([res.added, res.reporter], [['M9'], []]);
  });

  test('waivers at the merge-base are checked against the history of the repository', () => {
    const { root } = mainRoot();
    const first = git(root, 'rev-parse', 'HEAD');
    const leg = '"scenarios-pg/x86_64"';
    writeFileSync(join(root, WAIVERS), waiver({ commit: `"${first}"`, test: '"nextest:gate::a24_pos_x"', leg }));
    const mb = commit(root, 'waiver');
    git(root, 'update-ref', 'refs/remotes/origin/main', mb);
    gateCommit(root, '["M1a"]');
    const res = checkGatePr(root);
    expectOk(res);
    assert.deepEqual(res.notes, [NOTE_AT(mb)]);
    // A waiver for a commit that is not on main fails there.
    const side = git(root, 'commit-tree', `${first}^{tree}`, '-p', first, '-m', 'side');
    git(root, 'reset', '-q', '--hard', first);
    writeFileSync(join(root, WAIVERS), waiver({ commit: `"${side}"`, test: '"nextest:gate::a24_pos_x"', leg }));
    git(root, 'update-ref', 'refs/remotes/origin/main', commit(root, 'bad waiver'));
    gateCommit(root, '["M1a"]');
    expectOnly(checkGatePr(root), 'waivers', new RegExp(`commit ${side} is not on main \\(not an ancestor of origin/main\\)$`));
  });

  for (const [name, setup, reason] of [
    ['not a git checkout', () => fixture(), 'the root is not a git checkout'],
    ['no origin/main', () => {
      const { root } = mainRoot();
      git(root, 'update-ref', '-d', 'refs/remotes/origin/main');
      return root;
    }, 'there is no refs/remotes/origin/main'],
  ]) {
    test(`history unavailable: ${name}`, () => {
      expectOnly(checkGatePr(setup()), 'gate-pr', new RegExp(`^error \\[gate-pr\\] --gate-pr: cannot find the merge-base with origin/main: ${reason} \\(the gate job checks out the PR head with fetch-depth: 0\\)$`));
    });
  }

  test('a HEAD with no merge-base with origin/main', () => {
    const { root } = mainRoot();
    git(root, 'checkout', '-q', '--orphan', 'other');
    const head = gateCommit(root, '["M1a"]');
    expectOnly(checkGatePr(root), 'gate-pr', new RegExp(`^error \\[gate-pr\\] HEAD ${head} has no merge-base with origin/main$`));
  });
});

// ---------------------------------------------------------------------------
// The two TOML readers agree, and agree with Python tomllib.

// Every ```toml block of the layout doc, dedented.
const layoutExamples = () => [...repoText(LAYOUT).matchAll(/^( *)```toml\n([^]*?)\n\1```$/gm)].map((m) => m[2].replace(new RegExp(`^${m[1]}`, 'gm'), ''));

describe('values of the wrong type', () => {
  // smol-toml returns prototype-less tables: a template literal cannot
  // stringify them, so each of these used to crash the check (exit 2).
  const gateM1a = (t) => replaceOnce(t, 'gates_passed = []', 'gates_passed = ["M1a"]');
  const cases = [
    ['stage status (gated)', SCENARIOS, (t) => gateM1a(st('A24', 'M1a', 'status = "planned"', 'status = {}')(t)), 'gates', /A24 M1a: gates_passed lists M1a, but this stage is \{\}, not implemented$/],
    ['stage milestone', SCENARIOS, st('A24', 'M1a', 'milestone = "M1a"', 'milestone = {}'), 'stages', /A24 \{\}: unknown milestone/],
    ['stage implemented_sha256', SCENARIOS, st('A24', 'M1a', 'status = "planned"\ntests = []', 'status = "implemented"\nimplemented_sha256 = {}\ntests = ["x"]'), 'stages', /A24 M1a: implemented_sha256 is \{\}, but the stage's/],
    ['stage scope', SCENARIOS, st('A24', 'M1a', `scope = "${A24_SCOPE}"`, 'scope = { a = 1 }'), 'stages', /A24 M1a: scope must be non-empty table text$/],
    ['stage legs element', SCENARIOS, st('A24', 'M1a', 'legs = ["scenarios-pg/x86_64"]', 'legs = [{}]'), 'stages', /A24 M1a: legs must be a non-empty list of leg strings$/],
    ['scenario matrix_sha256', SCENARIOS, sc('A24', `matrix_sha256 = "${A24_HASH}"`, 'matrix_sha256 = {}'), 'hash', /A24: matrix_sha256 is \{\}, but docs\/skyoauth-tasks\.md:/],
    ['subcase id', SUBCASES, su('A33.90', 'id = "A33.90"', 'id = {}'), 'ids', /subcases\.toml: error \[ids\] \{\}: a sub-ID looks like A58\.07$/],
    ['subcase parent', SUBCASES, su('A33.90', 'parent = "A33"', 'parent = { a = 1 }'), 'subcases', /A33\.90: parent must be the registered scenario A33$/],
    ['subcase conditional_on', SUBCASES, su('A33.90', 'conditional_on = "back-channel-logout"', 'conditional_on = {}'), 'subcases', /A33\.90: conditional_on must be one of /],
    ['subcase first owner', SUBCASES, su('A33.90', 'owners = ["T30.6"]', 'owners = [{}]'), 'hash', /A33\.90: the first owner must be a task/],
    ['subcase matrix_sha256', SUBCASES, (t) => t.replace(/(id = "A33\.90"[^]*?)matrix_sha256 = "[0-9a-f]+"/, '$1matrix_sha256 = {}'), 'hash', /A33\.90: matrix_sha256 is \{\}, but the docs\/skyoauth-tasks\.md line of T30\.6/],
  ];
  for (const [name, rel, edit, rule, re] of cases) {
    test(`an inline table as ${name} is a diagnostic, not a crash`, () => {
      expectError(failing(rel, edit), rule, re);
    });
  }

  // The generator's fuzz of the same keys (gen-conformance-registry.test.mjs):
  // smol-toml's tables have no prototype, so an own toString key is an
  // ordinary key there and show() prints the table as JSON.
  for (const value of ['{ toString = 1 }', '{ toString = "x", valueOf = 1 }', '[{ toString = 1 }]']) {
    test(`every key of A24, C07 and A33.90 as ${value}`, () => {
      const cases = [
        ['gates_passed', SCENARIOS, replaceOnce(repoText(SCENARIOS), 'gates_passed = []', `gates_passed = ${value}`)],
        ...valueSwaps(repoText(SCENARIOS), 'scenario', 'A24', value, { entry: ['note'], stage: ['implemented_sha256'] }).map(([l, t]) => [l, SCENARIOS, t]),
        ...valueSwaps(repoText(SCENARIOS), 'scenario', 'C07', value).map(([l, t]) => [l, SCENARIOS, t]),
        ...valueSwaps(repoText(SUBCASES), 'subcase', 'A33.90', value, { stage: ['implemented_sha256'] }).map(([l, t]) => [l, SUBCASES, t]),
      ];
      assert.ok(cases.length >= 40, String(cases.length));
      for (const [label, rel, text] of cases) {
        const res = failing(rel, () => text);
        assert.ok(res.errors.length > 0, label);
        assert.ok(!res.errors.some((e) => e.rule === 'toml'), `${label}\n${dump(res)}`);
        assert.doesNotMatch(dump(res), /\[object /, label);
      }
    });
  }

  // An implemented stage is stamped from its milestone and scope whatever their
  // type: stageStamp() formats each with show(), as a stamp of the value's JSON.
  for (const [name, from, to, m, scope, re] of [
    ['milestone', 'milestone = "M1a"', 'milestone = {}', {}, A24_SCOPE, /A24 \{\}: unknown milestone/],
    ['scope', `scope = "${A24_SCOPE}"`, 'scope = { a = 1 }', 'M1a', { a: 1 }, /A24 M1a: scope must be non-empty table text$/],
  ]) {
    test(`an implemented stage with a table as ${name}`, () => {
      const t = st('A24', 'M1a', from, to)(implementedA24(repoText(SCENARIOS)));
      const res = failing(SCENARIOS, () => t);
      expectError(res, 'stages', re);
      const j = (v) => (typeof v === 'string' ? v : JSON.stringify(v));
      const want = sha256(['A24', j(m), j(scope), A24_HASH].join('\n'));
      expectError(res, 'stages', new RegExp(`: implemented_sha256 is [0-9a-f]{64}, but the stage's \\(id, milestone, scope, matrix_sha256\\) stamps to ${want}; `));
      const r = spawnSync(process.execPath, [SCRIPT, '--root', fixture({ [SCENARIOS]: () => t })], { encoding: 'utf8' });
      assert.equal(r.status, 1, r.stderr);
      assert.doesNotMatch(r.stderr, /internal error/);
    });
  }

  test('the CLI exits 1 for one', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--root', fixture({ [SCENARIOS]: st('A24', 'M1a', 'milestone = "M1a"', 'milestone = {}') })], { encoding: 'utf8' });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /error \[stages\] A24 \{\}: unknown milestone/);
    assert.doesNotMatch(r.stderr, /internal error/);
  });
});

describe('malformed subcases are diagnostics, not crashes', () => {
  const tt = /table_text = .*/.exec(entryBlock(repoText(SUBCASES), 'subcase', 'A33.90'))[0];
  const notCompared = (res) => {
    assert.deepEqual(res.notes, ['table: not compared, because some scenario or subcase fields are invalid']);
    assert.ok(!res.errors.some((e) => e.rule === 'table'), dump(res));
  };
  // Each conditional branch that does not parse table_text still renders it
  // into the parent row; a table there used to crash the table rule (exit 2).
  for (const [name, edit, re] of [
    ['a conditional sub-ID numbered outside .90–.99', (t) => su('A33.90', tt, 'table_text = {}')(t).replaceAll('A33.90', 'A33.50'), /A33\.50: a conditional sub-ID is numbered A33\.90–A33\.99$/],
    ['an unknown conditional_on', (t) => su('A33.90', tt, 'table_text = { a = 1 }')(su('A33.90', 'conditional_on = "back-channel-logout"', 'conditional_on = "magic"')(t)), /A33\.90: conditional_on must be one of /],
  ]) {
    test(`${name} with a table as table_text`, () => {
      const res = failing(SUBCASES, edit);
      expectError(res, 'subcases', re);
      notCompared(res);
    });
  }

  test('the CLI exits 1 for one', () => {
    const root = fixture({ [SUBCASES]: (t) => su('A33.90', tt, 'table_text = {}')(su('A33.90', 'conditional_on = "back-channel-logout"', 'conditional_on = "magic"')(t)) });
    const r = spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /error \[subcases\] A33\.90: conditional_on must be one of /);
    assert.doesNotMatch(r.stderr, /internal error/);
  });

  // annexRange() used to build a regex from the ID or parent.
  for (const [name, id, parent, re] of [
    ['a parent with a regex metacharacter', 'A58.05', 'A5(', /A58\.05: parent must be the registered scenario A58$/],
    ['an ID with a regex metacharacter', 'A5(.05', 'A58', /A5\(\.05: a sub-ID looks like A58\.07$/],
    ['an ID with a regex metacharacter in its number', 'A58.0(', 'A58', /A58\.0\(: a sub-ID looks like A58\.07$/],
  ]) {
    test(`a required sub-ID: ${name}`, () => {
      const root = fixture({ [SUBCASES]: (t) => t + requiredA58(id).replace(`id = "${id}"\nkind = "subcase"\nparent = "A58"`, `id = "${id}"\nkind = "subcase"\nparent = "${parent}"`) });
      expectError(check(root), id === 'A58.05' ? 'subcases' : 'ids', re);
      const r = spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' });
      assert.equal(r.status, 1, r.stderr);
      assert.doesNotMatch(r.stderr, /internal error/);
    });
  }

  test('a required sub-ID under an unregistered parent has no annex range', () => {
    const res = failing(SUBCASES, (t) => t + requiredA58('A58.05').replace('parent = "A58"', 'parent = "A.8"'));
    expectError(res, 'subcases', /A58\.05: required sub-ID, but the note of A\.8 declares no annex range$/);
  });
});

describe('names of Object.prototype members in the specs', () => {
  test('a feature label such as toString is not a feature', () => {
    for (const label of ['toString', 'constructor', '__proto__', 'hasOwnProperty']) {
      assert.equal(parseConditional(`Conditional sub-ID A58.90 (${label}, T32.9): x`).feature, null, label);
      assert.equal(FEATURES[label], undefined, label);
    }
    const res = failing(SUBCASES, su('A58.90', '(ForwardAuth, T32.9)', '(toString, T32.9)'));
    expectError(res, 'subcases', /A58\.90: table_text names feature toString, but conditional_on is forwardauth$/);
  });

  test('a job named constructor has no first milestone', () => {
    assert.equal(JOB_FROM.constructor, undefined);
    assert.equal(JOB_FROM.toString, undefined);
    const res = failing(LAYOUT, (t) => replaceOnce(t, '`typescript/node24`, ', '`typescript/node24`, `constructor`, '));
    expectError(res, 'legs', /job constructor of the layout §1\.1 Leg strings column has no known first milestone \(add it to JOB_FROM\)$/);
  });

  // The env codes of the layout §1.1 Code column are a table without a
  // prototype: a code such as __proto__ is an ordinary code, and an env value
  // such as toString is unknown, not a member of Object.prototype.
  const PROTO = ['__proto__', 'constructor', 'toString'];
  const protoBefore = Object.getOwnPropertyNames(Object.prototype).sort();
  const protoUnchanged = () => {
    assert.deepEqual(Object.getOwnPropertyNames(Object.prototype).sort(), protoBefore);
    assert.equal(Object.getPrototypeOf({}), Object.prototype);
    assert.equal({}.live, undefined);
  };
  const liveCode = (code) => (t) => replaceOnce(t, '| `live` | LV | ', `| \`live\` | ${code} | `);

  for (const code of PROTO) {
    test(`a §1.1 code named ${code} is an ordinary code`, () => {
      // The committed §2 table still shows LV: the only errors are its rows.
      const res = failing(LAYOUT, liveCode(code));
      assert.ok(res.errors.length > 0 && res.errors.every((e) => e.rule === 'table'), dump(res));
      expectError(res, 'table', new RegExp(`row A01 differs .*Expected: \\| A01 \\| C\\+I \\| PG, EK, ${code} \\| `));
      // Rendered with the code, the table passes.
      const root = fixture({ [LAYOUT]: liveCode(code) });
      assert.equal(generateRun(['--root', root], () => {}, () => {}), 0);
      assert.match(read(root, LAYOUT), new RegExp(`^\\| A02 \\| [^|]+ \\| [^|]*${code}`, 'm'));
      expectOk(check(root));
      protoUnchanged();
    });
  }

  test('an env named after an Object.prototype member is an unknown env', () => {
    for (const env of PROTO) {
      const res = failing(SCENARIOS, sc('A24', 'envs = ["pg"]', `envs = ["${env}"]`));
      expectError(res, 'fields', /A24: envs must be a non-empty list of hermetic, pg, envoy-k3s, browser, native-3os, live$/);
      assert.deepEqual(res.notes, ['table: not compared, because some scenario or subcase fields are invalid']);
      protoUnchanged();
    }
  });
});

describe('conditional features belong to their tasks', () => {
  test('a conditional sub-ID owned by another task is reported', () => {
    const res = failing(SUBCASES, su('A33.90', 'owners = ["T30.6"]', 'owners = ["T31.2", "T30.6"]'));
    expectError(res, 'subcases', /A33\.90: conditional_on back-channel-logout is the feature of task T30\.6, but the first owner is T31\.2$/);
  });

  test('two owners: the rule is about the first owner, so the feature task second does not make a sub-ID conditional', () => {
    // table_text still names T30.6, the feature's task: only the order is wrong.
    const second = fixture({ [SUBCASES]: su('A33.90', 'owners = ["T30.6"]', 'owners = ["T31.2", "T30.6"]') });
    expectError(check(second), 'subcases', /subcases\.toml:\d+: error \[subcases\] A33\.90: conditional_on back-channel-logout is the feature of task T30\.6, but the first owner is T31\.2$/);
    const r = spawnSync(process.execPath, [SCRIPT, '--root', second], { encoding: 'utf8' });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /error \[subcases\] A33\.90: conditional_on back-channel-logout is the feature of task T30\.6, but the first owner is T31\.2$/m);
    assert.doesNotMatch(r.stderr, /internal error/);
    // The feature task first and another owner second is accepted.
    expectOk(check(fixture({ [SUBCASES]: su('A33.90', 'owners = ["T30.6"]', 'owners = ["T30.6", "T31.2"]') })));
  });

  test('the committed conditional sub-IDs are owned by their feature tasks', () => {
    const owners = Object.fromEntries(parseStrict(repoText(SUBCASES)).subcase.filter((s) => s.conditional_on).map((s) => [s.id, `${s.conditional_on} ${s.owners[0]}`]));
    assert.deepEqual(owners, { 'A18.90': 'forwardauth T32.9', 'A27.90': 'device-flow T40.6', 'A33.90': 'back-channel-logout T30.6', 'A58.90': 'forwardauth T32.9' });
  });
});

describe('smol-toml and the generator reader', () => {
  test('return the same data for the committed registry files', () => {
    for (const rel of [SCENARIOS, SUBCASES]) {
      const text = repoText(rel);
      assert.deepEqual(plain(parseToml(text, rel)), plain(parseStrict(text)), rel);
    }
  });

  test('return the same data for the layout §3 examples, the waiver date included', () => {
    const blocks = layoutExamples();
    assert.equal(blocks.length, 3);
    for (const b of blocks) assert.deepEqual(plain(parseToml(b)), plain(parseStrict(b)));
    const w = parseStrict(blocks[2]).waiver[0];
    assert.ok(w.expires instanceof TomlDate && w.expires.isDate());
    assert.deepEqual(plain(parseToml(blocks[2]).waiver[0].expires), { date: '2026-12-31' });
  });

  test('dates: leap days, month ends, and the forms only smol-toml accepts', () => {
    for (const d of ['2024-02-29', '2026-12-31', '2026-01-01', '2000-02-29']) {
      const t = `d = ${d}\n`;
      assert.deepEqual(plain(parseToml(t)), plain(parseStrict(t)), d);
      assert.ok(parseToml(t).d instanceof LocalDate);
    }
    for (const d of ['2026-02-29', '2100-02-29', '2026-04-31', '2026-13-01', '2026-00-10', '2026-01-00']) assert.throws(() => parseToml(`d = ${d}\n`), /invalid date/, d);
    for (const d of ['2026-12-31T00:00:00', '2026-12-31T00:00:00Z', '2026-12-31 00:00:00', '2026-12-31t00:00:00']) assert.throws(() => parseToml(`d = ${d}\n`), /only local dates/, d);
  });

  // smol-toml stops at its own depth limit (1000); the subset reader at 64.
  // Either way the check exits 1, as the generator does, never 2.
  test('deep nesting: both readers agree up to 64 levels, and beyond it the check reports a toml error', () => {
    const deep = (n) => `x = ${'['.repeat(n)}1${']'.repeat(n)}\n`;
    assert.deepEqual(plain(parseToml(deep(64))), plain(parseStrict(deep(64))));
    for (const [n, re] of [
      [65, /^error \[toml\] tests\/conformance\/scenarios\.toml:\d+: arrays and inline tables nest deeper than 64 levels \(outside the TOML subset that gen-conformance-registry\.mjs reads\)$/],
      [10000, /^tests\/conformance\/scenarios\.toml:\d+: error \[toml\] not valid TOML: /],
    ]) {
      const root = fixture({ [SCENARIOS]: (t) => replaceOnce(t, 'gates_passed = []', `gates_passed = []\n${deep(n).trimEnd()}`) });
      expectOnly(check(root), 'toml', re);
      const r = spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' });
      assert.equal(r.status, 1, r.stderr);
      assert.doesNotMatch(r.stderr, /internal error|RangeError/);
      const g = spawnSync(process.execPath, [join(dirname(SCRIPT), 'gen-conformance-registry.mjs'), '--root', root, '--check'], { encoding: 'utf8' });
      assert.equal(g.status, 1, g.stderr);
    }
  });

  test('plain()', () => {
    assert.deepEqual(plain({ a: [1, 'x', { d: new LocalDate('2026-12-31') }], b: parseStrict('d = 2026-12-31').d, c: null, e: true }), {
      a: [1, 'x', { d: { date: '2026-12-31' } }],
      b: { date: '2026-12-31' },
      c: null,
      e: true,
    });
  });

  const python = spawnSync('python3', ['-c', 'import tomllib'], { encoding: 'utf8' });
  test('and Python tomllib', { skip: python.status === 0 ? false : 'python3 with tomllib (3.11+) is not installed' }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'check-registry-py-'));
    roots.push(dir);
    const texts = [repoText(SCENARIOS), repoText(SUBCASES), ...layoutExamples()];
    texts.forEach((t, i) => writeFileSync(join(dir, `${i}.toml`), t));
    const py = [
      'import datetime, json, sys, tomllib',
      'def p(v):',
      '    if isinstance(v, datetime.datetime) or isinstance(v, datetime.time): raise SystemExit("unexpected date-time")',
      '    if isinstance(v, datetime.date): return {"date": v.isoformat()}',
      '    if isinstance(v, list): return [p(x) for x in v]',
      '    if isinstance(v, dict): return {k: p(x) for k, x in v.items()}',
      '    return v',
      'print(json.dumps([p(tomllib.load(open(f, "rb"))) for f in sys.argv[1:]]))',
    ].join('\n');
    const r = spawnSync('python3', ['-I', '-c', py, ...texts.map((_, i) => join(dir, `${i}.toml`))], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), texts.map((t) => plain(parseToml(t))));
    // tomllib rejects the date that smol-toml rolls over.
    writeFileSync(join(dir, 'bad.toml'), 'd = 2026-02-30\n');
    assert.notEqual(spawnSync('python3', ['-I', '-c', py, join(dir, 'bad.toml')], { encoding: 'utf8' }).status, 0);
  });
});
