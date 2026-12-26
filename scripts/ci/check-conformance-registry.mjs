#!/usr/bin/env node
// Static part of check-conformance-registry (docs/testing/conformance-layout.md
// §3). It needs no build, so CI runs it on every change, docs-only ones
// included.
//
//   node scripts/ci/check-conformance-registry.mjs [--root DIR] [--require-history]
//
// Rules (each error names its rule):
//   toml      Every registry file parses with smol-toml (pinned in
//             scripts/ci/package.json) and with the subset reader of
//             gen-conformance-registry.mjs, and both return the same data.
//   fields    Known keys only, each with the right type.
//   ids       The A rows of tasks §8 equal the registry scenario IDs, and the C
//             rows of design §2 equal the contract IDs: no gaps, duplicates or
//             extras.
//   order     Scenario, contract and subcase IDs increase in file order.
//   hash      Every matrix_sha256 is the SHA-256 of its source line (layout §3).
//   owners    Every owner is a task ID of the tasks doc.
//   stages    Stage milestones are known and increase, so the last stage holds
//             the entry's full milestone; "full row" is the scope of a
//             single-stage entry only. An implemented stage lists tests and
//             carries the implemented_sha256 stamp of its (id, milestone,
//             scope, matrix_sha256); a planned stage carries none. No
//             stage lists a test twice, and no test ID holds a control
//             character, a line break or whitespace other than single inner
//             spaces (a nextest ID holds no space at all).
//   legs      Every leg is a §1.1 leg string, its env is one of the entry's
//             envs, its job exists at the stage's milestone (JOB_FROM), and
//             every env has a leg in some stage.
//   gates     Every scenario or required-subcase stage of a milestone in
//             gates_passed is implemented (layout §3 Gates; the reporter part
//             of that rule is not here). Conditional subcases are skipped
//             until a release manifest selects their feature.
//   table     The layout §2 table and its counts sentences equal the ones
//             rendered from the registry (gen-conformance-registry.mjs renders
//             both; this check imports that code).
//   subcases  Subcase parent, conditional_on and table_text agree. Conditional
//             sub-IDs are numbered .90-.99 and the annex holds exactly the
//             conditional sub-IDs that the committed §2 table names; a required
//             sub-ID lies in the annex range its parent's note declares (such
//             as "A58.01–A58.89", within .01-.89).
//   fixtures  Each tests/conformance/fixtures directory not starting with "_"
//             names a registered scenario, and each of its case files has the
//             layout §1.3 envelope. JSON Schema validation is not implemented:
//             any file under tests/conformance/schema fails the check.
//   waivers   tests/conformance/waivers.toml (optional): every waiver has all
//             fields; commit is a 40-hex SHA on origin/main; test is registered
//             and leg is one of its stages' legs; expires is a TOML date.
//   gate-pr   (--gate-pr only) scenarios.toml parses at the merge-base with
//             origin/main and at HEAD. The gate PR is one commit on that
//             merge-base and changes only the gates_passed line (no other
//             path, and not the mode or type of scenarios.toml).
//
// The commit check needs the full history and origin/main. Without them it is
// skipped with a note, unless --require-history is given (CI): that probes
// the history up front and makes its absence an error, waivers or not.
//
//   node scripts/ci/check-conformance-registry.mjs [--root DIR] [--require-history]
//        [--job JOB] --nextest-list FILE... [--libtest-list PKG/TARGET=FILE...]
//
// With a test list, the check also runs the resolution part of layout §3 (a
// code job runs it, since the list needs a build; scenarios-pg in ci.yml).
// --nextest-list takes the JSON of `cargo nextest list --message-format json`
// (CI); --libtest-list the text of `cargo test -p PKG --test TARGET -- --list`
// (a local fallback that reads only the plain list, which does not mark
// #[ignore]d tests, so that is not checked, with a note). Both may be
// repeated. On every implemented stage, and on every planned stage that
// lists tests (partial tests, which count for nothing in the report; their
// errors name the stage "planned stage, partial test"):
//   resolve   Each test ID names a test of the list: its package and target
//             (nextest binary) are listed, the test is in that binary's list,
//             and it is neither #[ignore]d nor filtered out; a binary that
//             nextest skipped (status skipped or skipped-default-filter)
//             lists no test, so its tests fail. vitest and
//             Playwright IDs, and (implemented stages only) the legs of jobs
//             that report with those runners or with no decided runner, are
//             not resolvable yet (layout §6 "Still open", item 5): an error,
//             not a skip.
//   same-job  Each test is produced (TEST_JOBS in report-conformance.mjs) by
//             the job of one of the stage's legs.
//   pos-neg   Each test is a pos/neg test of the stage's own entry (partial
//             tests included, so no other test can pad a planned stage's
//             list), and (implemented stages only) each job among the legs
//             produces at least one pos and one neg test.
// And on the list:
//   orphans   Each listed test whose last path segment matches a\d\d_ is in
//             some stage's tests (any stage, planned ones included).
//   list      Each list is well-formed (a mismatching filter-match has a
//             string reason) and lists at least one test or a skipped
//             binary; no nextest binary is listed twice.
//
// --job JOB is the per-job mode (layout §6 "Still open", item 8): the lists
// are JOB's own, built on its runners, and the check resolves against them
// the stage tests that JOB produces (TEST_JOBS) for a stage with a leg of
// JOB, and only those. Each list is
// checked on its own, so lists of the same binary from several runners (one
// per architecture or OS) may be given together, and every one of them must
// hold each of JOB's stage tests: a test of JOB whose package or target a
// list lacks is an error, never skipped. A list may hold only binaries that
// JOB produces (rule list). The stage tests of other jobs are not resolved in
// this mode, and a note says how many: the run without --job (scenarios-pg,
// whose list holds every scenario target but those of OWN_LIST_JOBS, below)
// resolves them.
// Every other rule (same-job, pos-neg, orphans, and the static part) is the
// same as without --job.
//
// OWN_LIST_JOBS are the jobs whose test targets leave the all-jobs list:
// `test = false` keeps such a target out of every default build and list
// (`recovery_offline` of skyoauth-operator, whose tests need the
// recovery-offline chain's artifacts and fail without them), so the run
// without --job cannot resolve their tests. That run skips the stage tests
// produced only by such jobs, with a note that counts them, and each such
// job resolves them in its own --job run, which fails the job; the
// workflow self-test (report-conformance.test.mjs) checks that each runs
// it and is required through ci-passed.
//
// The test-ID, resolution and list messages quote each test ID, binary and
// package name as a JSON string, and formatError escapes any control
// character or line separator left in any message, so an error is one line
// and a name cannot start a workflow command (::error::) in the CI log.
//
//   node scripts/ci/check-conformance-registry.mjs [--root DIR] --gate-pr
//
// --gate-pr checks a gate PR (layout §3 Gates) instead: the root must be a
// full checkout of the PR head (HEAD) with origin/main. The judged commit is
// the merge-base of HEAD with origin/main. When gates_passed at HEAD adds a
// milestone to the one at the merge-base, it requires (rule gate-pr) that HEAD
// is a single commit whose only parent is that merge-base, and that its diff
// changes nothing but the gates_passed line of scenarios.toml, which stays at
// the same line. It then runs
// the whole check above on the specs and tests/conformance AS OF THE
// MERGE-BASE, with HEAD's gates_passed, so every stage of each gated
// milestone must be implemented, with a valid stamp, at the merge-base (rule
// gates). When gates_passed does not grow, the PR is not a gate PR and
// nothing is checked. When scenarios.toml at the merge-base or at HEAD is not
// valid TOML, whether it grows cannot be told, and that is an error (rule
// gate-pr). On success stdout ends with `merge_base=<sha>` and
// `reporter_milestones=<added milestones but M0>`, for the gate job's
// report-conformance.mjs --commit <merge_base> --require-milestone <M> runs.
// M0 has no stages; ADR ratification and the doc checks gate it, not the
// reporter.
//
// Errors exit 1. Usage and internal errors exit 2.

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { parse as parseStrict, TomlDate } from 'smol-toml';

import {
  annexRange,
  checkNamedSubcases,
  DESIGN,
  FEATURE_TASK,
  FEATURES,
  findCounts,
  findTable,
  FULL_ROW,
  idRows,
  isConditionalNumber,
  JOB_FROM,
  LAYERS,
  LAYOUT,
  LocalDate,
  MILESTONES,
  parseConditional,
  parseEnvironments,
  parseToml,
  renderCounts,
  renderTable,
  rowConditionals,
  SCENARIOS,
  section,
  sha256,
  show,
  SpecError,
  stageStamp,
  STATUSES,
  SUBCASES,
  TABLE_HEADER,
  TASKS,
  taskLines,
} from './gen-conformance-registry.mjs';
// An import cycle, on purpose: report-conformance.mjs imports this module
// too, and TEST_JOBS (through testInfo) stays in the reporter so that the two
// cannot disagree on which job produces a test. The cycle is harmless because
// neither module uses the other's bindings at load time: their top levels
// only define functions and constants, and the bindings are read only inside
// functions (run(), checkResolution(), the reporter's judge()), which run
// after both modules have been evaluated, whichever one is loaded first.
// Keep it that way: no top-level statement of either module may read an
// import from the other (check-conformance-registry.test.mjs loads each
// module first in a fresh process to pin this).
import { jobOf, runnerOf, TEST_JOBS, testId, testInfo } from './report-conformance.mjs';

export const WAIVERS = 'tests/conformance/waivers.toml';
export const FIXTURES = 'tests/conformance/fixtures';
export const SCHEMAS = 'tests/conformance/schema';
const MAIN = 'refs/remotes/origin/main';
// The jobs whose targets the run without --job does not list (header).
export const OWN_LIST_JOBS = ['recovery-offline'];

// ---------------------------------------------------------------------------
// Diagnostics

export class Report {
  constructor() {
    this.errors = [];
    this.notes = [];
  }
  error(file, line, rule, msg) {
    this.errors.push({ file, line, rule, msg });
  }
  note(msg) {
    this.notes.push(msg);
  }
}

// A string from a test list or a registry file, quoted for a message: JSON
// string syntax, which escapes line breaks and C0 controls, plus \u escapes
// for DEL, the C1 controls (NEL among them) and U+2028/2029. So no value can
// start a new output line, which a CI log could read as a workflow command
// such as ::error.
const UNSAFE_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;
const escapeUnsafe = (s) => s.replace(UNSAFE_CHARS, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
export const q = (v) => escapeUnsafe(JSON.stringify(String(v)));
// Any JSON value, quoted the same way (`missing` when there is none).
const qv = (v) => (v === undefined ? 'missing' : escapeUnsafe(JSON.stringify(v)));

// One line per error: a backstop that escapes any control character or line
// separator that reached a message unquoted.
export function formatError(d) {
  const loc = d.file ? (d.line ? `${d.file}:${d.line}: ` : `${d.file}: `) : '';
  return escapeUnsafe(`${loc}error [${d.rule}] ${d.msg}`);
}

// ---------------------------------------------------------------------------
// TOML

// Plain data for comparing the two readers: a date becomes { date: text }.
// The subset reader accepts local dates only (no date-times or times), so a
// TomlDate that reaches this comparison against a LocalDate is a local date.
export function plain(v) {
  if (v instanceof TomlDate) return { date: v.toISOString() };
  if (v instanceof LocalDate) return { date: v.text };
  if (Array.isArray(v)) return v.map(plain);
  if (v !== null && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)]));
  return v;
}

// Parses a registry file with smol-toml and with the generator's reader.
// Returns the smol-toml data, or null after reporting an error.
export function load(text, rel, report) {
  let data;
  try {
    data = parseStrict(text);
  } catch (ex) {
    report.error(rel, ex.line, 'toml', `not valid TOML: ${String(ex.message).split('\n')[0]}`);
    return null;
  }
  let subset;
  try {
    subset = parseToml(text, rel);
  } catch (ex) {
    if (!(ex instanceof SpecError)) throw ex;
    report.error(null, null, 'toml', `${ex.message} (outside the TOML subset that gen-conformance-registry.mjs reads)`);
    return null;
  }
  if (JSON.stringify(plain(data)) !== JSON.stringify(plain(subset))) {
    report.error(rel, null, 'toml', 'smol-toml and the gen-conformance-registry.mjs reader return different data');
    return null;
  }
  return data;
}

// 1-based lines of a registry file's [[table]] headers: an entry by ID
// ("A24"), a stage by ID and milestone ("A24/M1a"), a waiver by index
// ("waiver/0"). Keys before the first header are not located.
export function locate(text) {
  const at = new Map();
  let table = '';
  let header;
  let id = '';
  let waivers = 0;
  text.split('\n').forEach((line, i) => {
    const h = /^\[\[([a-z.]+)\]\]/.exec(line);
    if (h) {
      table = h[1];
      header = i + 1;
      if (table === 'waiver') at.set(`waiver/${waivers++}`, header);
      return;
    }
    const m = /^(id|milestone) = "([^"]*)"/.exec(line);
    if (!m || !table) return;
    const stage = table.endsWith('.stage');
    if (m[1] === 'id' && !stage) id = m[2];
    const key = m[1] === 'id' ? id : `${id}/${m[2]}`;
    if ((m[1] === 'milestone') === stage && !at.has(key)) at.set(key, header);
  });
  return at;
}

// ---------------------------------------------------------------------------
// Field types

const isText = (v) => typeof v === 'string' && v !== '';
const isCell = (v) => isText(v) && !/[|\n]/.test(v);
const isList = (v, ok) => Array.isArray(v) && v.length > 0 && v.every(ok);
const isCount = (v) => Number.isSafeInteger(v) && v > 0;
// A test ID holds no control character and no whitespace but the plain space,
// and that only inside it: the vitest and Playwright titles (provisional,
// layout §6 "Still open", item 5) hold spaces, a nextest ID none.
const isTestId = (v) => !/[\u0000-\u001f\u007f-\u009f]|[^\S ]|^ | $|  /.test(v) && !(v.startsWith('nextest:') && v.includes(' '));

const COLUMNS = ['layers', 'envs', 'harness', 'owners', 'positive', 'negative'];
const KEYS = {
  scenario: ['id', 'kind', ...COLUMNS, 'note', 'matrix_sha256', 'stage'],
  contract: ['id', 'kind', 'covered_by', 'matrix_sha256'],
  subcase: ['id', 'kind', 'parent', 'conditional_on', 'table_text', ...COLUMNS, 'matrix_sha256', 'stage'],
  stage: ['milestone', 'scope', 'legs', 'status', 'implemented_sha256', 'tests'],
  waiver: ['commit', 'test', 'leg', 'run_id', 'run_attempt', 'reason', 'expires'],
};

function unknownKeys(obj, allowed, err) {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) err(`unknown field ${k}`);
}

// The layout §2 columns of a scenario or subcase entry. Text ends up in a
// Markdown table cell, so it holds no "|" or line break.
function columnsValid(e, codes, err) {
  let ok = true;
  const bad = (msg) => {
    err(msg);
    ok = false;
  };
  if (!isList(e.layers, (l) => Object.values(LAYERS).includes(l))) bad(`layers must be a non-empty list of ${Object.values(LAYERS).join(', ')}`);
  if (!isList(e.envs, (v) => Object.values(codes).includes(v))) bad(`envs must be a non-empty list of ${Object.values(codes).join(', ')}`);
  if (!isList(e.harness, isCell)) bad('harness must be a non-empty list of table text');
  if (!isList(e.owners, isCell)) bad('owners must be a non-empty list of task IDs');
  for (const k of ['positive', 'negative']) if (!isCell(e[k])) bad(`${k} must be non-empty table text`);
  if (e.note !== undefined && !isCell(e.note)) bad('note must be non-empty table text when present');
  if (!isList(e.stage, (s) => s !== null && typeof s === 'object' && !Array.isArray(s))) bad('needs at least one stage');
  return ok;
}

// ---------------------------------------------------------------------------
// Rules on one scenario or subcase entry with valid columns

function checkStages(e, stageErr) {
  const n = e.stage.length;
  e.stage.forEach((s, i) => {
    const se = (msg) => stageErr(s.milestone, `${show(e.id)} ${show(s.milestone)}: ${msg}`);
    unknownKeys(s, KEYS.stage, se);
    if (!MILESTONES.includes(s.milestone)) se(`unknown milestone (known: ${MILESTONES.join(', ')})`);
    else if (i > 0 && MILESTONES.indexOf(s.milestone) <= MILESTONES.indexOf(e.stage[i - 1].milestone)) se('stage milestones must increase, so that the last stage is the full milestone');
    if (!isCell(s.scope)) se('scope must be non-empty table text');
    else if ((s.scope === FULL_ROW) !== (n === 1)) se(`scope "${FULL_ROW}" is the scope of a single-stage entry, and only of one`);
    if (!STATUSES.includes(s.status)) se(`status must be one of ${STATUSES.join(', ')}`);
    if (!isList(s.legs, isText)) se('legs must be a non-empty list of leg strings');
    else if (new Set(s.legs).size !== s.legs.length) se('legs lists a leg twice');
    if (!Array.isArray(s.tests) || !s.tests.every(isText)) se('tests must be a list of test IDs');
    else {
      for (const t of s.tests) if (!isTestId(t)) se(`test ID ${q(t)} holds a control character, a line break or whitespace other than single inner spaces (none at all in a nextest ID)`);
      const twice = s.tests.find((t, i) => s.tests.indexOf(t) !== i);
      if (twice !== undefined) se(`tests lists a test twice: ${q(twice)}`);
    }
    if (s.status === 'implemented') {
      if (!(s.tests?.length > 0)) se('an implemented stage must list its tests');
      const want = stageStamp(e.id, s.milestone, s.scope, e.matrix_sha256);
      if (s.implemented_sha256 !== want) {
        se(
          `implemented_sha256 is ${s.implemented_sha256 === undefined ? 'missing' : show(s.implemented_sha256)}, but the stage's (id, milestone, scope, matrix_sha256) stamps to ${want}; ` +
            'a changed scope, milestone or spec row needs review: set status = "planned" or re-stamp the stage',
        );
      }
    } else if (s.implemented_sha256 !== undefined) se('implemented_sha256 is only for an implemented stage');
  });
}

function checkLegs(e, catalogue, stageErr, err) {
  const used = new Set();
  for (const s of e.stage) {
    if (!Array.isArray(s.legs)) continue;
    // An unknown milestone is the stages rule's error; it has no jobs to check.
    const at = MILESTONES.indexOf(s.milestone);
    for (const leg of s.legs) {
      const c = catalogue.get(leg);
      if (!c) stageErr(s.milestone, `${show(e.id)} ${show(s.milestone)}: leg ${JSON.stringify(leg)} is not in the layout §1.1 Leg strings column`);
      else if (!e.envs.includes(c.env)) stageErr(s.milestone, `${show(e.id)} ${show(s.milestone)}: leg "${leg}" runs in job ${c.job} of env ${c.env}, which is not one of envs`);
      else if (at >= 0 && MILESTONES.indexOf(JOB_FROM[c.job]) > at) stageErr(s.milestone, `${show(e.id)} ${s.milestone}: leg "${leg}" runs in job ${c.job}, which exists only from ${JOB_FROM[c.job]}`);
      else used.add(c.env);
    }
  }
  for (const env of e.envs) if (!used.has(env)) err(`${show(e.id)}: env ${env} has no leg in any stage`);
}

// IDs of `entries` must strictly increase in file order.
function checkOrder(entries, file, at, report) {
  for (let i = 1; i < entries.length; i++) {
    // A non-string ID is the ids rule's error; it has no order.
    if (typeof entries[i].id !== 'string' || typeof entries[i - 1].id !== 'string') continue;
    if (!(entries[i].id > entries[i - 1].id)) report.error(file, at.get(entries[i].id), 'order', `${entries[i].id} follows ${entries[i - 1].id}: IDs must increase`);
  }
}

// ---------------------------------------------------------------------------
// Fixtures (layout §1.3)

const CONSUMERS = ['service', 'rust-client', 'ts-client', 'backend-verifier'];

function checkFixtures(root, scenarioIds, subcaseIds, report) {
  const schemas = join(root, SCHEMAS);
  if (existsSync(schemas) && readdirSync(schemas).length) {
    report.error(SCHEMAS, null, 'fixtures', 'JSON Schema validation of fixtures is not implemented yet; the PR that adds the first schema must add it to this check');
  }
  const dir = join(root, FIXTURES);
  if (!existsSync(dir)) return 0;
  let files = 0;
  for (const name of readdirSync(dir).sort()) {
    if (name.startsWith('_')) continue;
    const rel = `${FIXTURES}/${name}`;
    const id = /^a\d\d$/.test(name) ? name.toUpperCase() : null;
    if (!statSync(join(dir, name)).isDirectory() || !id || !scenarioIds.has(id)) {
      report.error(rel, null, 'fixtures', 'every entry not starting with "_" must be a directory named after a registered scenario, such as a61');
      continue;
    }
    const cases = new Set();
    for (const f of readdirSync(join(dir, name)).sort()) {
      const frel = `${rel}/${f}`;
      if (!f.endsWith('.json') || !statSync(join(dir, name, f)).isFile()) {
        report.error(frel, null, 'fixtures', 'a scenario fixture directory holds only .json case files');
        continue;
      }
      files++;
      let c;
      try {
        c = JSON.parse(readFileSync(join(dir, name, f), 'utf8'));
      } catch (ex) {
        report.error(frel, null, 'fixtures', `not valid JSON: ${ex.message}`);
        continue;
      }
      const bad = (msg) => report.error(frel, null, 'fixtures', msg);
      if (c === null || typeof c !== 'object' || Array.isArray(c)) {
        bad('a fixture is a JSON object');
        continue;
      }
      if (!isCount(c.fixture_version)) bad('fixture_version must be a positive integer');
      if (!isText(c.kind)) bad('kind must be a non-empty string');
      if (c.scenario !== id) bad(`scenario must be ${id}, the directory's scenario`);
      if (typeof c.case !== 'string' || !/^[a-z0-9_]+$/.test(c.case)) bad('case must match ^[a-z0-9_]+$');
      else if (cases.has(c.case)) bad(`case ${c.case} is not unique within ${id}`);
      else cases.add(c.case);
      if (c.polarity !== 'pos' && c.polarity !== 'neg') bad('polarity must be pos or neg');
      if (!isList(c.consumers, (x) => CONSUMERS.includes(x)) || new Set(c.consumers).size !== c.consumers.length) bad(`consumers must be distinct values of ${CONSUMERS.join(', ')}`);
      for (const k of ['input', 'expected']) if (c[k] === null || typeof c[k] !== 'object') bad(`${k} must be an object`);
      if (c.subcase !== undefined && (c.subcase?.slice?.(0, 3) !== id || !subcaseIds.has(c.subcase))) bad(`subcase must be a registered sub-ID of ${id}`);
    }
  }
  return files;
}

// ---------------------------------------------------------------------------
// Waivers

// The variables that point git at another repository than the one it finds
// from -C (a git hook or `git rebase --exec` exports some of them), or that
// change the history it sees there (another shallow file, grafts, replace
// objects). With an inherited GIT_DIR, a plain directory would pass as a
// checkout of that repository, and with GIT_SHALLOW_FILE naming a missing
// file a shallow clone would pass as complete, so every git run here drops
// the inherited values of all of them. GIT_GRAFT_FILE is then set again, to
// NO_GRAFTS: without it git reads the grafts in .git/info/grafts (in the
// repository itself), which give a commit other parents wherever git reads
// it, such as the gate commit's parent or the history of origin/main, and
// which --no-replace-objects does not turn off. Replace refs
// (refs/replace/*, in the repository itself) would swap one object for
// another in the same way, so every git run here also passes
// --no-replace-objects. A commit-graph file (.git/objects/info/commit-graph
// or commit-graphs/, in the repository itself) gives a commit the parents it
// lists wherever git walks to it, whatever the commit object says, and
// neither of those turns it off, so every git run here also passes
// -c core.commitGraph=false (which wins over the repository's configuration
// and an inherited GIT_CONFIG_COUNT or GIT_CONFIG_PARAMETERS). That does not
// win over GIT_TEST_COMMIT_GRAPH (1, true or yes turns the commit-graph on
// whatever the configuration says), and the other GIT_TEST_* variables of
// git's own test suite change what git reads in other ways, so every git run
// here also drops the inherited value of every variable that starts with
// GIT_TEST_.
export const GIT_LOCATION = ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_NAMESPACE', 'GIT_PREFIX', 'GIT_CEILING_DIRECTORIES', 'GIT_SHALLOW_FILE', 'GIT_GRAFT_FILE', 'GIT_REPLACE_REF_BASE', 'GIT_NO_REPLACE_OBJECTS'];
// Whether git runs here without the inherited value of the variable `key`.
const dropped = (key) => GIT_LOCATION.includes(key) || key.startsWith('GIT_TEST_');
// The graft file git is pointed at: a path that does not exist, so git reads
// no grafts (an existing empty file such as /dev/null would do as well, but
// git then warns that grafts are deprecated on every run).
export const NO_GRAFTS = '/nonexistent/skyoauth-no-grafts';

// `git --no-replace-objects -c core.commitGraph=false -C root ...args`, run
// without GIT_LOCATION and GIT_TEST_*, and with GIT_GRAFT_FILE=NO_GRAFTS;
// `options` (encoding, maxBuffer) are passed to spawnSync.
export function gitIn(root, options = {}) {
  const env = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !dropped(k))), GIT_GRAFT_FILE: NO_GRAFTS };
  return (...args) => spawnSync('git', ['--no-replace-objects', '-c', 'core.commitGraph=false', '-C', root, ...args], { encoding: 'utf8', ...options, env });
}

// Whether origin/main's full history is available in `root`: { onMain(sha) }
// or { reason } when it is not.
export function history(root) {
  const git = gitIn(root);
  const top = git('rev-parse', '--show-toplevel');
  if (top.status !== 0 || realpathSync(top.stdout.trim()) !== realpathSync(root)) return { reason: 'the root is not a git checkout' };
  if (git('rev-parse', '--is-shallow-repository').stdout.trim() !== 'false') return { reason: 'the checkout is shallow' };
  if (git('rev-parse', '--verify', '--quiet', `${MAIN}^{commit}`).status !== 0) return { reason: `there is no ${MAIN}` };
  return {
    onMain: (sha) => {
      const r = git('merge-base', '--is-ancestor', sha, MAIN);
      return r.status === 0 ? 'yes' : r.status === 1 ? 'no' : 'unknown';
    },
  };
}

// `hist` is history(root) when --require-history probed it, else null.
export function checkWaivers(doc, at, stagesByTest, root, requireHistory, hist, report) {
  const bad = (i, msg) => report.error(WAIVERS, at.get(`waiver/${i}`), 'waivers', msg);
  unknownKeys(doc, ['waiver'], (msg) => report.error(WAIVERS, null, 'fields', msg));
  const waivers = doc.waiver ?? [];
  if (!Array.isArray(waivers)) {
    report.error(WAIVERS, null, 'fields', 'waiver must be an array of tables ([[waiver]])');
    return 0;
  }
  waivers.forEach((w, i) => {
    unknownKeys(w, KEYS.waiver, (msg) => bad(i, msg));
    for (const k of KEYS.waiver) if (w[k] === undefined) bad(i, `missing required field ${k}`);
    if (w.commit !== undefined && !(typeof w.commit === 'string' && /^[0-9a-f]{40}$/.test(w.commit))) bad(i, 'commit must be a full 40-character lowercase hex SHA');
    else if (w.commit !== undefined) {
      hist ??= history(root);
      if (hist.onMain) {
        const on = hist.onMain(w.commit);
        if (on === 'no') bad(i, `commit ${w.commit} is not on main (not an ancestor of origin/main)`);
        else if (on === 'unknown') bad(i, `commit ${w.commit} is not in this repository's history`);
      }
    }
    if (w.test !== undefined) {
      const stages = typeof w.test === 'string' ? stagesByTest.get(w.test) : undefined;
      if (!stages) bad(i, `test ${JSON.stringify(w.test)} is not registered in any stage's tests`);
      else if (w.leg !== undefined && !stages.some((s) => s.legs.includes(w.leg))) bad(i, `leg ${JSON.stringify(w.leg)} is not a leg of a stage that lists ${w.test}`);
    }
    for (const k of ['run_id', 'run_attempt']) if (w[k] !== undefined && !isCount(w[k])) bad(i, `${k} must be a positive integer`);
    if (w.reason !== undefined && !isText(w.reason)) bad(i, 'reason must be a non-empty string');
    // A date-time or time never gets here: the toml rule rejects it.
    if (w.expires !== undefined && !(w.expires instanceof TomlDate)) bad(i, 'expires must be a TOML local date such as 2026-12-31');
  });
  if (waivers.length && hist && !hist.onMain && !requireHistory) report.note(`waivers: commit reachability not checked: ${hist.reason}`);
  return waivers.length;
}

// ---------------------------------------------------------------------------
// Resolution part (layout §3): test lists

// A test list: Map from nextest binary ID (`<package>` for a lib,
// `<package>::<target>` for an integration test target, `<package>::bin/<name>`
// for a bin) to { pkg, source, status, tests }, where tests maps each test
// name to { ignored, filter }: ignored is true, false or null (unknown, for a
// libtest list), filter is null or the reason nextest's filter left it out.
export class ListError extends Error {}

// The status of a binary in the nextest list: only a listed one lists tests.
const SUITE_STATUSES = ['listed', 'skipped', 'skipped-default-filter'];

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

// The JSON of `cargo nextest list --message-format json`. Throws ListError.
export function parseNextestList(text) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (ex) {
    throw new ListError(`not valid JSON: ${ex.message}`);
  }
  if (!isObject(doc) || !isObject(doc['rust-suites'])) throw new ListError('not the JSON of cargo nextest list --message-format json: no "rust-suites" object');
  const binaries = new Map();
  for (const [key, s] of Object.entries(doc['rust-suites'])) {
    const where = `rust-suites ${q(key)}`;
    if (!isObject(s)) throw new ListError(`${where} is not an object`);
    const pkg = s['package-name'];
    if (s['binary-id'] !== key) throw new ListError(`${where}: binary-id is ${qv(s['binary-id'])}, not its key`);
    if (!isText(pkg) || !(key === pkg || key.startsWith(`${pkg}::`))) throw new ListError(`${where}: package-name ${qv(pkg)} does not name the package of the binary`);
    // nextest 0.9.151 writes "skipped-default-filter" for a binary that a
    // profile's default-filter leaves out entirely; it lists no tests, like
    // "skipped", so a stage test in it does not resolve.
    if (!SUITE_STATUSES.includes(s.status)) throw new ListError(`${where}: status must be one of ${SUITE_STATUSES.map((x) => `"${x}"`).join(', ')}, not ${qv(s.status)}`);
    if (!isObject(s.testcases)) throw new ListError(`${where}: testcases is not an object`);
    const tests = new Map();
    for (const [name, c] of Object.entries(s.testcases)) {
      const fm = c?.['filter-match'];
      if (!isObject(c) || typeof c.ignored !== 'boolean' || !isObject(fm) || (fm.status !== 'matches' && fm.status !== 'mismatch')) {
        throw new ListError(`${where}: test ${q(name)} needs a boolean "ignored" and a "filter-match" with status "matches" or "mismatch"`);
      }
      // A mismatch names its reason ("ignored", "default-filter", ...).
      if (fm.status === 'mismatch' && !isText(fm.reason)) throw new ListError(`${where}: test ${q(name)}: a "filter-match" with status "mismatch" needs a non-empty string "reason"`);
      tests.set(name, { ignored: c.ignored, filter: fm.status === 'matches' ? null : fm.reason });
    }
    binaries.set(key, { pkg, status: s.status, tests });
  }
  return binaries;
}

// The text of `cargo test -p PKG --test TARGET -- --list`: one `<name>: test`
// line per test (benchmarks are skipped), and libtest's `N tests, M
// benchmarks` footer. libtest does not mark #[ignore]d tests in it, so their
// ignored is null. Throws ListError.
export function parseLibtestList(text, pkg, target) {
  const tests = new Map();
  text.split('\n').forEach((raw, i) => {
    const line = raw.replace(/\r$/, '');
    if (line === '' || /^\d+ tests?, \d+ benchmarks?$/.test(line) || /: benchmark$/.test(line)) return;
    const m = /^(\S(?:.*\S)?): test$/.exec(line);
    if (!m) throw new ListError(`line ${i + 1} is not "<test name>: test": ${q(line.slice(0, 200))}`);
    tests.set(m[1], { ignored: null, filter: null });
  });
  return new Map([[`${pkg}::${target}`, { pkg, status: 'listed', tests }]]);
}

const LIBTEST_SPEC = /^([A-Za-z0-9_-]+)\/([A-Za-z0-9_-]+)=(.+)$/s;

// Reads the list of `spec` ({ kind: 'nextest' | 'libtest', file, text, pkg,
// target }), reporting its list errors: its binaries, each with its source,
// or null when it cannot be read or lists nothing.
function readList(spec, report) {
  let got;
  try {
    got = spec.kind === 'nextest' ? parseNextestList(spec.text) : parseLibtestList(spec.text, spec.pkg, spec.target);
  } catch (ex) {
    if (!(ex instanceof ListError)) throw ex;
    report.error(spec.file, null, 'list', `${spec.kind === 'nextest' ? 'nextest' : 'libtest'} list: ${escapeUnsafe(ex.message)}`);
    return null;
  }
  // A list whose binaries were all skipped is not empty: the stage tests in
  // them fail to resolve, each with the binary's status.
  const count = [...got.values()].reduce((n, b) => n + b.tests.size, 0);
  if (!count && ![...got.values()].some((b) => b.status !== 'listed')) {
    report.error(spec.file, null, 'list', 'the test list lists no tests: was it built from the right packages and targets?');
    return null;
  }
  return new Map([...got].map(([id, b]) => [id, { ...b, source: spec.file }]));
}

// Reads the lists of `specs` into listings ([{ file, binaries }]), reporting
// list errors: one listing merged from every list (a binary in one list
// only; its file is null), or, `apart` (the per-job mode), one listing per
// list. Returns null when no list could be read.
function readLists(specs, report, apart = false) {
  const merged = new Map();
  const listings = [];
  for (const spec of specs) {
    const got = readList(spec, report);
    if (!got) continue;
    listings.push({ file: spec.file, binaries: got });
    for (const [id, b] of apart ? [] : got) {
      if (merged.has(id)) report.error(spec.file, null, 'list', `binary ${q(id)} is also in ${merged.get(id).source}; give each binary in one list only`);
      else merged.set(id, b);
    }
    if (spec.kind === 'libtest') report.note(`resolution: the libtest list ${spec.file} cannot show #[ignore], so its tests are not checked for it (CI uses --nextest-list)`);
  }
  if (!listings.length) return null;
  return apart ? listings : [{ file: null, binaries: merged }];
}

// The rules resolve, same-job, pos-neg and orphans (header). `listings` are
// readLists' listings; `stages` holds { e, s, planned, err } for each
// implemented stage, and each planned stage that lists tests, with valid
// columns, where err(rule, msg) reports against the stage; `registered` holds
// every test ID of every stage. With `forJob` (the per-job mode) only the
// stage tests that job produces are resolved, against every listing, and each
// listing may hold only binaries of that job. Without `forJob`, the stage
// tests that only OWN_LIST_JOBS produce are left to those jobs. Returns {
// listed, mine, others, own }: the number of listed tests, of stage tests
// resolved, of those left to other jobs (per-job mode only) and of those
// left to OWN_LIST_JOBS (without `forJob` only).
function checkResolution(listings, stages, registered, report, forJob = null) {
  const lookup = (binaries, info) => {
    const packages = [...new Set([...binaries.values()].map((b) => b.pkg))].sort();
    const id = info.target === '' ? info.pkg : `${info.pkg}::${info.target}`;
    const b = binaries.get(id);
    if (!b) {
      if (!packages.includes(info.pkg)) return `its package ${q(info.pkg)} is not in the test list (which lists ${packages.map(q).join(', ')}); list it in the job that produces the test`;
      const targets = [...binaries.keys()].filter((k) => binaries.get(k).pkg === info.pkg).map((k) => (k === info.pkg ? '(lib)' : k.slice(info.pkg.length + 2)));
      return `its target ${info.target === '' ? '(lib)' : q(info.target)} of ${q(info.pkg)} is not in the test list (listed targets of ${q(info.pkg)}: ${targets.map((x) => (x === '(lib)' ? x : q(x))).join(', ')})`;
    }
    if (b.status !== 'listed') return `its binary ${q(id)} was not listed (status ${b.status})`;
    const name = info.id.slice(`nextest:${info.pkg}/${info.target === '' ? '' : `${info.target}/`}`.length);
    const t = b.tests.get(name);
    if (!t) return `it is not in the test list of ${q(id)} (${b.source})`;
    if (t.ignored === true) return `it is #[ignore]d (${b.source}), so its job never runs it`;
    if (t.filter !== null) return `it is filtered out of the list of ${q(id)} (${q(t.filter)}), so its job does not run it`;
    return null;
  };
  const mine = new Set();
  const others = new Set();
  const own = new Set();
  for (const { e, s, planned, err } of stages) {
    const jobs = [...new Set(s.legs.filter(isText).map(jobOf))];
    // A planned stage's partial tests need not cover its legs, so only the
    // tests it lists are checked (resolve, same-job, own entry), not its
    // legs' runners or a pos and a neg per job.
    for (const job of planned ? [] : jobs) {
      const runner = runnerOf(job);
      if (runner === null) err('resolve', `job ${job} has no decided runner (layout §6 "Still open", item 5), so the tests of its legs cannot be resolved`);
      else if (runner !== 'nextest') err('resolve', `job ${job} reports ${runner} tests, whose test IDs are provisional (layout §6 "Still open", item 5): the tests-exist check cannot resolve them yet`);
    }
    const valid = [];
    for (const t of s.tests) {
      const info = testInfo(t);
      if (!info) {
        err('resolve', `${q(t)} is not a test ID such as nextest:<package>/<target>/<path>`);
        continue;
      }
      if (info.entry !== e.id) err('pos-neg', `${q(t)} is not a pos/neg scenario test of ${e.id}`);
      else valid.push(info);
      if (!info.jobs.some((j) => jobs.includes(j))) {
        err('same-job', `${q(t)} is produced by ${info.jobs.length ? `job ${info.jobs.join(', ')}` : 'no job'} (TEST_JOBS), not by the job of a leg of this stage (${jobs.join(', ')})`);
      }
      if (info.runner !== 'nextest') {
        err('resolve', `${q(t)}: ${info.runner} test IDs are provisional (layout §6 "Still open", item 5); the tests-exist check cannot resolve them yet`);
        continue;
      }
      // As the reporter pairs a test with a leg: the job produces the test and
      // has a leg of this stage.
      if (forJob !== null && !(info.jobs.includes(forJob) && jobs.includes(forJob))) {
        others.add(t);
        continue;
      }
      if (forJob === null && info.jobs.length && info.jobs.every((j) => OWN_LIST_JOBS.includes(j))) {
        own.add(t);
        continue;
      }
      mine.add(t);
      for (const { file, binaries } of listings) {
        const why = lookup(binaries, info);
        if (why) err('resolve', `${q(t)}: ${forJob === null ? '' : `in ${file}: `}${why}`);
      }
    }
    for (const job of planned ? [] : jobs) {
      for (const pol of ['pos', 'neg']) {
        if (!valid.some((x) => x.polarity === pol && x.jobs.includes(job))) err('pos-neg', `job ${job} produces no ${pol} test of this stage`);
      }
    }
  }
  let listed = 0;
  for (const { binaries } of listings) {
    for (const [bin, b] of binaries) {
      // The jobs that produce the binary's tests, read as a test of it.
      const producedBy = testInfo(testId('nextest', bin, 'x'))?.jobs ?? [];
      if (forJob !== null && !producedBy.includes(forJob)) {
        report.error(b.source, null, 'list', `binary ${q(bin)} is produced by ${producedBy.length ? `job ${producedBy.join(', ')}` : 'no job'} (TEST_JOBS), not by job ${forJob}; a --job list holds only that job's binaries`);
      }
      for (const name of b.tests.keys()) {
        listed++;
        const id = testId('nextest', bin, name);
        if (testInfo(id)?.like && !registered.has(id)) report.error(b.source, null, 'orphans', `${q(id)} is a listed scenario-named test (a\\d\\d_) that no stage lists in its tests`);
      }
    }
  }
  return { listed, mine: mine.size, others: others.size, own: own.size };
}

// ---------------------------------------------------------------------------
// The check

const readMaybe = (root, rel) => (existsSync(join(root, rel)) ? readFileSync(join(root, rel), 'utf8') : null);

// Returns { errors, notes, summary }. `hist`, when given, is the history()
// that waiver commits are checked against instead of root's (--gate-pr
// checks a copy of the merge-base's files against the repository's).
// `lists`, when given, are the test lists of the resolution part:
// [{ kind: 'nextest', file, text }] or [{ kind: 'libtest', file, text, pkg,
// target }], where `file` names the list in errors. `job`, when given with
// `lists`, selects the per-job mode (header): the lists are that job's own.
export function checkRegistry(root, { requireHistory = false, hist: given = null, lists = null, job = null } = {}) {
  const report = new Report();
  const done = (summary = null) => ({ errors: report.errors, notes: report.notes, summary });
  // CI asks for the history whether or not a waiver needs it, so a checkout
  // that lost it (fetch-depth) fails before the first waiver lands.
  const hist = given ?? (requireHistory ? history(root) : null);
  if (hist && !hist.onMain) report.error(null, null, 'waivers', `--require-history: cannot check waiver commits against origin/main: ${hist.reason} (CI checks out with fetch-depth: 0)`);
  const texts = {};
  for (const rel of [TASKS, DESIGN, LAYOUT, SCENARIOS, SUBCASES]) {
    texts[rel] = readMaybe(root, rel);
    if (texts[rel] === null) report.error(rel, null, 'fields', 'not found');
  }
  // A missing file stops the check; a history error does not.
  if (Object.values(texts).includes(null)) return done();

  // Spec side: leg catalogue, task lines, §8 and §2 rows, the §2 table. A spec
  // that cannot be read at all stops the check after these errors.
  const spec = (rule, read) => {
    try {
      return read();
    } catch (ex) {
      if (!(ex instanceof SpecError)) throw ex;
      report.error(null, null, rule, ex.message);
      return null;
    }
  };
  const specErrors = [];
  const env = spec('legs', () => parseEnvironments(texts[LAYOUT], specErrors));
  for (const msg of specErrors) report.error(null, null, 'legs', msg);
  const a = spec('ids', () => idRows(section(texts[TASKS], TASKS, '8.'), TASKS, 'A\\d\\d', 'scenario'));
  const c = spec('ids', () => idRows(section(texts[DESIGN], DESIGN, '2.'), DESIGN, 'C\\d\\d', 'contract'));
  const table = spec('table', () => findTable(texts[LAYOUT]));
  if (!env || !a || !c || !table) return done();
  const { codes, catalogue } = env;
  const counts = findCounts(texts[LAYOUT], table);
  for (const msg of [...a.errors, ...c.errors]) report.error(null, null, 'ids', msg);
  const tasksById = taskLines(texts[TASKS]);

  const reg = load(texts[SCENARIOS], SCENARIOS, report);
  const sub = load(texts[SUBCASES], SUBCASES, report);
  const waiverText = readMaybe(root, WAIVERS);
  const wdoc = waiverText === null ? null : load(waiverText, WAIVERS, report);
  if (!reg || !sub) return done();
  const at = locate(texts[SCENARIOS]);
  const subAt = locate(texts[SUBCASES]);

  // scenarios.toml: gates_passed and [[scenario]] entries of two kinds.
  unknownKeys(reg, ['gates_passed', 'scenario'], (msg) => report.error(SCENARIOS, null, 'fields', msg));
  if (!Array.isArray(reg.gates_passed) || !reg.gates_passed.every((g) => MILESTONES.includes(g)) || new Set(reg.gates_passed).size !== reg.gates_passed.length) {
    report.error(SCENARIOS, null, 'fields', `gates_passed must be a list of distinct milestones (${MILESTONES.join(', ')})`);
  }
  const gates = Array.isArray(reg.gates_passed) ? reg.gates_passed.filter((g) => MILESTONES.includes(g)) : [];
  const all = Array.isArray(reg.scenario) ? reg.scenario : [];
  if (!Array.isArray(reg.scenario)) report.error(SCENARIOS, null, 'fields', 'scenario must be an array of tables ([[scenario]])');
  const ofKind = (kind, re) =>
    all.filter((e) => {
      if (e.kind !== kind) return false;
      if (typeof e.id === 'string' && re.test(e.id)) return true;
      report.error(SCENARIOS, at.get(e.id), 'ids', `${JSON.stringify(e.id)}: a ${kind} ID looks like ${kind === 'scenario' ? 'A24' : 'C07'}`);
      return false;
    });
  for (const e of all) if (e.kind !== 'scenario' && e.kind !== 'contract') report.error(SCENARIOS, at.get(e.id), 'fields', `${show(e.id)}: kind must be scenario or contract`);
  const scenarios = ofKind('scenario', /^A\d\d$/);
  const contracts = ofKind('contract', /^C\d\d$/);

  // ids, order, hash against the spec rows.
  const matchRows = (entries, rows, specFile, what) => {
    const byRow = new Map(rows.map((r) => [r.id, r]));
    const seen = new Set();
    for (const e of entries) {
      if (seen.has(e.id)) report.error(SCENARIOS, null, 'ids', `${e.id} is registered more than once`);
      seen.add(e.id);
      const r = byRow.get(e.id);
      if (!r) report.error(SCENARIOS, at.get(e.id), 'ids', `${e.id} is not a ${what} row of ${specFile}`);
      else if (e.matrix_sha256 !== sha256(r.line)) {
        report.error(SCENARIOS, at.get(e.id), 'hash', `${e.id}: matrix_sha256 is ${show(e.matrix_sha256)}, but ${specFile}:${r.n} hashes to ${sha256(r.line)}; review the entry and run the generator`);
      }
    }
    for (const r of rows) if (!seen.has(r.id)) report.error(specFile, r.n, 'ids', `${what} ${r.id} has no registry entry in ${SCENARIOS}`);
  };
  matchRows(scenarios, a.rows, TASKS, 'tasks §8 scenario');
  matchRows(contracts, c.rows, DESIGN, 'design §2 contract');
  checkOrder(scenarios, SCENARIOS, at, report);
  checkOrder(contracts, SCENARIOS, at, report);

  // Contracts.
  const scenarioIds = new Set(scenarios.map((e) => e.id));
  for (const e of contracts) {
    unknownKeys(e, KEYS.contract, (msg) => report.error(SCENARIOS, at.get(e.id), 'fields', `${e.id}: ${msg}`));
    if (!isList(e.covered_by, (id) => scenarioIds.has(id))) report.error(SCENARIOS, at.get(e.id), 'fields', `${e.id}: covered_by must be a non-empty list of registered scenarios`);
  }

  // Scenario and subcase entries: columns, owners, stages, legs.
  let rendered = true;
  const stagesByTest = new Map();
  const resolved = [];
  const checkEntry = (e, file, where, keys) => {
    const id = show(e.id);
    const err = (msg) => report.error(file, where.get(e.id), 'fields', msg);
    unknownKeys(e, keys, (msg) => err(`${id}: ${msg}`));
    if (!columnsValid(e, codes, (msg) => err(`${id}: ${msg}`))) {
      rendered = false;
      return;
    }
    for (const o of e.owners) if (!tasksById.has(o)) report.error(file, where.get(e.id), 'owners', `${id}: owner ${o} is not a task in ${TASKS}`);
    const r = annexRange(e.id, e.note);
    if (r && (r.from < 1 || r.to > 89 || r.from > r.to)) report.error(file, where.get(e.id), 'subcases', `${id}: annex range ${r.text} must lie within ${id}.01–${id}.89`);
    const stageErr = (rule) => (m, msg) => report.error(file, where.get(`${id}/${show(m)}`) ?? where.get(e.id), rule, msg);
    checkStages(e, stageErr('stages'));
    checkLegs(e, catalogue, stageErr('legs'), (msg) => report.error(file, where.get(e.id), 'legs', msg));
    // Layout §3 Release: a conditional sub-ID is required only when the release
    // manifest lists its feature as shipped. No manifest exists yet, so its
    // stages join the gate once one selects their feature.
    // A scenario is always gated, even with a stray conditional_on key.
    const gated = keys !== KEYS.subcase || e.conditional_on === undefined;
    for (const s of e.stage) {
      if (gated && gates.includes(s.milestone) && s.status !== 'implemented') stageErr('gates')(s.milestone, `${id} ${s.milestone}: gates_passed lists ${s.milestone}, but this stage is ${show(s.status)}, not implemented`);
      for (const t of Array.isArray(s.tests) ? s.tests : []) stagesByTest.set(t, [...(stagesByTest.get(t) ?? []), { legs: Array.isArray(s.legs) ? s.legs : [] }]);
      // The stages rule reports tests or legs of the wrong type. A planned
      // stage with tests = [] has nothing to resolve.
      if ((s.status === 'implemented' || s.status === 'planned') && isList(s.tests, isText) && Array.isArray(s.legs)) {
        const planned = s.status === 'planned';
        const where = `${id} ${show(s.milestone)}${planned ? ' (planned stage, partial test)' : ''}`;
        resolved.push({ e, s, planned, err: (rule, msg) => stageErr(rule)(s.milestone, `${where}: ${msg}`) });
      }
    }
  };
  for (const e of scenarios) checkEntry(e, SCENARIOS, at, KEYS.scenario);

  // subcases.toml.
  unknownKeys(sub, ['subcase'], (msg) => report.error(SUBCASES, null, 'fields', msg));
  const subs = Array.isArray(sub.subcase) ? sub.subcase : [];
  if (sub.subcase !== undefined && !Array.isArray(sub.subcase)) report.error(SUBCASES, null, 'fields', 'subcase must be an array of tables ([[subcase]])');
  for (const s of subs) {
    const err = (rule, msg) => report.error(SUBCASES, subAt.get(s.id), rule, `${show(s.id)}: ${msg}`);
    if (s.kind !== 'subcase') err('fields', 'kind must be subcase');
    if (typeof s.id !== 'string' || !/^A\d\d\.\d\d$/.test(s.id)) err('ids', 'a sub-ID looks like A58.07');
    else if (s.parent !== s.id.slice(0, 3) || !scenarioIds.has(s.parent)) err('subcases', `parent must be the registered scenario ${s.id.slice(0, 3)}`);
    const owner = Array.isArray(s.owners) ? s.owners[0] : undefined;
    if (owner === undefined || !tasksById.has(owner)) err('hash', 'the first owner must be a task, whose tasks.md line matrix_sha256 hashes');
    else if (s.matrix_sha256 !== sha256(tasksById.get(owner))) err('hash', `matrix_sha256 is ${show(s.matrix_sha256)}, but the ${TASKS} line of ${owner} hashes to ${sha256(tasksById.get(owner))}; review the entry and run the generator`);
    const parent = scenarios.find((e) => e.id === s.parent);
    // A conditional sub-ID's table_text ends its parent's §2 row, whatever else
    // is wrong with the entry, so the table is rendered only from table text.
    if (s.conditional_on !== undefined && !isCell(s.table_text)) rendered = false;
    if (s.conditional_on === undefined) {
      if (s.table_text !== undefined) err('subcases', 'table_text is only for a conditional sub-ID');
      const r = annexRange(s.parent, parent?.note);
      const n = Number(show(s.id).slice(4));
      if (!r) err('subcases', `required sub-ID, but the note of ${show(s.parent)} declares no annex range`);
      else if (n < r.from || n > r.to) err('subcases', `required sub-ID is outside the annex range ${r.text} that the note of ${show(s.parent)} declares`);
    } else if (typeof s.id === 'string' && !isConditionalNumber(s.id)) {
      err('subcases', `a conditional sub-ID is numbered ${show(s.parent)}.90–${show(s.parent)}.99`);
    } else if (!Object.values(FEATURES).includes(s.conditional_on)) {
      err('subcases', `conditional_on must be one of ${Object.values(FEATURES).join(', ')}`);
    } else {
      // Only the feature's own task can declare a sub-ID conditional (and so
      // keep it out of the gates).
      if (owner !== FEATURE_TASK[s.conditional_on]) err('subcases', `conditional_on ${s.conditional_on} is the feature of task ${FEATURE_TASK[s.conditional_on]}, but the first owner is ${show(owner)}`);
      const t = isCell(s.table_text) ? parseConditional(s.table_text) : null;
      if (!t) {
        err('subcases', `table_text must be a "Conditional sub-ID ${show(s.id)} (<feature>, Txx.y): ..." sentence`);
        rendered = false;
      } else {
        if (t.id !== null && t.id !== s.id) err('subcases', `table_text names ${t.id}`);
        if (t.feature !== s.conditional_on) err('subcases', `table_text names feature ${t.feature ?? t.label}, but conditional_on is ${s.conditional_on}`);
        if (t.task !== owner) err('subcases', `table_text names ${t.task}, but the first owner is ${show(owner)}`);
      }
    }
    checkEntry(s, SUBCASES, subAt, KEYS.subcase);
  }
  checkOrder(subs, SUBCASES, subAt, report);
  const named = [];
  table.lines.slice(TABLE_HEADER.length).forEach((line) => named.push(...rowConditionals(line, line.slice(2, 5))));
  const namedErrors = [];
  checkNamedSubcases(named, subs, namedErrors);
  for (const msg of namedErrors) report.error(null, null, 'subcases', msg);

  // The §2 table and counts, rendered from the registry.
  if (rendered) {
    const want = renderTable(scenarios, subs, codes);
    for (let i = 0; i < Math.max(want.length, table.lines.length); i++) {
      if (want[i] === table.lines[i]) continue;
      const row = /^\| (A\d\d) \|/.exec(want[i] ?? table.lines[i]);
      const msg =
        want[i] === undefined
          ? 'the §2 table has a row that the registry does not render'
          : `the §2 table ${row ? `row ${row[1]}` : 'header'} differs from the one rendered from the registry; run node scripts/ci/gen-conformance-registry.mjs. Expected: ${want[i]}`;
      report.error(LAYOUT, table.first + i, 'table', msg);
    }
    const sentences = renderCounts(scenarios);
    if (!counts) report.error(LAYOUT, null, 'table', `the counts sentences after the §2 table are missing; expected: ${sentences}`);
    else if (counts.text !== sentences) report.error(LAYOUT, counts.n, 'table', `the counts sentences differ from the registry; expected: ${sentences}`);
  } else {
    report.note('table: not compared, because some scenario or subcase fields are invalid');
  }

  const fixtures = checkFixtures(root, scenarioIds, new Set(subs.map((s) => s.id)), report);
  const waivers = wdoc ? checkWaivers(wdoc, locate(waiverText), stagesByTest, root, requireHistory, hist, report) : 0;
  const summary = `${scenarios.length} scenarios, ${contracts.length} contracts, ${subs.length} subcases, ${fixtures} fixtures, ${waivers} waivers`;
  if (!lists) return done(summary);
  const listings = readLists(lists, report, job !== null);
  if (!listings) return done(summary);
  const { listed, mine, others, own } = checkResolution(listings, resolved, new Set(stagesByTest.keys()), report, job);
  if (job !== null) {
    if (others) report.note(`resolution: ${others} stage tests of other jobs than ${job} are not resolved by its lists (the all-jobs run of scenarios-pg resolves them, and the own run of each of OWN_LIST_JOBS its own)`);
    return done(`${summary}; resolution for job ${job}: ${mine} stage tests against each of ${listings.length} lists (${listed} listed tests)`);
  }
  if (own) report.note(`resolution: ${own} stage tests of ${OWN_LIST_JOBS.join(', ')} are not resolved here: their targets (test = false) leave this list, and each such job's own --job run resolves them`);
  const tests = (xs) => xs.reduce((n, x) => n + x.s.tests.length, 0);
  const impl = resolved.filter((x) => !x.planned);
  const part = resolved.filter((x) => x.planned);
  const partial = part.length ? ` and ${tests(part)} partial tests of ${part.length} planned stages` : '';
  return done(`${summary}; resolution: ${tests(impl)} tests of ${impl.length} implemented stages${partial} against ${listed} listed tests`);
}

// ---------------------------------------------------------------------------
// Gate PRs (layout §3 Gates)

// What the registry check reads, copied from the merge-base: the three specs
// and tests/conformance (registry, waivers, fixtures, schemas).
const GATE_PATHS = [TASKS, DESIGN, LAYOUT, 'tests/conformance'];
// The generator writes gates_passed on one line (at most 7 short milestones),
// as `gates_passed = [` and `]` around quoted strings separated by ", ". Only
// a line of exactly that form is the gates_passed line: any other form of it
// (several lines, a comment after it, other spacing, trailing whitespace or a
// CR, literal 'strings', backslash escapes) is a change outside it.
const GATES_LINE = /^gates_passed = \[(?:"[^"\\]*"(?:, "[^"\\]*")*)?\]$/;

// The milestone strings of gates_passed in a scenarios.toml text, or [] when
// there is no file or it has no such list (the registry check reports what
// is wrong). A text that is not valid TOML throws: whether gates_passed grows
// cannot be told from it, so the caller fails closed.
function gatesOf(text) {
  const g = text === null ? undefined : parseStrict(text).gates_passed;
  return Array.isArray(g) ? g.filter((x) => typeof x === 'string') : [];
}

// Returns { errors, notes, mergeBase, added, reporter }: the merge-base of
// HEAD with origin/main (null if there is none), the milestones HEAD's
// gates_passed adds to the merge-base's, and those of them that the reporter
// must show passed on the merge-base (every known one but M0).
export function checkGatePr(root) {
  const report = new Report();
  const out = { errors: report.errors, notes: report.notes, mergeBase: null, added: [], reporter: [] };
  const err = (msg, file = null, line = null) => report.error(file, line, 'gate-pr', msg);
  const hist = history(root);
  if (!hist.onMain) {
    err(`--gate-pr: cannot find the merge-base with origin/main: ${hist.reason} (the gate job checks out the PR head with fetch-depth: 0)`);
    return out;
  }
  const gitAs = { utf8: gitIn(root, { maxBuffer: 1 << 30 }), buffer: gitIn(root, { encoding: 'buffer', maxBuffer: 1 << 30 }) };
  const git = (args, encoding = 'utf8') => gitAs[encoding](...args);
  const ok = (args) => {
    const r = git(args);
    if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
    return r.stdout;
  };
  const head = ok(['rev-parse', '--verify', 'HEAD^{commit}']).trim();
  const mbr = git(['merge-base', MAIN, head]);
  if (mbr.status === 1) {
    err(`HEAD ${head} has no merge-base with origin/main`);
    return out;
  }
  if (mbr.status !== 0) throw new Error(`git merge-base: ${mbr.stderr}`);
  const mb = mbr.stdout.trim();
  out.mergeBase = mb;
  // The blob `object` (an id, or `<rev>:<path>`), or null if there is none.
  const blob = (object) => {
    const r = git(['cat-file', 'blob', object], 'buffer');
    return r.status === 0 ? r.stdout : null;
  };
  const baseText = blob(`${mb}:${SCENARIOS}`)?.toString('utf8') ?? null;
  const headText = blob(`${head}:${SCENARIOS}`)?.toString('utf8') ?? null;
  // A side that does not parse could hide a grown gates_passed: fail closed
  // instead of calling the PR "not a gate PR".
  const gates = (text, where) => {
    try {
      return gatesOf(text);
    } catch (ex) {
      err(`${SCENARIOS} at ${where} is not valid TOML: ${String(ex?.message).split('\n')[0]}; --gate-pr cannot tell whether gates_passed grows`, SCENARIOS, ex?.line ?? null);
      return null;
    }
  };
  const before = gates(baseText, `the merge-base ${mb}`);
  const after = gates(headText, `HEAD ${head}`);
  if (before === null || after === null) return out;
  out.added = [...new Set(after.filter((g) => !before.includes(g)))];
  // A PR that only drops milestones (a revocation) is an ordinary reviewed
  // PR, not a gate PR: nothing here applies to it.
  if (!out.added.length) {
    report.note(`gate-pr: gates_passed at HEAD adds no milestone to the merge-base ${mb}; not a gate PR`);
    return out;
  }
  out.reporter = out.added.filter((m) => MILESTONES.includes(m) && m !== 'M0');

  // One commit, on the merge-base.
  const parents = ok(['rev-list', '--parents', '-n', '1', head]).trim().split(' ').slice(1);
  if (parents.length !== 1 || parents[0] !== mb) {
    err(`HEAD ${head} is not a single commit on top of the merge-base ${mb} with origin/main (its parents: ${parents.join(', ')}); a gate PR is one commit on the main commit it certifies`);
  }
  // Its diff: the gates_passed line of scenarios.toml and nothing else. The
  // raw tree diff lists every path whose entry differs, content, mode or type
  // (a rename or copy is a deletion and an addition, with --no-renames; a
  // submodule's gitlink even if .gitmodules says `ignore = all`); for
  // scenarios.toml, the text comparison below covers only the content, so its
  // mode (and with it its type) must not change either.
  const raw = ok(['diff-tree', '-r', '-z', '--raw', '--no-renames', '--ignore-submodules=none', mb, head]).split('\0');
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const [from, to] = raw[i].slice(1).split(' ');
    const p = raw[i + 1];
    if (p !== SCENARIOS) err(`the gate PR changes ${p}; it may change only the gates_passed line of ${SCENARIOS}`);
    else if (from !== to) err(`the gate PR changes the mode of ${SCENARIOS} from ${from} to ${to}; a gate PR changes only its gates_passed line`);
  }
  const lines = (text) => (text ?? '').split('\n');
  const at = (ls) => ls.findIndex((l) => GATES_LINE.test(l));
  const [b, h] = [lines(baseText), lines(headText)];
  const [bi, hi] = [at(b), at(h)];
  const rest = (ls, i) => ls.filter((_, j) => j !== i);
  const [br, hr] = [rest(b, bi), rest(h, hi)];
  const k = Array.from({ length: Math.max(br.length, hr.length) }, (_, j) => j).find((j) => br[j] !== hr[j]);
  // The gates_passed line stays where it is: with the rest of the file the
  // same line for line, a line at another index than at the merge-base has
  // moved, which is a change outside it.
  if (k !== undefined || bi < 0 || hi < 0 || bi !== hi) {
    // The first changed line of HEAD's file, counting its gates_passed line
    // (for a moved one, the first line where the two files differ).
    const line = k !== undefined ? (hi >= 0 && k >= hi ? k + 2 : k + 1) : bi >= 0 && hi >= 0 ? Math.min(bi, hi) + 1 : Math.max(hi, 0) + 1;
    err('the gate PR changes this file outside the gates_passed line; a gate PR changes only that line', SCENARIOS, line);
  }
  // A gate PR only adds milestones: it may not also revoke one.
  const dropped = [...new Set(before.filter((g) => !after.includes(g)))];
  if (dropped.length) err(`the gate PR removes ${dropped.join(', ')} from gates_passed; a gate PR only adds milestones (a revocation is an ordinary reviewed PR, which --gate-pr does not check)`, SCENARIOS, hi >= 0 ? hi + 1 : null);

  // The registry check on the merge-base's files with HEAD's gates_passed.
  if (bi >= 0 && hi >= 0) {
    const dir = mkdtempSync(join(tmpdir(), 'gate-pr-'));
    try {
      // `<mode> <type> <object>\t<path>`: the path is all after the first
      // tab (it may hold more), and the contents are read by object id.
      for (const entry of ok(['ls-tree', '-r', '-z', mb, '--', ...GATE_PATHS]).split('\0').filter(Boolean)) {
        const tab = entry.indexOf('\t');
        const [, type, object] = entry.slice(0, tab).split(' ');
        const rel = entry.slice(tab + 1);
        if (type !== 'blob') continue;
        mkdirSync(dirname(join(dir, rel)), { recursive: true });
        writeFileSync(join(dir, rel), blob(object));
      }
      b[bi] = h[hi];
      writeFileSync(join(dir, SCENARIOS), b.join('\n'));
      const res = checkRegistry(dir, { hist });
      report.note(`gate-pr: registry checked at the merge-base ${mb}, with the gates_passed of HEAD`);
      report.notes.push(...res.notes);
      report.errors.push(...res.errors);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  if (out.added.includes('M0')) report.note('gate-pr: M0 has no stages: ADR ratification and the doc checks gate it, not the reporter');
  return out;
}

function runGatePr(root, log, logErr) {
  const r = checkGatePr(root);
  for (const n of r.notes) log(`note: ${n}`);
  for (const e of r.errors) logErr(formatError(e));
  if (r.errors.length) {
    logErr(`check-conformance-registry --gate-pr: ${r.errors.length} error(s)`);
    return 1;
  }
  log(`check-conformance-registry --gate-pr: OK (${r.added.length ? `adds ${r.added.join(', ')}; judged commit: the merge-base ${r.mergeBase}` : 'not a gate PR'})`);
  log(`merge_base=${r.mergeBase}`);
  log(`reporter_milestones=${r.reporter.join(' ')}`);
  return 0;
}

export const USAGE = 'usage: check-conformance-registry.mjs [--root DIR] [--require-history] [--gate-pr] [--job JOB] [--nextest-list FILE]... [--libtest-list PKG/TARGET=FILE]...';

export function run(argv, log = console.log, logErr = console.error) {
  let root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
  let requireHistory = false;
  let gatePr = false;
  let job = null;
  const specs = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--require-history') requireHistory = true;
    else if (argv[i] === '--gate-pr') gatePr = true;
    else if (argv[i] === '--root' && argv[i + 1]) root = resolve(argv[++i]);
    else if (argv[i] === '--job' && job === null && argv[i + 1]) job = argv[++i];
    else if (argv[i] === '--nextest-list' && argv[i + 1]) specs.push({ kind: 'nextest', file: argv[++i] });
    else if (argv[i] === '--libtest-list' && LIBTEST_SPEC.test(argv[i + 1] ?? '')) {
      const [, pkg, target, file] = LIBTEST_SPEC.exec(argv[++i]);
      specs.push({ kind: 'libtest', file, pkg, target });
    } else {
      logErr(USAGE);
      return 2;
    }
  }
  // --gate-pr checks the merge-base's registry, which no test list of this
  // checkout's build describes.
  if (gatePr && specs.length) {
    logErr(`${USAGE}\n--gate-pr takes no test list`);
    return 2;
  }
  // --job names a job that produces tests (TEST_JOBS) and needs its lists.
  if (job !== null && !TEST_JOBS.some((x) => x[3].includes(job))) {
    logErr(`${USAGE}\n--job ${job}: not a job that produces tests (TEST_JOBS in report-conformance.mjs)`);
    return 2;
  }
  if (job !== null && (gatePr || !specs.length)) {
    logErr(`${USAGE}\n--job takes at least one test list, and not --gate-pr`);
    return 2;
  }
  // --gate-pr always needs the history; --require-history adds nothing to it.
  if (gatePr) return runGatePr(root, log, logErr);
  // A list that cannot be read is a usage error; one that is read but
  // malformed is a check error (rule list).
  for (const spec of specs) {
    try {
      spec.text = readFileSync(spec.file, 'utf8');
    } catch (ex) {
      logErr(`check-conformance-registry: cannot read the test list ${spec.file}: ${ex.message}`);
      return 2;
    }
  }
  const { errors, notes, summary } = checkRegistry(root, { requireHistory, lists: specs.length ? specs : null, job });
  for (const n of notes) log(`note: ${n}`);
  for (const e of errors) logErr(formatError(e));
  if (errors.length) {
    logErr(`check-conformance-registry: ${errors.length} error(s)`);
    return 1;
  }
  log(`check-conformance-registry: OK (${summary})`);
  return 0;
}

const isMain = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  try {
    process.exitCode = run(process.argv.slice(2));
  } catch (ex) {
    console.error(`internal error: ${ex.stack ?? ex}`);
    process.exitCode = 2;
  }
}
