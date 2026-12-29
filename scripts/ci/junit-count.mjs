#!/usr/bin/env node
// The number of scenario tests that ran in a scenario job's JUnit report,
// read with the conformance reporter's own reader and test naming (readJUnit,
// testId and testInfo in report-conformance.mjs), for the "Report scenario
// count" step of each scenario leg job in ci.yml.
//
//   node scripts/ci/junit-count.mjs FILE
//
// Prints the number of <testcase> elements in FILE that are scenario tests
// (a<NN>_pos_… or a<NN>_neg_…) and not skipped, and exits 0: helper, harness
// and demo tests are not counted. Exits 1, with an ::error:: line on stderr,
// when FILE is missing or not a regular file, is larger than the reporter
// reads (MAX_BYTES), is not a JUnit report the reporter accepts (invalid or
// truncated XML, an unknown element, a suite-level failure), or holds no
// scenario test that ran: a header such as <testsuites tests="14"/> counts
// nothing, only the testcases do. The leg would then have no evidence the
// reporter could use, so the job that wrote the report fails instead of the
// informational report. Exits 2 on a usage error.

import { readFileSync, realpathSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { InputError, MAX_BYTES, readJUnit, testId, testInfo } from './report-conformance.mjs';

// Whether a testcase is a scenario test that ran: a well-formed scenario
// name (layout §3), as the reporter reads it, and not skipped.
const ranScenario = ({ classname, name, status }) => status !== 'skipped' && Boolean(testInfo(testId('nextest', classname, name))?.entry);

// The scenario tests that ran in the report at `path`, or a reason it has
// none usable.
export function countJUnit(path) {
  let stat;
  try {
    stat = statSync(path);
  } catch {
    return { error: `no JUnit report found at ${path}` };
  }
  if (!stat.isFile()) return { error: `${path} is not a regular file` };
  if (stat.size > MAX_BYTES['junit.xml']) return { error: `${path}: ${stat.size} bytes, more than the ${MAX_BYTES['junit.xml']} the reporter reads` };
  let cases;
  try {
    cases = readJUnit(readFileSync(path, 'utf8'));
  } catch (ex) {
    if (!(ex instanceof InputError)) throw ex;
    return { error: `${path}: malformed JUnit: ${ex.message}` };
  }
  const count = cases.filter(ranScenario).length;
  if (count === 0) return { error: `${path} holds no scenario test that ran (${cases.length} testcase(s) in all)` };
  return { count };
}

const isMain = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  const args = process.argv.slice(2);
  if (args.length !== 1) {
    console.error('usage: node scripts/ci/junit-count.mjs FILE');
    process.exitCode = 2;
  } else {
    const res = countJUnit(args[0]);
    if (res.error !== undefined) {
      console.error(`::error::${res.error}`);
      process.exitCode = 1;
    } else console.log(res.count);
  }
}
