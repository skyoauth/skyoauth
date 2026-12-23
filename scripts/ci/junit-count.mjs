#!/usr/bin/env node
// The number of testcases in a scenario job's JUnit report, read with the
// conformance reporter's own reader (readJUnit in report-conformance.mjs),
// for the "Report scenario count" step of each scenario leg job in ci.yml.
//
//   node scripts/ci/junit-count.mjs FILE
//
// Prints the number of <testcase> elements in FILE and exits 0. Exits 1,
// with an ::error:: line on stderr, when FILE is missing or not a regular
// file, is larger than the reporter reads (MAX_BYTES), is not a JUnit report
// the reporter accepts (invalid or truncated XML, an unknown element, a
// suite-level failure), or holds no testcase: a header such as
// <testsuites tests="14"/> counts nothing, only the testcases do. The leg
// would then have no evidence the reporter could use, so the job that
// wrote the report fails instead of the informational report. Exits 2 on a
// usage error.

import { readFileSync, realpathSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { InputError, MAX_BYTES, readJUnit } from './report-conformance.mjs';

// The testcases of the report at `path`, or a reason it has none usable.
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
  if (cases.length === 0) return { error: `${path} holds no testcase` };
  return { count: cases.length };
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
