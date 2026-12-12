#!/usr/bin/env node
// Checks the PostgreSQL service-container pins of .github/workflows/ci.yml
// against the running job's server (docs/testing/conformance-layout.md
// section 4, "PostgreSQL image pin" and "PostgreSQL 15 job").
//
//   node scripts/ci/check-postgres-pins.mjs --job JOB \
//        --server-version-num NUM --server-version VERSION [--workflow FILE]
//
// Each `Check PostgreSQL is reachable` step calls it with $GITHUB_JOB and
// what `SHOW server_version_num` and `SHOW server_version` answered. It
// reads every job's `image:` line of a postgres service and checks, in
// this order (the first failure is the error; exit 1, `::error::` lines):
//   - table     every job with a postgres image is in EXPECTED_MAJORS, every
//               job of the table has exactly one, and JOB is one of them
//               (a new postgres job, or a new major, is added to the table
//               on purpose);
//   - form      every image is `postgres:<major>.<minor>@sha256:<64 hex>`;
//   - own       the job's own image has the major the table gives it;
//   - shared    the jobs of one major all use the same image string (bump
//               them together), whichever job runs the check;
//   - server    the live server's major equals the job's own major, and its
//               `server_version` equals the job's own image tag: the tag
//               is read from the NAMED job's image, never picked by major,
//               so a tag changed in one job, or swapped between majors,
//               fails (the digest is what Docker pulls; the tag is a claim).
// The parse is line-based (no YAML library): a job is a two-space-indented
// key under `jobs:`, an image line is `image: postgres:...` anywhere in it.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// Job id -> PostgreSQL major version of its service container.
export const EXPECTED_MAJORS = {
  'rust-coverage': 17,
  'service-nextest': 17,
  'scenarios-pg': 17,
  'scenarios-pg15': 15,
};

const IMAGE = /^postgres:(\d+)\.(\d+)@sha256:[0-9a-f]{64}$/;

// Job id -> the postgres image strings of its `image:` lines.
export function imagesByJob(text) {
  const jobs = new Map();
  let inJobs = false;
  let job = null;
  for (const line of text.split('\n')) {
    if (/^jobs:\s*$/.test(line)) { inJobs = true; continue; }
    if (!inJobs) continue;
    if (/^\S/.test(line) && !line.startsWith('#')) { inJobs = false; continue; }
    const key = line.match(/^ {2}([A-Za-z0-9_-]+):\s*$/);
    if (key) { job = key[1]; continue; }
    const image = line.match(/^\s+image:\s*(\S*postgres\S*)\s*$/);
    if (image && job !== null) jobs.set(job, [...(jobs.get(job) ?? []), image[1]]);
  }
  return jobs;
}

// The problems of `text` (a ci.yml) for job `job` on a server that reports
// `serverVersionNum` and `serverVersion`; empty when there are none.
export function pinProblems({ text, job, serverVersionNum, serverVersion, expected = EXPECTED_MAJORS }) {
  const images = imagesByJob(text);
  for (const [name, list] of images) {
    if (!(name in expected)) return [`job '${name}' has a postgres service image but is not in EXPECTED_MAJORS of scripts/ci/check-postgres-pins.mjs; add it with its major version`];
    if (list.length !== 1) return [`job '${name}' has ${list.length} postgres image lines; it needs exactly one`];
  }
  for (const name of Object.keys(expected)) {
    if (!images.has(name)) return [`job '${name}' has no postgres service image (EXPECTED_MAJORS of scripts/ci/check-postgres-pins.mjs names it)`];
  }
  if (!(job in expected)) return [`job '${job}' is not in EXPECTED_MAJORS of scripts/ci/check-postgres-pins.mjs`];
  for (const [name, [image]] of images) {
    if (!IMAGE.test(image)) return [`job '${name}': image '${image}' is not 'postgres:<major>.<minor>@sha256:<digest>'`];
  }
  const own = images.get(job)[0];
  const ownMajor = Number(own.match(IMAGE)[1]);
  const ownTag = own.slice('postgres:'.length).split('@')[0];
  if (ownMajor !== expected[job]) return [`job '${job}' expects PostgreSQL ${expected[job]} but its image is '${own}'`];
  for (const [name, [image]] of images) {
    if (expected[name] === expected[job] && image !== own) return [`jobs of PostgreSQL ${expected[job]} use different images ('${own}' in '${job}', '${image}' in '${name}'); every job of a major must use the same tag and digest, bump them together`];
  }
  const major = Math.floor(Number(serverVersionNum) / 10000);
  if (!Number.isInteger(major) || major !== ownMajor) return [`expected PostgreSQL ${ownMajor}, got server_version_num '${serverVersionNum}'`];
  const server = String(serverVersion).trim().split(/\s+/)[0];
  if (server !== ownTag) return [`image tag '${ownTag}' of job '${job}' does not match server_version '${server}'; update tag and digest together`];
  return [];
}

function main(argv) {
  const opts = { workflow: '.github/workflows/ci.yml' };
  const flags = { '--job': 'job', '--server-version-num': 'serverVersionNum', '--server-version': 'serverVersion', '--workflow': 'workflow' };
  for (let i = 0; i < argv.length; i += 2) {
    if (!(argv[i] in flags) || argv[i + 1] === undefined) {
      console.error('usage: check-postgres-pins.mjs --job JOB --server-version-num NUM --server-version VERSION [--workflow FILE]');
      return 2;
    }
    opts[flags[argv[i]]] = argv[i + 1];
  }
  for (const k of ['job', 'serverVersionNum', 'serverVersion']) {
    if (opts[k] === undefined) { console.error(`missing --${k.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase())}`); return 2; }
  }
  const problems = pinProblems({ ...opts, text: readFileSync(opts.workflow, 'utf8') });
  if (problems.length > 0) {
    for (const p of problems) console.log(`::error::${p}`);
    return 1;
  }
  const own = imagesByJob(readFileSync(opts.workflow, 'utf8')).get(opts.job)[0];
  console.log(`postgres pins ok: job ${opts.job}, image ${own}, server_version ${opts.serverVersion.trim().split(/\s+/)[0]}`);
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main(process.argv.slice(2)));
