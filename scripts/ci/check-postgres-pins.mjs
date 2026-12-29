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
// The file is parsed as YAML (the `yaml` package of the scripts/ci
// lockfile, so every job that runs this installs it first), and only the
// parsed values are looked at: comments, quoting, flow style and aliases
// make no difference. A postgres service is a service named `postgres`, or
// any service whose image mentions postgres; a job's `container:` image
// that mentions postgres counts as one too.

import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { parseDocument } from 'yaml';

// Job id -> PostgreSQL major version of its service container.
export const EXPECTED_MAJORS = {
  'rust-coverage': 17,
  'service-nextest': 17,
  'recovery-offline-emit': 17,
  'recovery-offline': 17,
  'scenarios-pg': 17,
  'scenarios-pg15': 15,
};

const IMAGE = /^postgres:(\d+)\.(\d+)@sha256:[0-9a-f]{64}$/;

const isMapping = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

// Returns
//   images      job id -> the images of its postgres services and postgres
//               `container:`, '' for a service named `postgres` that has
//               none;
//   unreadable  what keeps the file from being read as a workflow: a YAML
//               error or warning (a duplicate key among them), or a `jobs`,
//               job, `services`, service, `container` or image of the wrong
//               type (an expression in place of a mapping).
export function scan(text) {
  const images = new Map();
  const unreadable = [];
  const doc = parseDocument(text);
  const errors = [...doc.errors, ...doc.warnings];
  if (errors.length > 0) return { images, unreadable: errors.map((e) => e.message.split('\n')[0]) };
  let workflow;
  try {
    workflow = doc.toJS();
  } catch (e) {
    return { images, unreadable: [e.message] };
  }
  if (!isMapping(workflow?.jobs)) return { images, unreadable: ["'jobs' is not a mapping"] };
  for (const [job, fields] of Object.entries(workflow.jobs)) {
    if (!isMapping(fields)) { unreadable.push(`job '${job}' is not a mapping`); continue; }
    const add = (image) => images.set(job, [...(images.get(job) ?? []), image]);
    if (fields.container !== undefined) {
      // `container:` is the image itself, or a mapping with an `image:`.
      const image = isMapping(fields.container) ? fields.container.image ?? '' : fields.container;
      if (typeof image !== 'string') unreadable.push(`the container image of job '${job}' is not a string`);
      else if (image.includes('postgres')) add(image);
    }
    if (fields.services === undefined) continue;
    if (!isMapping(fields.services)) { unreadable.push(`'services' of job '${job}' is not a mapping`); continue; }
    for (const [name, service] of Object.entries(fields.services)) {
      if (!isMapping(service)) { unreadable.push(`service '${name}' of job '${job}' is not a mapping`); continue; }
      const image = service.image ?? '';
      if (typeof image !== 'string') { unreadable.push(`the image of service '${name}' of job '${job}' is not a string`); continue; }
      if (name === 'postgres' || image.includes('postgres')) add(image);
    }
  }
  return { images, unreadable };
}

export const imagesByJob = (text) => scan(text).images;

// The problems of `text` (a ci.yml) for job `job` on a server that reports
// `serverVersionNum` and `serverVersion`; empty when there are none.
export function pinProblems({ text, job, serverVersionNum, serverVersion, expected = EXPECTED_MAJORS }) {
  const { images, unreadable } = scan(text);
  if (unreadable.length > 0) return [`check-postgres-pins.mjs cannot read ci.yml: ${unreadable[0]}`];
  for (const [name, list] of images) {
    if (!Object.hasOwn(expected, name)) return [`job '${name}' has a postgres service image but is not in EXPECTED_MAJORS of scripts/ci/check-postgres-pins.mjs; add it with its major version`];
    if (list.length !== 1) return [`job '${name}' has ${list.length} postgres images; it needs exactly one`];
  }
  for (const name of Object.keys(expected)) {
    if (!images.has(name)) return [`job '${name}' has no postgres service image (EXPECTED_MAJORS of scripts/ci/check-postgres-pins.mjs names it)`];
  }
  if (!Object.hasOwn(expected, job)) return [`job '${job}' is not in EXPECTED_MAJORS of scripts/ci/check-postgres-pins.mjs`];
  for (const [name, [image]] of images) {
    if (!IMAGE.test(image)) return [`job '${name}': image '${image}' is not exactly 'postgres:<major>.<minor>@sha256:<digest>' (no other form)`];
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

// Real paths on both sides: Node resolves a symlink in `import.meta.url` but
// not in `argv[1]`, and a mismatch would skip the check and exit 0.
const isMain = () => process.argv[1] !== undefined
  && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));

if (isMain()) process.exit(main(process.argv.slice(2)));
