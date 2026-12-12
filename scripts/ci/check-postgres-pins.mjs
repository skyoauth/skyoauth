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
// key under `jobs:`; a postgres service is found by its service key
// (`postgres:` under the job's `services:`) as well as by an `image:` line
// that mentions postgres, and its image value is taken raw, so a trailing
// comment, a missing tag or a missing image line is an error, not a way to
// be missed.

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

// One pass over the jobs of a workflow, for both what is found and what
// cannot be read, so that the two never disagree about which lines belong
// to a service. The levels are read by indentation, relative to each other
// (the first line under a key sets the indent of its children), so the
// parse does not depend on how far a file indents. Returns
//   images  job id -> the raw `image:` values (everything after `image:`, a
//           trailing comment included, so that it fails the form check
//           instead of hiding) of its postgres services: the `image:` child
//           of a service named `postgres`, and every other `image:` line
//           that mentions postgres; a service named `postgres` without an
//           `image:` child gives the value '';
//   layout  the layouts the parse cannot read, each with its line number: a
//           job, `services:` or a service with an inline value (a flow
//           mapping, an alias), or a child of a service that is not a
//           `key:` line (a flow mapping on a line of its own, a list, an
//           alias); a postgres service cannot be written in a form the
//           scan does not see. Lines below a child (a service's `env:`
//           values, a step's script) are values and are never looked at.
// A trailing comment after a block key (`services: # note`) is allowed.
export function scan(text) {
  const images = new Map();
  const layout = [];
  const add = (job, value) => images.set(job, [...(images.get(job) ?? []), value]);
  const inline = (rest) => rest.replace(/(^|\s)#.*$/, '').trim() !== '';
  const KEY = /^(\s*)(["']?)([A-Za-z0-9_.-]+)\2:(.*)$/;
  let inJobs = false;
  // Indent of the keys at each level, once known: jobs, a job's fields,
  // the services, a service's children.
  let jobIndent = null;
  let fieldIndent = null;
  let serviceIndent = null;
  let childIndent = null;
  let job = null;
  let inServices = false;
  let service = null;
  let serviceHasImage = false;
  const closeService = () => {
    if (job !== null && service === 'postgres' && !serviceHasImage) add(job, '');
    service = null;
    childIndent = null;
  };
  text.split('\n').forEach((line, index) => {
    const at = `line ${index + 1}`;
    if (/^jobs:\s*(#.*)?$/.test(line)) { inJobs = true; jobIndent = null; return; }
    if (!inJobs) return;
    if (/^\S/.test(line) && !line.startsWith('#')) { closeService(); inJobs = false; return; }
    if (/^\s*(#.*)?$/.test(line)) return;
    const indent = line.length - line.trimStart().length;
    if (jobIndent === null) jobIndent = indent;
    if (indent < jobIndent) { closeService(); inJobs = false; return; }
    const m = line.match(KEY);
    if (indent === jobIndent) {
      closeService();
      inServices = false;
      fieldIndent = null;
      serviceIndent = null;
      if (!m) { layout.push(`${at}: not a job key ('${line.trim()}'); write each job as a block`); return; }
      job = m[3];
      if (inline(m[4])) layout.push(`${at}: a job written inline ('${line.trim()}'); write each job as a block`);
      return;
    }
    if (fieldIndent === null) fieldIndent = indent;
    if (indent === fieldIndent) {
      closeService();
      serviceIndent = null;
      inServices = m !== null && m[3] === 'services';
      if (inServices && inline(m[4])) layout.push(`${at}: 'services:' with an inline value ('${line.trim()}'); write each service as a block`);
      return;
    }
    if (inServices) {
      if (serviceIndent === null) serviceIndent = indent;
      if (indent === serviceIndent) {
        closeService();
        if (!m) { layout.push(`${at}: not a service key ('${line.trim()}'); write each service as a block`); return; }
        service = m[3];
        serviceHasImage = false;
        if (inline(m[4])) layout.push(`${at}: a service written inline ('${line.trim()}'); write each service as a block`);
        return;
      }
      if (service !== null) {
        if (childIndent === null) childIndent = indent;
        if (indent === childIndent) {
          if (!m) { layout.push(`${at}: not a 'key:' line in a service ('${line.trim()}'); write the service as a block mapping`); return; }
          if (m[3] === 'image') {
            serviceHasImage = true;
            const value = m[4].trim();
            if (service === 'postgres' || value.includes('postgres')) add(job, value);
            return;
          }
        }
        return;
      }
    }
    const image = line.match(/^\s+image:\s*(.*?)\s*$/);
    if (image && job !== null && image[1].includes('postgres')) add(job, image[1]);
  });
  closeService();
  return { images, layout };
}

export const imagesByJob = (text) => scan(text).images;
export const layoutProblems = (text) => scan(text).layout;

// The problems of `text` (a ci.yml) for job `job` on a server that reports
// `serverVersionNum` and `serverVersion`; empty when there are none.
export function pinProblems({ text, job, serverVersionNum, serverVersion, expected = EXPECTED_MAJORS }) {
  const layout = layoutProblems(text);
  if (layout.length > 0) return [`ci.yml has a layout that check-postgres-pins.mjs cannot read: ${layout[0]}`];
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
    if (!IMAGE.test(image)) return [`job '${name}': image '${image}' is not exactly 'postgres:<major>.<minor>@sha256:<digest>' (no comment, no other form)`];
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
