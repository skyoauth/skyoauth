// Self-test of check-postgres-pins.mjs (docs/testing/conformance-layout.md
// section 4): the real ci.yml passes for each postgres job on its own
// server, and each mutation of the pins is refused for the jobs it should
// be refused for. Mutations are applied to the text of ci.yml, so they
// are caught only if the real file has the shape the checker reads.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { EXPECTED_MAJORS, imagesByJob, pinProblems } from './check-postgres-pins.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const CI_PATH = join(HERE, '..', '..', '.github', 'workflows', 'ci.yml');
const CI = readFileSync(CI_PATH, 'utf8');

const JOBS = Object.keys(EXPECTED_MAJORS);
// What each job's server reports in the real runs.
const SERVER = { 17: { num: '170012', version: '17.12 (Debian 17.12-1.pgdg12+1)' }, 15: { num: '150020', version: '15.20 (Debian 15.20-1.pgdg12+1)' } };
const images = imagesByJob(CI);
const IMAGE_OF = (job) => images.get(job)[0];

const check = (text, job, server = SERVER[EXPECTED_MAJORS[job]]) =>
  pinProblems({ text, job, serverVersionNum: server.num, serverVersion: server.version });

// Replaces the image line of `job` (only that job's).
const withImage = (job, image) => {
  const old = IMAGE_OF(job);
  const lines = CI.split('\n');
  let current = null;
  let done = false;
  const out = lines.map((line) => {
    const key = line.match(/^ {2}([A-Za-z0-9_-]+):\s*$/);
    if (key) current = key[1];
    if (!done && current === job && line.includes(`image: ${old}`)) { done = true; return line.replace(old, image); }
    return line;
  });
  assert.ok(done, `no image line to change in ${job}`);
  return out.join('\n');
};
const digestOf = (image) => image.split('@')[1];
const tagOf = (image) => image.slice('postgres:'.length).split('@')[0];

describe('the real ci.yml', () => {
  test('has the postgres jobs of the table and no other', () => {
    assert.deepEqual([...images.keys()].sort(), [...JOBS].sort());
    for (const [job, list] of images) assert.equal(list.length, 1, job);
  });

  for (const job of JOBS) {
    test(`passes for ${job} on its own server`, () => {
      assert.deepEqual(check(CI, job), []);
    });
  }

  test('the jobs of a major share one image string, and the majors differ', () => {
    for (const a of JOBS) for (const b of JOBS) {
      assert.equal(IMAGE_OF(a) === IMAGE_OF(b), EXPECTED_MAJORS[a] === EXPECTED_MAJORS[b], `${a} / ${b}`);
    }
  });
});

describe('each mutation of the pins is refused', () => {
  // [name, mutated text, the jobs that must fail, a pattern of the error].
  // A change to the shared 17 pin of one job fails every job of that major
  // (the changed one by its own image, the others by the pin no longer
  // being shared), and leaves the 15 job alone; a change that breaks the
  // form of an image fails every job.
  const J17 = JOBS.filter((j) => EXPECTED_MAJORS[j] === 17);
  const cases = [];
  for (const job of J17) {
    const pin = IMAGE_OF(job);
    for (const [label, tag, want] of [
      ['to another major (16.12)', '16.12', /expects PostgreSQL 17 but its image is|use different images/],
      ['to another minor (17.11)', '17.11', /use different images/],
      ['to the other major (15.20)', '15.20', /expects PostgreSQL 17 but its image is|use different images/],
    ]) {
      cases.push([`${job}: tag ${label}, digest kept`, withImage(job, `postgres:${tag}@${digestOf(pin)}`), J17, want]);
    }
    cases.push([`${job}: another digest, tag kept`, withImage(job, `postgres:${tagOf(pin)}@sha256:${'0'.repeat(64)}`), J17, /use different images/]);
    cases.push([`${job}: digest dropped`, withImage(job, `postgres:${tagOf(pin)}`), JOBS, /is not 'postgres:<major>\.<minor>@sha256:<digest>'/]);
  }
  const pin15 = IMAGE_OF('scenarios-pg15');
  cases.push(['scenarios-pg15: tag to 17.12, digest kept', withImage('scenarios-pg15', `postgres:${tagOf(IMAGE_OF('scenarios-pg'))}@${digestOf(pin15)}`), ['scenarios-pg15'], /expects PostgreSQL 15 but its image is/]);
  cases.push(['scenarios-pg15: tag to 15.19, digest kept', withImage('scenarios-pg15', `postgres:15.19@${digestOf(pin15)}`), ['scenarios-pg15'], /does not match server_version/]);
  cases.push(['scenarios-pg15: digest dropped', withImage('scenarios-pg15', `postgres:${tagOf(pin15)}`), JOBS, /is not 'postgres:<major>\.<minor>@sha256:<digest>'/]);

  for (const [name, text, failing, want] of cases) {
    test(name, () => {
      assert.notEqual(text, CI, 'the mutant did not apply');
      for (const job of JOBS) {
        const problems = check(text, job);
        if (failing.includes(job)) assert.match(problems.join('\n'), want, `${job} should fail`);
        else assert.deepEqual(problems, [], `${job} should still pass`);
      }
    });
  }

  test('the 15 and 17 tags swapped between the groups, digests kept', () => {
    const [a, b] = [IMAGE_OF('scenarios-pg15'), IMAGE_OF('scenarios-pg')];
    let text = CI;
    for (const job of JOBS) {
      const own = IMAGE_OF(job);
      const swapped = `postgres:${tagOf(own === a ? b : a)}@${digestOf(own)}`;
      text = text.split(`image: ${own}`).join(`image: ${swapped}`);
    }
    assert.notEqual(text, CI);
    for (const job of JOBS) assert.match(check(text, job).join('\n'), /expects PostgreSQL \d+ but its image is/, job);
  });
});

describe('the live server is compared with the job\'s own image', () => {
  test('a server of the other major', () => {
    for (const job of JOBS) {
      const other = SERVER[EXPECTED_MAJORS[job] === 17 ? 15 : 17];
      assert.match(check(CI, job, other).join('\n'), /expected PostgreSQL \d+, got server_version_num/, job);
    }
  });
  test('a server of another minor than the tag', () => {
    for (const job of JOBS) {
      const s = SERVER[EXPECTED_MAJORS[job]];
      const server = { num: s.num, version: `${EXPECTED_MAJORS[job]}.1 (Debian)` };
      assert.match(check(CI, job, server).join('\n'), /does not match server_version/, job);
    }
  });
});

describe('the table', () => {
  test('a postgres job missing from it, a job of it without an image, an unknown running job', () => {
    const extra = CI.replace('  scenarios-pg15:\n', '  scenarios-pg16:\n');
    assert.match(check(extra, 'scenarios-pg').join('\n'), /scenarios-pg16' has a postgres service image but is not in EXPECTED_MAJORS/);
    const without = CI.split('\n').filter((l) => !l.includes(`image: ${IMAGE_OF('scenarios-pg15')}`)).join('\n');
    assert.match(check(without, 'scenarios-pg').join('\n'), /scenarios-pg15' has no postgres service image/);
    assert.match(check(CI, 'no-such-job', SERVER[17]).join('\n'), /not in EXPECTED_MAJORS/);
  });
  test('a second image line in a job', () => {
    const own = IMAGE_OF('scenarios-pg');
    const text = CI.replace(`        image: ${own}\n`, `        image: ${own}\n        image: ${own}\n`);
    assert.match(check(text, 'scenarios-pg').join('\n'), /has 2 postgres image lines/);
  });
});

describe('the command line', () => {
  const run = (...args) => spawnSync(process.execPath, [join(HERE, 'check-postgres-pins.mjs'), ...args], { encoding: 'utf8' });
  test('exits 0 and names the image when the pins hold', () => {
    const r = run('--job', 'scenarios-pg15', '--server-version-num', '150020', '--server-version', '15.20 (Debian 15.20-1)');
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /postgres pins ok: job scenarios-pg15, image postgres:15\.20@sha256:/);
  });
  test('exits 1 with an ::error:: line when they do not', () => {
    const r = run('--job', 'scenarios-pg', '--server-version-num', '150020', '--server-version', '15.20');
    assert.equal(r.status, 1);
    assert.match(r.stdout, /^::error::expected PostgreSQL 17, got server_version_num '150020'/);
  });
  test('exits 2 on a usage error', () => {
    assert.equal(run('--job', 'scenarios-pg').status, 2);
    assert.equal(run('--bogus', 'x').status, 2);
  });
});
