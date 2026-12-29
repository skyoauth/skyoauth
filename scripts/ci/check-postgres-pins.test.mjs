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
const images = imagesByJob(CI);
const IMAGE_OF = (job) => images.get(job)[0];
const tagOf = (image) => image.slice('postgres:'.length).split('@')[0];
const digestOf = (image) => image.split('@')[1];
// What each major's server reports: derived from the pins of the real
// ci.yml, so that bumping a tag and its digest together keeps the success
// cases green (a mutant is judged against these servers, not its own tag).
const serverOf = (job) => {
  const [major, minor] = tagOf(IMAGE_OF(job)).split('.').map(Number);
  return { num: String(major * 10000 + minor), version: `${major}.${minor} (Debian ${major}.${minor}-1.pgdg12+1)`, major, minor };
};
const SERVER = { 17: serverOf('scenarios-pg'), 15: serverOf('scenarios-pg15') };

const check = (text, job, server = SERVER[EXPECTED_MAJORS[job]]) =>
  pinProblems({ text, job, serverVersionNum: server.num, serverVersion: server.version });

// Replaces the image line of `job` (only that job's).
const withImage = (job, image) => {
  const old = IMAGE_OF(job);
  const lines = CI.split('\n');
  let current = null;
  let done = false;
  const out = lines.map((line) => {
    const key = line.match(/^ {2}([A-Za-z0-9_-]+):\s*(#.*)?$/);
    if (key) current = key[1];
    if (!done && current === job && line.includes(`image: ${old}`)) { done = true; return line.replace(old, image); }
    return line;
  });
  assert.ok(done, `no image line to change in ${job}`);
  return out.join('\n');
};

// Renames the service key `from` of `job` (its `services:` block only).
const renameService = (text, job, from, to) => {
  let current = null;
  let inServices = false;
  return text.split('\n').map((line) => {
    const key = line.match(/^ {2}([A-Za-z0-9_-]+):\s*(#.*)?$/);
    if (key) { current = key[1]; inServices = false; }
    const field = line.match(/^ {4}([A-Za-z0-9_-]+):/);
    if (field) inServices = field[1] === 'services';
    const service = line.match(/^ {6}([A-Za-z0-9_-]+):(\s*#.*)?$/);
    if (current === job && inServices && service && service[1] === from) return line.replace(`${from}:`, `${to}:`);
    return line;
  }).join('\n');
};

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
      ['to another minor', `17.${SERVER[17].minor + 1}`, /use different images/],
      ['to the other major', tagOf(IMAGE_OF('scenarios-pg15')), /expects PostgreSQL 17 but its image is|use different images/],
    ]) {
      cases.push([`${job}: tag ${label}, digest kept`, withImage(job, `postgres:${tag}@${digestOf(pin)}`), J17, want]);
    }
    cases.push([`${job}: another digest, tag kept`, withImage(job, `postgres:${tagOf(pin)}@sha256:${'0'.repeat(64)}`), J17, /use different images/]);
    cases.push([`${job}: digest dropped`, withImage(job, `postgres:${tagOf(pin)}`), JOBS, /is not exactly 'postgres:<major>\.<minor>@sha256:<digest>'/]);
  }
  const pin15 = IMAGE_OF('scenarios-pg15');
  cases.push(['scenarios-pg15: tag to the 17 tag, digest kept', withImage('scenarios-pg15', `postgres:${tagOf(IMAGE_OF('scenarios-pg'))}@${digestOf(pin15)}`), ['scenarios-pg15'], /expects PostgreSQL 15 but its image is/]);
  cases.push(['scenarios-pg15: tag to another minor, digest kept', withImage('scenarios-pg15', `postgres:15.${SERVER[15].minor + 1}@${digestOf(pin15)}`), ['scenarios-pg15'], /does not match server_version/]);
  cases.push(['scenarios-pg15: digest dropped', withImage('scenarios-pg15', `postgres:${tagOf(pin15)}`), JOBS, /is not exactly 'postgres:<major>\.<minor>@sha256:<digest>'/]);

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
      const server = { num: s.num, version: `${s.major}.${s.minor + 1} (Debian)` };
      assert.match(check(CI, job, server).join('\n'), /does not match server_version/, job);
    }
  });
});

describe('the table', () => {
  test('a postgres job missing from it, a job of it without an image, an unknown running job', () => {
    const extra = CI.replace('  scenarios-pg15:\n', '  scenarios-pg16:\n');
    assert.match(check(extra, 'scenarios-pg').join('\n'), /scenarios-pg16' has a postgres service image but is not in EXPECTED_MAJORS/);
    const without = renameService(withImage('scenarios-pg15', 'registry.example/other:1'), 'scenarios-pg15', 'postgres', 'db');
    assert.notEqual(without, CI);
    assert.match(check(without, 'scenarios-pg').join('\n'), /scenarios-pg15' has no postgres service image/);
    assert.match(check(CI, 'no-such-job', SERVER[17]).join('\n'), /not in EXPECTED_MAJORS/);
  });
  test('a second postgres service in a job', () => {
    const own = IMAGE_OF('scenarios-pg');
    const text = CI.replace(/(  scenarios-pg:\n[\s\S]*?    services:\n)/, `$1      second:\n        image: ${own}\n`);
    assert.notEqual(text, CI);
    assert.match(check(text, 'scenarios-pg').join('\n'), /has 2 postgres services/);
  });
});

describe('the command line', () => {
  const run = (...args) => spawnSync(process.execPath, [join(HERE, 'check-postgres-pins.mjs'), ...args], { encoding: 'utf8' });
  test('exits 0 and names the image when the pins hold', () => {
    const s = SERVER[15];
    const r = run('--job', 'scenarios-pg15', '--server-version-num', s.num, '--server-version', s.version);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.ok(r.stdout.includes(`postgres pins ok: job scenarios-pg15, image ${IMAGE_OF('scenarios-pg15')}`), r.stdout);
  });
  test('exits 1 with an ::error:: line when they do not', () => {
    const r = run('--job', 'scenarios-pg', '--server-version-num', SERVER[15].num, '--server-version', SERVER[15].version);
    assert.equal(r.status, 1);
    assert.match(r.stdout, new RegExp(`^::error::expected PostgreSQL 17, got server_version_num '${SERVER[15].num}'`));
  });
  test('exits 2 on a usage error', () => {
    assert.equal(run('--job', 'scenarios-pg').status, 2);
    assert.equal(run('--bogus', 'x').status, 2);
  });
});

describe('a postgres service is found whatever its image value looks like', () => {
  // A job added after the others, as a reviewer or a copy-paste would.
  const withExtraJob = (serviceLines) => `${CI.replace(/\n+$/, '')}\n\n  extra:\n    runs-on: ubuntu-24.04\n    services:\n${serviceLines}\n    steps:\n      - run: true\n`;
  const cases = [
    ['an inline comment', '      postgres:\n        image: postgres:17 # temporary', /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/],
    ['a tag without a digest', '      postgres:\n        image: postgres:17.12', /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/],
    ['a quoted image', "      postgres:\n        image: 'postgres:17.12'", /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/],
    ['a registry prefix', '      postgres:\n        image: mirror.example/library/postgres:17.12', /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/],
    ['an image that does not name postgres', '      postgres:\n        image: mirror.example/db:17', /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/],
    ['no image line at all', '      postgres:\n        env:\n          POSTGRES_USER: x', /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/],
    ['another service name', '      db:\n        image: postgres:17.12', /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/],
  ];
  // A commented block header is a block header: the service is still found.
  const withExtraJobRaw = (body) => `${CI.replace(/\n+$/, '')}\n\n  extra:\n    runs-on: ubuntu-24.04\n${body}\n    steps:\n      - run: true\n`;
  test('a commented services header does not hide a postgres service', () => {
    const text = withExtraJobRaw('    services: # integration dependencies\n      postgres: # the database\n        image: registry.example/db:17');
    for (const job of JOBS) assert.match(check(text, job).join('\n'), /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/, job);
  });
  test('a commented services header of a listed job still reads its image', () => {
    const text = CI.replace(/(  scenarios-pg15:[\s\S]*?    services:)[ \t]*(#[^\n]*)?\n/, '$1 # the database\n');
    assert.notEqual(text, CI);
    for (const job of JOBS) assert.deepEqual(check(text, job), [], job);
  });
  test('a JSON string in a run step is not a flow-mapping image', () => {
    const text = CI.replace(/(  scenarios-pg15:[\s\S]*?    steps:\n)/, `$1      - run: echo '{"image":"example"}'\n`);
    assert.notEqual(text, CI);
    for (const job of JOBS) assert.deepEqual(check(text, job), [], job);
  });
  const UNLISTED = /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/;
  cases.push(
    ['a flow-mapping service', "      postgres: { image: 'postgres:17' }", UNLISTED],
    ['an image inside a flow mapping', '      db:\n        {image: postgres:17}', UNLISTED],
    ['an unresolved alias', '      postgres: *postgres_service', /cannot read ci\.yml: /],
    ['a service that is an expression', '      postgres: ${{ fromJSON(needs.x.outputs.pg) }}', /cannot read ci\.yml: service 'postgres' of job 'extra' is not a mapping/],
    ['an image that is not a string', '      postgres:\n        image: [postgres]', /cannot read ci\.yml: the image of service 'postgres'/],
  );
  for (const [name, lines, want] of cases) {
    test(`an unlisted job with ${name}`, () => {
      const text = withExtraJob(lines);
      for (const job of JOBS) assert.match(check(text, job).join('\n'), want, job);
    });
  }
  test('a job or `services:` written inline is read, not missed', () => {
    const jobInline = `${CI.replace(/\n+$/, '')}\n\n  extra: { runs-on: ubuntu-24.04, services: { postgres: { image: 'postgres:17' } } }\n`;
    const servicesInline = `${CI.replace(/\n+$/, '')}\n\n  extra:\n    runs-on: ubuntu-24.04\n    services: { postgres: { image: 'postgres:17' } }\n`;
    for (const text of [jobInline, servicesInline]) {
      for (const job of JOBS) assert.match(check(text, job).join('\n'), UNLISTED, job);
    }
  });
  test('a comment after the image of a listed job is a comment', () => {
    const commented = withImage('scenarios-pg', `${IMAGE_OF('scenarios-pg')} # pinned`);
    assert.notEqual(commented, CI);
    for (const job of JOBS) assert.deepEqual(check(commented, job), [], job);
  });
  test('a listed job with no image line fails the form check', () => {
    const noImage = withImage('scenarios-pg', '@@drop@@').split('\n').filter((l) => !l.includes('@@drop@@')).join('\n');
    assert.notEqual(noImage, CI);
    for (const job of JOBS) assert.match(check(noImage, job).join('\n'), /job 'scenarios-pg': image '' is not exactly/, job);
  });
  test('a duplicate key or broken YAML is unreadable', () => {
    for (const text of [`${CI}\n  scenarios-pg:\n    runs-on: x\n`, `${CI}\n  extra: [unclosed\n`, 'name: CI\n']) {
      for (const job of JOBS) assert.match(check(text, job).join('\n'), /cannot read ci\.yml: /, job);
    }
  });
});

// Layout cases on a small fixed workflow, not on the real one, so that a
// comment or a reindent of ci.yml cannot break them; the real file has its
// own smoke tests above.
describe('layouts, on a fixed workflow', () => {
  const D17 = 'sha256:' + 'a'.repeat(64);
  const D15 = 'sha256:' + 'b'.repeat(64);
  const IMAGES = { 'recovery-offline-emit': `postgres:17.12@${D17}`, 'recovery-offline': `postgres:17.12@${D17}`, 'rust-coverage': `postgres:17.12@${D17}`, 'service-nextest': `postgres:17.12@${D17}`, 'scenarios-pg': `postgres:17.12@${D17}`, 'scenarios-pg15': `postgres:15.20@${D15}` };
  const FIXED_SERVER = { 17: { num: '170012', version: '17.12 (Debian)' }, 15: { num: '150020', version: '15.20 (Debian)' } };
  // `unit` spaces per level; `job` lines as written; `extra` jobs appended.
  const workflow = ({ unit = 2, jobHeader = (name) => `${name}:`, serviceEnv = ['POSTGRES_USER: x'], extra = '' } = {}) => {
    const sp = (n) => ' '.repeat(n * unit);
    const jobs = Object.entries(IMAGES).map(([name, image]) => [
      `${sp(1)}${jobHeader(name)}`,
      `${sp(2)}runs-on: ubuntu-24.04`,
      `${sp(2)}services:`,
      `${sp(3)}postgres:`,
      `${sp(4)}image: ${image}`,
      `${sp(4)}env:`,
      ...serviceEnv.map((e) => `${sp(5)}${e}`),
      `${sp(2)}steps:`,
      `${sp(3)}- run: |`,
      `${sp(5)}echo '{"image":"example"}'`,
    ].join('\n')).join('\n');
    return `name: CI\non: push\njobs:\n${jobs}\n${extra}`;
  };
  const check = (text, job) => pinProblems({ text, job, serverVersionNum: FIXED_SERVER[EXPECTED_MAJORS[job]].num, serverVersion: FIXED_SERVER[EXPECTED_MAJORS[job]].version });
  const unlisted = (unit, image) => {
    const sp = (n) => ' '.repeat(n * unit);
    return `${sp(1)}extra:\n${sp(2)}services:\n${sp(3)}postgres:\n${sp(4)}image: ${image}\n`;
  };

  for (const unit of [2, 3, 4]) {
    test(`the fixed workflow passes with ${unit} spaces per level`, () => {
      const text = workflow({ unit });
      for (const job of JOBS) assert.deepEqual(check(text, job), [], job);
    });
    test(`an unlisted postgres job is refused with ${unit} spaces per level`, () => {
      const text = workflow({ unit, extra: unlisted(unit, 'registry.example/db:17') });
      for (const job of JOBS) assert.match(check(text, job).join('\n'), /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/, job);
    });
  }
  test('a comment after a job id, and a JSON value in a service env or a step, are fine', () => {
    const text = workflow({ jobHeader: (n) => `${n}: # the ${n} job`, serviceEnv: ['POSTGRES_USER: x', `CONFIG: '{"image":"example"}'`] });
    for (const job of JOBS) assert.deepEqual(check(text, job), [], job);
  });
  test('an alias of a listed pin is read as the pin', () => {
    const text = workflow().replace(`image: ${IMAGES['rust-coverage']}`, `image: &pin ${IMAGES['rust-coverage']}`).replace(/image: postgres:17\.12@sha256:a+\n/g, 'image: *pin\n');
    for (const job of JOBS) assert.deepEqual(check(text, job), [], job);
  });
  test('a list in place of a service is unreadable', () => {
    const text = workflow({ extra: '  extra:\n    services:\n      postgres:\n        - image: postgres:17\n' });
    for (const job of JOBS) assert.match(check(text, job).join('\n'), /cannot read ci\.yml: service 'postgres' of job 'extra' is not a mapping/, job);
  });
});
