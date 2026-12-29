// Self-test of check-postgres-pins.mjs (docs/testing/conformance-layout.md
// section 4): the real ci.yml passes for each postgres job on its own
// server, and each mutation of the pins is refused for the jobs it should
// be refused for. The real file is edited by job and key through `yaml`,
// never by matching its lines; cases about how a workflow is written use a
// small fixed one.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { parseDocument } from 'yaml';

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

// The real ci.yml with `change` applied to its parsed document.
const edit = (change) => {
  const doc = parseDocument(CI);
  change(doc);
  return String(doc);
};
const IMAGE_PATH = (job) => ['jobs', job, 'services', 'postgres', 'image'];
const setImage = (doc, job, image) => {
  assert.ok(doc.hasIn(IMAGE_PATH(job)), `no postgres image to change in ${job}`);
  doc.setIn(IMAGE_PATH(job), image);
};
// Replaces the image of `job` (only that job's).
const withImage = (job, image) => edit((doc) => setImage(doc, job, image));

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
      assert.notDeepEqual(imagesByJob(text), images, 'the mutant did not apply');
      for (const job of JOBS) {
        const problems = check(text, job);
        if (failing.includes(job)) assert.match(problems.join('\n'), want, `${job} should fail`);
        else assert.deepEqual(problems, [], `${job} should still pass`);
      }
    });
  }

  test('the 15 and 17 tags swapped between the groups, digests kept', () => {
    const [a, b] = [IMAGE_OF('scenarios-pg15'), IMAGE_OF('scenarios-pg')];
    const text = edit((doc) => {
      for (const job of JOBS) {
        const own = IMAGE_OF(job);
        setImage(doc, job, `postgres:${tagOf(own === a ? b : a)}@${digestOf(own)}`);
      }
    });
    assert.notDeepEqual(imagesByJob(text), images);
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
    const extra = edit((doc) => doc.setIn(['jobs', 'scenarios-pg16'], doc.createNode({ services: { postgres: { image: IMAGE_OF('scenarios-pg') } } })));
    assert.match(check(extra, 'scenarios-pg').join('\n'), /scenarios-pg16' has a postgres service image but is not in EXPECTED_MAJORS/);
    const without = edit((doc) => assert.ok(doc.deleteIn(['jobs', 'scenarios-pg15', 'services', 'postgres'])));
    assert.match(check(without, 'scenarios-pg').join('\n'), /scenarios-pg15' has no postgres service image/);
    assert.match(check(CI, 'no-such-job', SERVER[17]).join('\n'), /not in EXPECTED_MAJORS/);
  });
  test('a second postgres service in a job', () => {
    const text = edit((doc) => doc.setIn(['jobs', 'scenarios-pg', 'services', 'second'], doc.createNode({ image: IMAGE_OF('scenarios-pg') })));
    assert.match(check(text, 'scenarios-pg').join('\n'), /job 'scenarios-pg' has 2 postgres images/);
  });
  // A name every object inherits is not an entry of the table.
  test('a job named like a property of every object', () => {
    for (const name of ['toString', 'constructor', 'hasOwnProperty']) {
      const text = edit((doc) => doc.setIn(['jobs', name], doc.createNode({ services: { postgres: { image: IMAGE_OF('scenarios-pg') } } })));
      assert.match(check(text, 'scenarios-pg').join('\n'), new RegExp(`job '${name}' has a postgres service image but is not in EXPECTED_MAJORS`), name);
      assert.match(check(CI, name, SERVER[17]).join('\n'), new RegExp(`job '${name}' is not in EXPECTED_MAJORS`), name);
    }
  });
});

describe('a job `container:` image is a postgres image too', () => {
  const image = 'postgres:17.12';
  for (const [form, container] of [['a string', image], ['a mapping', { image }]]) {
    test(`as ${form}, in a job outside the table`, () => {
      const text = edit((doc) => doc.setIn(['jobs', 'extra'], doc.createNode({ container })));
      assert.match(check(text, 'scenarios-pg').join('\n'), /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/);
    });
    test(`as ${form}, beside the service of a listed job`, () => {
      const text = edit((doc) => doc.setIn(['jobs', 'scenarios-pg', 'container'], doc.createNode(container)));
      assert.match(check(text, 'scenarios-pg').join('\n'), /job 'scenarios-pg' has 2 postgres images/);
    });
  }
  test('another container image is not looked at', () => {
    for (const container of ['node:24', { image: 'node:24' }]) {
      const text = edit((doc) => doc.setIn(['jobs', 'scenarios-pg', 'container'], doc.createNode(container)));
      for (const job of JOBS) assert.deepEqual(check(text, job), [], job);
    }
  });
  test('a container image that is not a string is unreadable', () => {
    const text = edit((doc) => doc.setIn(['jobs', 'scenarios-pg', 'container'], doc.createNode({ image: ['postgres'] })));
    assert.match(check(text, 'scenarios-pg').join('\n'), /cannot read ci\.yml: the container image of job 'scenarios-pg'/);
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
  // Through a symlink the script must still run, not exit 0 having done
  // nothing.
  test('runs when called through a symlink', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pins-'));
    try {
      const link = join(dir, 'scripts-ci');
      symlinkSync(HERE, link);
      const r = spawnSync(process.execPath, [join(link, 'check-postgres-pins.mjs'), '--job', 'scenarios-pg', '--server-version-num', SERVER[15].num, '--server-version', SERVER[15].version, '--workflow', CI_PATH], { encoding: 'utf8' });
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.match(r.stdout, /^::error::expected PostgreSQL 17/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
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

  // A job added after the others, as a reviewer or a copy-paste would.
  const UNLISTED = /job 'extra' has a postgres service image but is not in EXPECTED_MAJORS/;
  const withExtraJob = (body) => workflow({ extra: `  extra:\n    runs-on: ubuntu-24.04\n${body}\n` });
  const withService = (lines) => withExtraJob(`    services:\n${lines}`);
  for (const [name, lines, want] of [
    ['an inline comment', '      postgres:\n        image: postgres:17 # temporary', UNLISTED],
    ['a tag without a digest', '      postgres:\n        image: postgres:17.12', UNLISTED],
    ['a quoted image', "      postgres:\n        image: 'postgres:17.12'", UNLISTED],
    ['a registry prefix', '      postgres:\n        image: mirror.example/library/postgres:17.12', UNLISTED],
    ['an image that does not name postgres', '      postgres:\n        image: mirror.example/db:17', UNLISTED],
    ['no image line at all', '      postgres:\n        env:\n          POSTGRES_USER: x', UNLISTED],
    ['another service name', '      db:\n        image: postgres:17.12', UNLISTED],
    ['a flow-mapping service', "      postgres: { image: 'postgres:17' }", UNLISTED],
    ['an image inside a flow mapping', '      db:\n        {image: postgres:17}', UNLISTED],
    ['an unresolved alias', '      postgres: *postgres_service', /cannot read ci\.yml: /],
    ['a service that is an expression', '      postgres: ${{ fromJSON(needs.x.outputs.pg) }}', /cannot read ci\.yml: service 'postgres' of job 'extra' is not a mapping/],
    ['an image that is not a string', '      postgres:\n        image: [postgres]', /cannot read ci\.yml: the image of service 'postgres'/],
  ]) {
    test(`an unlisted job with ${name}`, () => {
      const text = withService(lines);
      for (const job of JOBS) assert.match(check(text, job).join('\n'), want, job);
    });
  }
  test('a commented services header does not hide a postgres service', () => {
    const text = withExtraJob('    services: # integration dependencies\n      postgres: # the database\n        image: registry.example/db:17');
    for (const job of JOBS) assert.match(check(text, job).join('\n'), UNLISTED, job);
  });
  test('a job or `services:` written inline is read, not missed', () => {
    const jobInline = workflow({ extra: "  extra: { runs-on: ubuntu-24.04, services: { postgres: { image: 'postgres:17' } } }\n" });
    const servicesInline = withExtraJob("    services: { postgres: { image: 'postgres:17' } }");
    for (const text of [jobInline, servicesInline]) {
      for (const job of JOBS) assert.match(check(text, job).join('\n'), UNLISTED, job);
    }
  });
  test('a comment after `services:` or an image of a listed job is a comment', () => {
    const text = workflow().replaceAll('services:\n', 'services: # the database\n').replaceAll(`@${D17}\n`, `@${D17} # pinned\n`);
    assert.ok(text.includes('# pinned') && text.includes('# the database'));
    for (const job of JOBS) assert.deepEqual(check(text, job), [], job);
  });
  test('a listed job with no image line fails the form check', () => {
    const text = workflow().replace(`        image: ${IMAGES['scenarios-pg']}\n        env:\n          POSTGRES_USER: x\n    steps:\n      - run: |\n          echo '{"image":"example"}'\n  scenarios-pg15:`, "        env:\n          POSTGRES_USER: x\n    steps:\n      - run: |\n          echo '{\"image\":\"example\"}'\n  scenarios-pg15:");
    assert.notEqual(text, workflow());
    for (const job of JOBS) assert.match(check(text, job).join('\n'), /job 'scenarios-pg': image '' is not exactly/, job);
  });
  test('a duplicate key, broken YAML or no jobs is unreadable', () => {
    for (const text of [workflow({ extra: '  scenarios-pg:\n    runs-on: x\n' }), workflow({ extra: '  extra: [unclosed\n' }), 'name: CI\n']) {
      for (const job of JOBS) assert.match(check(text, job).join('\n'), /cannot read ci\.yml: /, job);
    }
  });
});

// Each job of the fixed workflow takes the image of its major, so the form
// and server checks are reached without the shared-pin rule firing first.
describe('the image form and the tag, on a fixed workflow', () => {
  const HEX = 'a'.repeat(64);
  const PIN15 = `postgres:15.20@sha256:${'b'.repeat(64)}`;
  const workflow = (pin17) => [
    'jobs:',
    ...JOBS.flatMap((job) => [`  ${job}:`, '    services:', '      postgres:', `        image: '${EXPECTED_MAJORS[job] === 17 ? pin17 : PIN15}'`]),
    '',
  ].join('\n');
  const check = (pin17) => pinProblems({ text: workflow(pin17), job: 'scenarios-pg', serverVersionNum: '170012', serverVersion: '17.12 (Debian)' });

  test('the well-formed pin passes', () => {
    assert.deepEqual(check(`postgres:17.12@sha256:${HEX}`), []);
  });
  for (const [name, image] of [
    ['text before `postgres:`', `mirror.example/postgres:17.12@sha256:${HEX}`],
    ['text after the digest', `postgres:17.12@sha256:${HEX}-x`],
    ['a 65th digest character', `postgres:17.12@sha256:${HEX}a`],
    ['a 63-character digest', `postgres:17.12@sha256:${HEX.slice(1)}`],
    ['an uppercase digest', `postgres:17.12@sha256:${HEX.toUpperCase()}`],
    ['a major-only tag', `postgres:17@sha256:${HEX}`],
    ['a three-part tag', `postgres:17.12.1@sha256:${HEX}`],
  ]) {
    test(`${name} is refused`, () => {
      assert.match(check(image).join('\n'), /is not exactly 'postgres:<major>\.<minor>@sha256:<digest>'/);
    });
  }
  test('a tag that is only a prefix of the server version is refused', () => {
    assert.match(check(`postgres:17.1@sha256:${HEX}`).join('\n'), /image tag '17\.1' of job 'scenarios-pg' does not match server_version '17\.12'/);
  });
});
